#!/usr/bin/env python3
"""New-device ledger -- record every device that first joins main, guest or IoT.

Rides on the IoT gatekeeper's tick and its client list, so it costs no extra
Deco login. Each new MAC gets one JSON line in the ledger: the Deco row (SSID,
band, IP, self-reported name, Deco's type guess, the unit it joined), its
vendor, and, when it can be reached, light probes (reverse DNS, mDNS name, a
sweep of common IoT ports, the HTTP page title). Guest is isolated from the
LAN, so a guest device gets the Deco row and the vendor, with no probes.

A new fixed vendor MAC with no label sends one push. A MAC on the watch list
sends one each time it joins, with the `client_capture` command to name its
cloud server. Random (private) MACs are recorded with no push and no probe.
The rules are in `new_device_policy.py`.

Each tick also appends one `online` or `offline` event per MAC that changed to
the presence log (`presence.py`), from the same client list.

The ledger and the push carry device names; the cron log carries MACs only.
"""

import concurrent.futures
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import time
import urllib.request
from dataclasses import asdict
from typing import Any, Callable, Optional

from lib.notifications import Notifier
from NetworkCheck.gatekeeper_policy import canonical_mac, decode_name
from NetworkCheck.new_device_policy import Seen, Sighting, decide, is_random_mac
from NetworkCheck.presence import PresenceEvent, diff_presence, present

ALERT_TITLE = "New device"
GUEST_INTERFACE = "guest"
PROBE_PORTS = (22, 23, 53, 80, 443, 554, 1883, 5000, 6668, 8008, 8080, 8443, 8883, 9999)
CONNECT_TIMEOUT_S = 0.5
LOOKUP_TIMEOUT_S = 3.0
HTTP_READ_BYTES = 65536
# The tick runs from cron next to the watchdog; enrichment must stay short even
# after a guest visit or a lost state file brings many new devices at once.
TICK_BUDGET_S = 20.0
MAX_ENRICHED_PER_TICK = 3
WATCH_COOLDOWN_S = 6 * 3600
VENDOR_URL = "https://api.maclookup.app/v2/macs/{oui}"
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

Probe = Callable[[str], dict[str, Any]]
VendorLookup = Callable[[str], Optional[str]]


def capture_command(ip: str, mac: str) -> str:
    return f"sudo .venv/bin/python -B -m NetworkCheck.client_capture capture {ip} {mac} --secs 180"


def lookup_vendor(mac: str) -> Optional[str]:
    """The OUI owner from maclookup.app. Sends the first three octets only."""
    oui = canonical_mac(mac).replace("-", "")[:6]
    try:
        # Fixed https scheme and host; only the hex OUI varies.
        url = VENDOR_URL.format(oui=oui)
        with urllib.request.urlopen(url, timeout=LOOKUP_TIMEOUT_S) as r:  # nosemgrep
            body = json.load(r)
        if not isinstance(body, dict) or not body.get("found"):
            return None
        return str(body.get("company") or "") or None
    except Exception:
        # Broad on purpose: protocol errors (http.client.HTTPException) are not
        # OSError, and a vendor name is never worth failing the tick.
        return None


def _with_timeout(fn: Callable[[], Optional[str]]) -> Optional[str]:
    """Run a lookup with a wall-clock cap of LOOKUP_TIMEOUT_S. A socket timeout
    covers one call, not a slow drip of bytes; this covers the whole lookup."""
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        return pool.submit(fn).result(timeout=LOOKUP_TIMEOUT_S)
    except Exception:
        return None
    finally:
        pool.shutdown(wait=False)


def _rdns(ip: str) -> Optional[str]:
    return _with_timeout(lambda: socket.gethostbyaddr(ip)[0])


def _mdns(ip: str) -> Optional[str]:
    tool = shutil.which("avahi-resolve-address")
    if tool is None:
        return None
    try:
        out = subprocess.run(
            [tool, ip], capture_output=True, text=True, timeout=LOOKUP_TIMEOUT_S, check=False
        ).stdout
    except subprocess.TimeoutExpired:
        return None
    parts = out.split()
    return parts[1] if len(parts) >= 2 else None


def _port_open(ip: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(CONNECT_TIMEOUT_S)
        return s.connect_ex((ip, port)) == 0


def _open_ports(ip: str) -> list[int]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(PROBE_PORTS)) as pool:
        hits = pool.map(lambda p: (p, _port_open(ip, p)), PROBE_PORTS)
        return [p for p, is_open in hits if is_open]


def _http_title(ip: str, ports: list[int]) -> Optional[str]:
    port = next((p for p in (80, 8080, 8008) if p in ports), None)
    if port is None:
        return None
    return _with_timeout(lambda: _fetch_title(ip, port))


def _fetch_title(ip: str, port: int) -> Optional[str]:
    try:
        # Fixed http scheme; the IP comes from the Deco, the port from PROBE_PORTS.
        url = f"http://{ip}:{port}/"
        with urllib.request.urlopen(url, timeout=LOOKUP_TIMEOUT_S) as r:  # nosemgrep
            page = r.read(HTTP_READ_BYTES).decode("utf-8", "replace")
    except (OSError, ValueError):
        return None
    m = _TITLE.search(page)
    return " ".join(m.group(1).split())[:80] if m else None


def probe_device(ip: str) -> dict[str, Any]:
    """Light, unprivileged probes of one LAN client. A few seconds at most."""
    ports = _open_ports(ip)
    return {
        "rdns": _rdns(ip),
        "mdns": _mdns(ip),
        "open_tcp": ports,
        "http_title": _http_title(ip, ports),
    }


def _stamp(now: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now))


def load_seen(path: str) -> Optional[Seen]:
    """None when there is no usable state: the next tick is a baseline."""
    try:
        with open(path) as fh:
            raw = json.load(fh)
        online = raw.get("online")
        return Seen(
            dict(raw["first_seen"]),
            list(raw.get("watch_online", [])),
            dict(raw.get("watch_alerted", {})),
            None if online is None else dict(online),
        )
    except (FileNotFoundError, json.JSONDecodeError, KeyError, TypeError):
        return None


def save_seen(path: str, seen: Seen) -> None:
    tmp_path = path + ".tmp"
    with open(tmp_path, "w") as fh:
        json.dump(asdict(seen), fh)
    os.replace(tmp_path, path)


class NewDeviceTracker:
    """One tick: decide, enrich what alerts, append to the ledger, persist, push.

    State is saved before any push, so a failure part-way through can lose a
    push but never repeat one every tick."""

    def __init__(
        self,
        state_file: str,
        ledger_file: str,
        presence_file: str,
        watch_macs: list[str],
        labels: dict[str, str],
        notifier: Notifier,
        logger: logging.Logger,
        probe: Probe = probe_device,
        vendor: VendorLookup = lookup_vendor,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Raises ValueError on a malformed MAC in `watch_macs` or `labels`."""
        self.state_file = state_file
        self.ledger_file = ledger_file
        self.presence_file = presence_file
        self.watch = frozenset(canonical_mac(m) for m in watch_macs)
        self.labels = {canonical_mac(m): label for m, label in labels.items()}
        self.notifier = notifier
        self.logger = logger
        self.probe = probe
        self.vendor = vendor
        self.clock = clock

    def track(self, clients: list[dict[str, Any]], now: Optional[float] = None) -> None:
        now = time.time() if now is None else now
        seen = load_seen(self.state_file)
        decision = decide(clients, seen, frozenset(self.labels), self.watch, now, WATCH_COOLDOWN_S)
        online = present(clients)
        self._log_presence(diff_presence(None if seen is None else seen.online, online), now)
        decision.seen.online = online
        alerting = {s.mac for s in decision.alerts}
        deadline = self.clock() + TICK_BUDGET_S
        records: list[dict[str, Any]] = []
        for sighting in decision.records:
            record = self._record(sighting, now)
            if sighting.mac in alerting:
                enrich = len(records) < MAX_ENRICHED_PER_TICK and self.clock() < deadline
                if enrich:
                    self._enrich(record, sighting.client)
                records.append(record)
            self._append(record)
            self.logger.info("New-device ledger: %s %s", sighting.reason, sighting.mac)
        save_seen(self.state_file, decision.seen)
        for record in records:
            self._push(record)

    def _append(self, record: dict[str, Any]) -> None:
        with open(self.ledger_file, "a") as fh:
            fh.write(json.dumps(record) + "\n")

    def _log_presence(self, events: list[PresenceEvent], now: float) -> None:
        if not events:
            return
        ts = _stamp(now)
        with open(self.presence_file, "a") as fh:
            for e in events:
                row = {"ts": ts, "mac": e.mac, "event": e.event, "ip": e.ip}
                fh.write(json.dumps({**row, "interface": e.interface}) + "\n")
        self.logger.info("Presence: %d event(s)", len(events))

    def _record(self, s: Sighting, now: float) -> dict[str, Any]:
        c = s.client
        record: dict[str, Any] = {
            "seen_at": _stamp(now),
            "reason": s.reason,
            "mac": s.mac,
            "random_mac": is_random_mac(s.mac),
            "label": self.labels.get(s.mac),
            "ssid": c.get("interface"),
            "band": c.get("connection_type"),
            "ip": c.get("ip"),
            "self_name": decode_name(c.get("name", "")),
            "deco_type": c.get("client_type"),
            "deco_unit": c.get("access_host"),
        }
        return record

    def _enrich(self, record: dict[str, Any], client: dict[str, Any]) -> None:
        """Vendor and probes, in place. Neither may fail the tick."""
        try:
            record["vendor"] = self.vendor(record["mac"])
        except Exception:
            record["vendor"] = None
        ip = client.get("ip")
        if ip and client.get("interface") != GUEST_INTERFACE:
            try:
                record["probe"] = self.probe(str(ip))
            except Exception as err:
                record["probe"] = {"error": str(err)}

    def _push(self, r: dict[str, Any]) -> None:
        head = "Watched device joined" if r["reason"] == "watch_join" else "New device"
        lines = [
            f'{head} on {r["ssid"]}: {r["label"]} ("{r["self_name"] or "?"}")'
            if r.get("label")
            else f'{head} on {r["ssid"]}: "{r["self_name"] or "?"}"',
            f"{r['mac']} · {r.get('vendor') or 'unknown vendor'} · {r['deco_type']}",
            f"{r['ip']} · {r['band']}",
        ]
        probe = r.get("probe") or {}
        found = {k: v for k, v in probe.items() if v}
        if found:
            lines.append(", ".join(f"{k}={v}" for k, v in found.items()))
        if r["reason"] == "watch_join" and r["ip"]:
            lines += [
                "",
                "Name its cloud server, on the wired host:",
                capture_command(r["ip"], r["mac"]),
            ]
        try:
            self.notifier.send_message("\n".join(lines), title=ALERT_TITLE, priority=0)
        except Exception as err:
            self.logger.error("Notifier raised: %s", err)
