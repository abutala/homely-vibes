#!/usr/bin/env python3
"""Check `isolated_macs` against what the host can reach; rides on the gatekeeper tick.

Probes every online client the tick already read (no extra Deco login), except on guest,
which is isolated by design. The rules are in `isolation_policy.py`. Runs after the Deco
admin lock is released: the probes need no Deco access.

Pushes carry MAC, IP and SSID only; so does the cron log.
"""

import concurrent.futures
import json
import logging
import os
import subprocess
import sys
import time
from dataclasses import asdict
from typing import Any, Callable

from lib.notifications import Notifier
from NetworkCheck.gatekeeper_policy import canonical_mac
from NetworkCheck.isolation_policy import (
    ISOLATION_LOST,
    Alert,
    Track,
    assess,
)
from NetworkCheck.presence import present

ALERT_TITLE = "Client isolation"
GUEST_INTERFACE = "guest"
PING_TIMEOUT_S = 1
# Between ticks the host's ARP entry for a client sits STALE. The ping moves it to DELAY,
# and the kernel sends its unicast ARP probe only after delay_first_probe_time (5 s). Read
# the entry before then and an ARP-answering device that drops ping reads as silent.
ARP_PROBE_WAIT_S = 6.0
# Each silent client costs ping + the ARP wait (~7 s), so probe many at once.
MAX_PROBES_AT_ONCE = 32
# isolation_lost: a security setting lapsed, act within hours. unlisted_isolated: the
# config copy drifted from the app, fix when convenient.
PRIORITY = {ISOLATION_LOST: 1}
DEFAULT_PRIORITY = -1

Reach = Callable[[str], bool]


def _ping(ip: str) -> bool:
    wait = ["-W", str(PING_TIMEOUT_S)] if sys.platform.startswith("linux") else ["-t", "1"]
    cmd = ["ping", "-c", "1", *wait, ip]
    try:
        return subprocess.run(cmd, capture_output=True, timeout=5, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def neighbour_confirmed(ip_neigh: str) -> bool:
    """True when `ip neigh show <ip>` says REACHABLE: the client answered ARP within the
    kernel's reachable time. Read after the probe cycle, STALE, DELAY, PROBE, FAILED and
    INCOMPLETE all mean no answer."""
    return "REACHABLE" in ip_neigh.split()


def _ip_neigh(ip: str) -> str:
    """Linux only: without `ip` (macOS) the OSError reads as no entry."""
    try:
        return subprocess.run(
            ["ip", "neigh", "show", ip], capture_output=True, text=True, timeout=5, check=False
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def reachable(
    ip: str,
    ping: Callable[[str], bool] = _ping,
    neigh: Callable[[str], str] = _ip_neigh,
    sleep: Callable[[float], None] = time.sleep,
    arp_wait_s: float = ARP_PROBE_WAIT_S,
) -> bool:
    """Answers ping, or ARP when it drops ping. The ping makes the kernel ARP for it;
    on a failed ping, wait out the kernel's probe delay before reading the entry."""
    if ping(ip):
        return True
    sleep(arp_wait_s)
    return neighbour_confirmed(neigh(ip))


def probe_targets(clients: list[dict[str, Any]]) -> dict[str, str]:
    """MAC -> IP of each online client to probe: has an IP, not on guest."""
    rows = present(clients)
    return {
        mac: str(row["ip"])
        for mac, row in rows.items()
        if row.get("ip") and row.get("interface") != GUEST_INTERFACE
    }


def load_tracks(path: str) -> dict[str, Track]:
    try:
        with open(path) as fh:
            raw = json.load(fh)
        return {mac: Track(**t) for mac, t in raw.items()}
    except (FileNotFoundError, json.JSONDecodeError, TypeError, AttributeError):
        return {}


def save_tracks(path: str, tracks: dict[str, Track]) -> None:
    tmp_path = path + ".tmp"
    with open(tmp_path, "w") as fh:
        json.dump({mac: asdict(t) for mac, t in tracks.items()}, fh)
    os.replace(tmp_path, path)


def message(alert: Alert, ip: str, interface: str) -> str:
    where = f"{alert.mac} · {ip} · {interface}"
    if alert.verdict == ISOLATION_LOST:
        return (
            f"Isolation lost: {where}\n"
            "Listed in isolated_macs, but it answers the host.\n"
            "Isolate it again in the Deco app, or drop it from the list."
        )
    return (
        f"Probably isolated: {where}\n"
        "Online, but silent to ARP and ping, and not in isolated_macs.\n"
        "If the Deco app isolates it, add it to isolated_macs."
    )


class IsolationCheck:
    """One tick: probe, assess, persist, push. State is saved before any push."""

    def __init__(
        self,
        state_file: str,
        isolated_macs: list[str],
        notifier: Notifier,
        logger: logging.Logger,
        reach: Reach = reachable,
    ) -> None:
        """Raises ValueError on a malformed MAC in `isolated_macs`."""
        self.state_file = state_file
        self.isolated = frozenset(canonical_mac(m) for m in isolated_macs)
        self.notifier = notifier
        self.logger = logger
        self.reach = reach

    def check(self, clients: list[dict[str, Any]], now: float) -> list[Alert]:
        targets = probe_targets(clients)
        answered = self._probe(targets)
        result = assess(answered, self.isolated, load_tracks(self.state_file), now)
        save_tracks(self.state_file, result.tracks)
        if result.blind:
            self.logger.warning(
                "Isolation check: only %d of %d clients answered; host cannot probe, skipped",
                sum(answered.values()),
                len(answered),
            )
            return []
        for mac in result.cleared:
            self.logger.info("Isolation check: %s matches isolated_macs again", mac)
        rows = present(clients)
        for alert in result.alerts:
            row = rows.get(alert.mac, {})
            self.logger.warning("Isolation check: %s %s", alert.verdict, alert.mac)
            text = message(alert, str(row.get("ip")), str(row.get("interface")))
            self._send(text, PRIORITY.get(alert.verdict, DEFAULT_PRIORITY))
        return result.alerts

    def _probe(self, targets: dict[str, str]) -> dict[str, bool]:
        if not targets:
            return {}
        workers = min(MAX_PROBES_AT_ONCE, len(targets))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            hits = pool.map(lambda item: (item[0], self._safe_reach(item[1])), targets.items())
            return dict(hits)

    def _safe_reach(self, ip: str) -> bool:
        try:
            return self.reach(ip)
        except Exception as err:
            self.logger.error("Isolation probe of %s raised: %s", ip, err)
            return False

    def _send(self, text: str, priority: int) -> None:
        try:
            self.notifier.send_message(text, title=ALERT_TITLE, priority=priority)
        except Exception as err:
            self.logger.error("Notifier raised: %s", err)
