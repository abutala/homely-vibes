#!/usr/bin/env python3
"""IoT gatekeeper -- keep unknown devices off the Deco's guarded networks.

The IoT SSID's password is old and widely shared, and it cannot change: the IoT
devices are too hard to re-provision. So the MAC is the credential. Every tick
reads the client list and blocks any device on an enforced network
(`enforce_interfaces`, by default IoT only) whose MAC is not on the allowlist.
On a shadow network (`shadow_interfaces`) it only pushes what it would block, so
a network can be watched before it is enforced. Other networks are never
touched. After a clean
read, the tick also re-applies the Deco client labels (`deco_names.py`) on every
network: labels only, no access change.

The Deco's own Allow List cannot do this: it covers every SSID except guest at
once, with no shadow mode, so main could not be watched before it is enforced.

Layout:
    gatekeeper_policy.py -- who to block; pure and testable
    deco_names.py        -- client labels from config, re-applied each tick
    new_devices.py       -- ledger of first joins on every SSID, from the same read
    isolation_check.py   -- isolated_macs against what the host can reach, same read
    deco_log.py          -- a copy of the Deco's own log each tick, on the same login
    deco_restart.py      -- a push when the Deco restarts, from the host's kernel log
    deco_client.py       -- the Deco local admin API (blocklist verbs)
    common.py            -- notifier, invocation banner, shared Deco admin lock

Deployment: cron runs `check` every few minutes, offset from the watchdog.
"""

import argparse
import json
import logging
import os
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Mapping, Optional, Protocol
from urllib.parse import urlsplit

from lib.config import DecoLogConfig, IotGatekeeperConfig, get_config
from lib.file_lock import LockTimeoutError
from lib.logger import get_logger
from lib.notifications import Notifier
from NetworkCheck.common import deco_admin_lock, log_invocation, network_notifier
from NetworkCheck.deco_client import DecoAPIError, DecoAuthError, DecoClient, DecoLoad
from NetworkCheck.deco_log import LogReader, save_deco_log
from NetworkCheck.deco_restart import QueryTimes, RestartWatch, journal_query_times
from NetworkCheck.deco_names import NameControl, canonical_names, sync_names
from NetworkCheck.isolation_check import IsolationCheck
from NetworkCheck.new_devices import NewDeviceTracker
from NetworkCheck.gatekeeper_policy import (
    IOT_INTERFACE,
    KNOWN_INTERFACES,
    Plan,
    canonical_allowlist,
    canonical_mac,
    decode_name,
    plan_blocks,
)

ALERT_TITLE = "IoT Gatekeeper"
ISOLATION_STATE_FILE = "isolation_check_state.json"
NOTICE_INTERVAL_S = 86400
AUTH_PAUSE_S = 3600
# The Deco times out on ~2% of reads and never twice in a row (Logbook), and
# each read already retries three times. Three failed ticks is a real fault.
READ_FAILURES_BEFORE_ALERT = 3
MAX_NAME_CHARS = 40


class GateControl(Protocol):
    """The slice of `DecoClient` the gatekeeper needs."""

    def list_clients(self) -> list[dict[str, Any]]: ...

    def list_blocked(self) -> list[dict[str, Any]]: ...

    def block(self, mac: str, name: str, client_type: str) -> None: ...

    def unblock(self, macs: list[str]) -> None: ...

    def load(self) -> DecoLoad: ...


@dataclass
class GatekeeperState:
    """What survives between cron ticks."""

    read_failures: int = 0
    # A failed login stops the job for an hour. One failure per tick after a
    # password change could otherwise use up the router's login attempts and
    # lock out the watchdog too.
    auth_paused_until: Optional[float] = None
    # Notice key -> when it was last sent. One notice per key per day.
    notices: dict[str, float] = field(default_factory=dict)
    # MAC -> when this job blocked it. A MAC that leaves the Deco blocklist
    # without this job unblocking it was unblocked by hand in the Deco app.
    blocked_by_us: dict[str, float] = field(default_factory=dict)
    # MAC -> when it was unblocked by hand. Treated as allowed until it is in
    # allowed_macs, so the Deco app is the undo for a wrong block.
    released: dict[str, float] = field(default_factory=dict)
    # Load readings in a row with the Deco master's CPU or memory over its limit.
    high_load_ticks: int = 0


def load_state(path: str) -> GatekeeperState:
    try:
        with open(path) as fh:
            raw = json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        return GatekeeperState()
    if not isinstance(raw, dict):
        return GatekeeperState()
    known = {f.name for f in fields(GatekeeperState)}
    return GatekeeperState(**{k: v for k, v in raw.items() if k in known})


def save_state(path: str, state: GatekeeperState) -> None:
    tmp_path = path + ".tmp"
    with open(tmp_path, "w") as fh:
        json.dump(asdict(state), fh)
    os.replace(tmp_path, path)


def describe(client: dict[str, Any]) -> str:
    """MAC and device type only, for logs. Client names are household data and
    stay out of the cron log, as in the watchdog's census."""
    return f"{canonical_mac(client['mac'])} ({client.get('client_type', '?')})"


def push_label(client: dict[str, Any], labels: Optional[Mapping[str, str]] = None) -> str:
    """Our saved label (`labels`, canonical MAC keys) when the MAC has one, then the device's
    self-reported name, then MAC and type. For a push only.

    The device picks its own name, so it can claim anything; the MAC stays the
    identity. Quotes and control characters are dropped and the name is cut.
    The saved label is ours, so it leads, unquoted.
    """
    mac = canonical_mac(client["mac"])
    saved = (labels or {}).get(mac)
    raw = decode_name(client.get("name", "")).replace('"', "'")
    name = "".join(ch for ch in raw if ch.isprintable()).strip()
    if len(name) > MAX_NAME_CHARS:
        name = name[:MAX_NAME_CHARS] + "…"
    ident = f"{mac} · {client.get('client_type', '?')}"
    lines = ([saved] if saved else []) + ([f'"{name}"'] if name else []) + [ident]
    return "\n".join(lines)


class IotGatekeeper:
    """Runs one tick: read, decide, block, alert, persist."""

    def __init__(
        self,
        cfg: IotGatekeeperConfig,
        deco: GateControl,
        notifier: Notifier,
        logger: logging.Logger,
        state_file: str,
        labels: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.cfg = cfg
        # Canonical MAC -> our saved label (`deco_names`), to name a device in a
        # push. Raises ValueError on a bad MAC or a blank label, at start, not mid-tick.
        self.labels = canonical_names(labels)
        self.deco = deco
        self.notifier = notifier
        self.logger = logger
        self.state_file = state_file
        self.state = load_state(state_file)
        # Every client from this tick's clean read, on every SSID; empty until
        # one. The new-device ledger reads it, so it costs no second Deco read.
        self.clients: list[dict[str, Any]] = []

    def check_once(self, now: Optional[float] = None, dry_run: bool = False) -> list[str]:
        """One cron tick. Returns the MACs blocked (or, in a dry run, that would be)."""
        now = time.time() if now is None else now
        paused = self.state.auth_paused_until
        if paused is not None and now < paused:
            self.logger.info("Paused after a failed login until %s", time.ctime(paused))
            return []
        try:
            plan = self._plan(now, dry_run)
            if plan is None:
                return []
            self._check_load(now, dry_run)
            return self._apply(plan, now, dry_run)
        finally:
            # A dry run must not pause or reset the live job's counters.
            if not dry_run:
                self._prune_notices(now)
                save_state(self.state_file, self.state)

    def _plan(self, now: float, dry_run: bool) -> Optional[Plan]:
        # Parsed per tick, not at start: `snapshot` and `unblock` -- the fix
        # for a wrong block -- must still run when the allowlist is malformed.
        try:
            allowed = canonical_allowlist(list(self.cfg.allowed_macs))
        except ValueError as err:
            self._notice("allowlist", f"Blocked nothing: bad allowed_macs: {err}", 1, now, dry_run)
            return None
        try:
            clients = self.deco.list_clients()
            blocked = frozenset(canonical_mac(e["mac"]) for e in self.deco.list_blocked())
            self._note_releases(blocked, allowed, now, dry_run)
            allowed = allowed | frozenset(self.state.released)
            # Inside the guard: a client row with an unparsable MAC must count
            # as a failed read and alert, not crash every tick in silence.
            plan = plan_blocks(
                clients,
                allowed,
                blocked,
                self.cfg.max_blocks_per_tick,
                frozenset(self.cfg.enforce_interfaces),
                frozenset(self.cfg.shadow_interfaces),
                self.cfg.max_unknown_share,
            )
        except DecoAuthError as err:
            self.state.auth_paused_until = now + AUTH_PAUSE_S
            self._notice("auth", f"Deco login failed; paused for an hour: {err}", 0, now, dry_run)
            return None
        except Exception as err:
            # Broad on purpose: block nothing on any read we cannot trust.
            self.state.read_failures += 1
            self.logger.error("Deco read failed (%d in a row): %s", self.state.read_failures, err)
            if self.state.read_failures >= READ_FAILURES_BEFORE_ALERT:
                self._notice(
                    "read",
                    f"Cannot read the Deco for {self.state.read_failures} ticks: {err}",
                    1,
                    now,
                    dry_run,
                )
            return None

        self.state.read_failures = 0
        self.state.auth_paused_until = None
        self.clients = clients
        return plan

    def _apply(self, plan: Plan, now: float, dry_run: bool) -> list[str]:
        """One push per device: a short message each, never a list to scan."""
        self._report_shadow(plan, now, dry_run)
        for client in plan.shared:
            self._notice(
                f"shared:{canonical_mac(client['mac'])}",
                f"Not blocked, also on another network: {describe(client)}",
                0,
                now,
                dry_run,
                push=f"{push_label(client, self.labels)}\n\nNot blocked: also on another network,\n"
                "and the Deco block is mesh-wide.",
            )
        if plan.refusal:
            for client in plan.strangers:
                self._notice(
                    f"refusal:{canonical_mac(client['mac'])}",
                    f"Not blocked: {plan.refusal}: {describe(client)}",
                    1,
                    now,
                    dry_run,
                    push=f"{push_label(client, self.labels)}\n\nNot blocked: {plan.refusal}.",
                )
            if not plan.strangers:
                self._notice("refusal", f"Blocked nothing: {plan.refusal}", 1, now, dry_run)
            return []

        done: list[str] = []
        for client in plan.to_block:
            mac = canonical_mac(client["mac"])
            if dry_run:
                self.logger.info("Dry run -- would block %s", describe(client))
                done.append(mac)
                continue
            try:
                self.deco.block(
                    mac, str(client.get("name", "")), str(client.get("client_type", ""))
                )
            except DecoAPIError as err:
                self._notice(
                    f"block:{mac}",
                    f"Block of {describe(client)} failed: {err}",
                    1,
                    now,
                    dry_run,
                    push=f"{push_label(client, self.labels)}\n\nBlock failed: {err}",
                )
                break
            self.logger.info("Blocked %s", describe(client))
            self.state.blocked_by_us[mac] = now
            self._send(
                f"{push_label(client, self.labels)}\n\nBlocked on the {client.get('interface')} Wi-Fi.\n"
                "Undo: unblock it in the Deco app\n"
                "(Blocked clients). It then stays allowed.",
                0,
            )
            done.append(mac)
        return done

    def _check_load(self, now: float, dry_run: bool) -> None:
        """Log the Deco master's load on the same login; push once it stays high.
        Our own log is the only record: the Deco's shows no load. A failed
        read is logged only: it must never stop the gating."""
        try:
            load = self.deco.load()
        except Exception as err:
            self.logger.error("Deco load read failed: %s", err)
            self.state.high_load_ticks = 0
            return
        reading = f"cpu {load.cpu:.0%} mem {load.mem:.0%}"
        self.logger.info("Deco load: %s", reading)
        high = load.cpu >= self.cfg.cpu_alert or load.mem >= self.cfg.mem_alert
        self.state.high_load_ticks = self.state.high_load_ticks + 1 if high else 0
        if self.state.high_load_ticks >= self.cfg.load_alert_ticks:
            self._notice(
                "load",
                f"Deco busy for {self.state.high_load_ticks} ticks: {reading}",
                1,
                now,
                dry_run,
            )

    def _note_releases(
        self, blocked: frozenset[str], allowed: frozenset[str], now: float, dry_run: bool
    ) -> None:
        """Honour an unblock done by hand in the Deco app: stop blocking that MAC
        and push once. Drop a released MAC once it is in allowed_macs."""
        for mac in [m for m in self.state.blocked_by_us if m not in blocked]:
            del self.state.blocked_by_us[mac]
            self.state.released[mac] = now
            self.logger.info("Unblocked by hand in the Deco app: %s", mac)
            if not dry_run:
                saved = self.labels.get(mac)
                self._send(
                    (f"{saved}\n" if saved else "")
                    + f"{mac}\n\nUnblocked in the Deco app. It stays allowed.\n"
                    f'To keep it allowed for good, add to allowed_macs:\n- "{mac}"',
                    0,
                )
        for mac in [m for m in self.state.released if m in allowed]:
            del self.state.released[mac]

    def _report_shadow(self, plan: Plan, now: float, dry_run: bool) -> None:
        """Push each shadow stranger once a day; past the cap, one summary instead,
        since that many is more likely a stale allowlist than intruders."""
        for client in plan.shadow:
            self.logger.info("Shadow stranger %s on %s", describe(client), client.get("interface"))
        if len(plan.shadow) > self.cfg.max_blocks_per_tick:
            self._notice(
                "shadow",
                f"{len(plan.shadow)} unknown devices on shadow networks; is allowed_macs complete?",
                0,
                now,
                dry_run,
            )
            return
        for client in plan.shadow:
            mac = canonical_mac(client["mac"])
            self._notice(
                f"shadow:{mac}",
                f"Shadow: would block {describe(client)} on {client.get('interface')}",
                0,
                now,
                dry_run,
                push=f"{push_label(client, self.labels)}\n\nWould block on the {client.get('interface')} Wi-Fi"
                " (shadow mode).\nIf it is ours, add it to allowed_macs.",
            )

    def _notice(
        self,
        key: str,
        message: str,
        priority: int,
        now: float,
        dry_run: bool,
        push: Optional[str] = None,
    ) -> None:
        """Log `message` every time; push `push` (default `message`) at most once
        a day per key, never in a dry run. `push` may carry device names."""
        self.logger.warning(message)
        if dry_run or now - self.state.notices.get(key, 0) < NOTICE_INTERVAL_S:
            return
        if self._send(message if push is None else push, priority):
            self.state.notices[key] = now

    def config_notice(self, key: str, message: str, now: Optional[float] = None) -> None:
        """A P1 config fault from outside the tick: pushed at most once a day."""
        now = time.time() if now is None else now
        self._notice(f"config:{key}", message, 1, now, dry_run=False)
        save_state(self.state_file, self.state)

    def _prune_notices(self, now: float) -> None:
        self.state.notices = {
            k: ts for k, ts in self.state.notices.items() if now - ts < NOTICE_INTERVAL_S
        }

    def _send(self, message: str, priority: int) -> bool:
        try:
            return self.notifier.send_message(message, title=ALERT_TITLE, priority=priority)
        except Exception as err:
            self.logger.error("Notifier raised: %s", err)
            return False

    def snapshot(self, interface: str = IOT_INTERFACE) -> list[str]:
        """One network's wireless clients as allowlist lines, for the operator to prune.
        Wired clients are left out: the gatekeeper never blocks them.

        Interactive only: this prints device names, so never run it from cron.
        """
        clients = [
            c
            for c in self.deco.list_clients()
            if c.get("interface") == interface and c.get("connection_type") != "wired"
        ]
        lines = [
            f"# {len(clients)} client(s) on the {interface} network. Delete what is not yours."
        ]
        for c in sorted(clients, key=lambda c: (str(c.get("client_type")), str(c.get("mac")))):
            lines.append(
                f'- "{canonical_mac(c["mac"])}"  # {c.get("client_type", "?")}: '
                f"{decode_name(c.get('name', ''))}"
            )
        return lines

    def unblock(self, raw_mac: str) -> str:
        """Unblock and keep it allowed until it is in allowed_macs."""
        mac = canonical_mac(raw_mac)
        self.deco.unblock([mac])
        self.state.blocked_by_us.pop(mac, None)
        self.state.released[mac] = time.time()
        save_state(self.state_file, self.state)
        return mac


def _deco() -> DecoClient:
    wd = get_config().network_check.uplink_watchdog
    return DecoClient(wd.deco_host, wd.deco_username, wd.deco_password)


def _build(logger: logging.Logger, deco: DecoClient) -> IotGatekeeper:
    cfg = get_config()
    gk = cfg.network_check.iot_gatekeeper
    state_file = os.path.join(cfg.paths.logging_dir, gk.state_file)
    try:
        labels = canonical_names(cfg.network_check.deco_names)
    except ValueError as err:
        logger.error("Push labels off: bad deco_names: %s", err)
        labels = {}
    return IotGatekeeper(gk, deco, network_notifier(), logger, state_file, labels)


def _run(args: argparse.Namespace, logger: logging.Logger) -> Optional[IotGatekeeper]:
    """The gatekeeper after a live `check`, for the new-device ledger; else None."""
    deco = _deco()
    gatekeeper = _build(logger, deco)
    if args.command == "snapshot":
        for line in gatekeeper.snapshot(args.interface):
            print(line)
    elif args.command == "unblock":
        print(f"Unblocked {gatekeeper.unblock(args.mac)}")
    elif not gatekeeper.cfg.enabled and not args.dry_run:
        logger.info("Gatekeeper disabled in config; nothing to do")
    else:
        done = gatekeeper.check_once(dry_run=args.dry_run)
        print(f"{'would block' if args.dry_run else 'blocked'}={len(done)}")
        cfg = get_config()
        network = cfg.network_check
        _sync_labels(deco, gatekeeper.state, network.deco_names, logger, args.dry_run)
        _save_log(
            deco,
            gatekeeper.state,
            network.deco_log,
            cfg.paths.logging_dir,
            logger,
            args.dry_run,
        )
        if not args.dry_run:
            return gatekeeper
    return None


def _read_cleanly(state: GatekeeperState) -> bool:
    """Whether this tick's Deco read worked. While the login is paused or reads
    fail, another login would add to the failed attempts and hold the lock longer."""
    return state.auth_paused_until is None and not state.read_failures


def _save_log(
    deco: LogReader,
    state: GatekeeperState,
    cfg: DecoLogConfig,
    logging_dir: str,
    logger: logging.Logger,
    dry_run: bool,
) -> None:
    """Save the Deco's own log on the same login, last, so it never delays a block."""
    if dry_run or not _read_cleanly(state):
        return
    save_deco_log(deco, Path(logging_dir) / cfg.folder, cfg.keep_days, time.time(), logger)


def _check_restart(
    cfg: DecoLogConfig,
    logging_dir: str,
    query_times: QueryTimes,
    notifier: Notifier,
    logger: logging.Logger,
) -> None:
    """Push when the Deco restarted. Takes no gatekeeper state: it must run after a
    failed Deco read too, since a restart is what fails one. Any failure is logged only."""
    if not cfg.restart_alert:
        return
    try:
        state_file = os.path.join(logging_dir, cfg.state_file)
        RestartWatch(state_file, query_times, notifier, logger).check(time.time())
    except Exception as err:
        logger.error("Deco restart check failed: %s", err)


def _track_new_devices(gatekeeper: IotGatekeeper, logger: logging.Logger) -> None:
    """Record first joins on every SSID, after the Deco admin lock is released:
    the probes need no Deco access and must not hold up the watchdog. Only after
    a clean read (`clients` is empty otherwise). Never alters access. A bad MAC
    in its config pushes once a day; any other failure is logged only."""
    cfg = get_config()
    devices = cfg.network_check.new_devices
    if not devices.enabled or not gatekeeper.clients:
        return
    try:
        tracker = NewDeviceTracker(
            state_file=os.path.join(cfg.paths.logging_dir, devices.state_file),
            ledger_file=os.path.join(cfg.paths.logging_dir, devices.ledger_file),
            presence_file=os.path.join(cfg.paths.logging_dir, devices.presence_file),
            watch_macs=list(devices.watch_macs),
            labels=dict(cfg.network_check.deco_names or {}),
            notifier=network_notifier(),
            logger=logger,
        )
    except ValueError as err:
        gatekeeper.config_notice("new_devices", f"New-device ledger off: bad MAC in config: {err}")
        return
    try:
        tracker.track(gatekeeper.clients)
    except Exception as err:
        logger.error("New-device ledger failed: %s", err)


def _check_isolation(gatekeeper: IotGatekeeper, logger: logging.Logger) -> None:
    """Probe every online client against `isolated_macs`, after the Deco admin lock
    is released and only after a clean read. A bad MAC in the list pushes once a
    day; any other failure is logged only."""
    if not gatekeeper.clients:
        return
    cfg = get_config()
    try:
        check = IsolationCheck(
            state_file=os.path.join(cfg.paths.logging_dir, ISOLATION_STATE_FILE),
            isolated_macs=list(cfg.network_check.isolated_macs),
            notifier=network_notifier(),
            logger=logger,
        )
    except ValueError as err:
        gatekeeper.config_notice("isolated_macs", f"Isolation check off: bad MAC: {err}")
        return
    try:
        check.check(gatekeeper.clients, time.time())
    except Exception as err:
        logger.error("Isolation check failed: %s", err)


def _sync_labels(
    deco: NameControl,
    state: GatekeeperState,
    labels: Optional[dict[str, str]],
    logger: logging.Logger,
    dry_run: bool,
) -> None:
    """Re-apply `deco_names` on the same login, so a device that was offline gets
    its label on the first tick after it reconnects. Labels are cosmetic: a
    failure is logged and retried next tick, never alerted."""
    if not _read_cleanly(state):
        return
    try:
        wanted = canonical_names(labels)
        if wanted:
            sync_names(deco, wanted, logger, dry_run=dry_run)
    except Exception as err:
        logger.error("Deco label sync failed: %s", err)


def main() -> None:
    parser = argparse.ArgumentParser(description="Block unknown MACs on guarded Deco networks")
    parser.add_argument("command", choices=["check", "snapshot", "unblock"])
    parser.add_argument("mac", nargs="?", help="MAC address, for unblock")
    parser.add_argument("--dry-run", action="store_true", help="Decide and log, never block")
    parser.add_argument(
        "--interface",
        default=IOT_INTERFACE,
        choices=sorted(KNOWN_INTERFACES),
        help="Network for snapshot",
    )
    args = parser.parse_args()
    if args.command == "unblock" and not args.mac:
        parser.error("unblock needs a MAC")

    logger = get_logger(__name__)
    log_invocation(logger)
    try:
        with deco_admin_lock():
            gatekeeper = _run(args, logger)
    except LockTimeoutError:
        logger.warning("Another script holds the Deco admin session; skipping this tick")
        if args.command != "check":
            raise SystemExit(f"{args.command}: the Deco admin session is busy; try again") from None
        return
    if gatekeeper is not None:
        cfg = get_config()
        network = cfg.network_check
        router_ip = urlsplit(network.uplink_watchdog.deco_host).hostname or ""
        _check_restart(
            network.deco_log,
            cfg.paths.logging_dir,
            journal_query_times(router_ip),
            network_notifier(),
            logger,
        )
        _track_new_devices(gatekeeper, logger)
        _check_isolation(gatekeeper, logger)


if __name__ == "__main__":
    main()
