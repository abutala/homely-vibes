#!/usr/bin/env python3
"""Watch given Deco clients: one timestamped status line per poll, or each full row once.

    python -m NetworkCheck.deco_watch [--once] [--interval 5] MAC [MAC ...]

Each line shows every MAC as `ONLINE ip interface up/down x/y` or `offline`. A failed read
prints one line and the poll goes on; Ctrl-C stops it. Read-only: it changes nothing.

A Deco read takes 2-5 s, so the interval floor is 5 s. The admin account holds one session
at a time, so each poll takes the shared Deco admin lock and skips when a cron job holds it,
rather than evict that job's session. `--once` prints device names: run it by hand only.
"""

import argparse
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any, Optional

from lib.config import get_config
from lib.file_lock import LockTimeoutError
from NetworkCheck.common import deco_admin_lock
from NetworkCheck.deco_client import DecoClient
from NetworkCheck.gatekeeper_policy import canonical_mac

MIN_INTERVAL_S = 5.0
# Wait this long for the admin lock, then skip the poll: a cron job holds it for a whole
# tick, and a longer wait would stall the watch instead of saying so.
LOCK_WAIT_S = 0.5
BUSY = "skipped: another script holds the Deco admin session"

Read = Callable[[], list[dict[str, Any]]]


def _by_mac(clients: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Online rows keyed by canonical MAC. A row with a malformed MAC is skipped."""
    rows = {}
    for c in clients:
        try:
            mac = canonical_mac(c.get("mac"))
        except ValueError:
            continue
        if c.get("online", True):
            rows[mac] = c
    return rows


def status_line(clients: list[dict[str, Any]], macs: list[str]) -> str:
    """One line: each MAC online (with IP, SSID and traffic) or offline."""
    rows = _by_mac(clients)
    parts = []
    for mac in macs:
        c = rows.get(mac)
        if c is None:
            parts.append(f"{mac}: offline")
        else:
            parts.append(
                f"{mac}: ONLINE {c.get('ip')} {c.get('interface')} "
                f"up/down {c.get('up_speed')}/{c.get('down_speed')}"
            )
    return " | ".join(parts)


def full_rows(clients: list[dict[str, Any]], macs: list[str]) -> list[str]:
    """Each MAC's full Deco row, in the order asked, or `<mac>: offline`."""
    rows = _by_mac(clients)
    return [str(rows[m]) if m in rows else f"{m}: offline" for m in macs]


def watch(
    read: Read,
    macs: list[str],
    interval: float,
    say: Callable[[str], None],
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    stamp: Callable[[], str] = lambda: datetime.now().strftime("%H:%M:%S"),
    polls: Optional[int] = None,
) -> None:
    """Poll every `interval` seconds, start to start, `polls` times (None: forever)."""
    done = 0
    while polls is None or done < polls:
        started = clock()
        when = stamp()
        try:
            say(f"{when}  {status_line(read(), macs)}")
        except LockTimeoutError:
            say(f"{when}  {BUSY}")
        except Exception as err:
            # Broad on purpose: one failed read is one line; the watch goes on.
            say(f"{when}  read failed: {err}")
        done += 1
        if polls is None or done < polls:
            sleep(max(0.0, interval - (clock() - started)))


def once(read: Read, macs: list[str], say: Callable[[str], None]) -> int:
    """Print each full row once. Returns the exit code: 1 when the read was skipped or
    failed, with one line saying why."""
    try:
        rows = full_rows(read(), macs)
    except LockTimeoutError:
        say(BUSY)
        return 1
    except Exception as err:
        say(f"read failed: {err}")
        return 1
    say("\n".join(rows))
    return 0


def _locked_reader(deco: DecoClient, lock_wait_s: float) -> Read:
    def read() -> list[dict[str, Any]]:
        with deco_admin_lock(timeout_s=lock_wait_s):
            return deco.list_clients()

    return read


def _say(line: str) -> None:
    print(line, flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("macs", nargs="+", metavar="MAC")
    parser.add_argument("--once", action="store_true", help="print each full row once and exit")
    parser.add_argument("--interval", type=float, default=MIN_INTERVAL_S)
    args = parser.parse_args()
    if args.interval < MIN_INTERVAL_S:
        parser.error(f"--interval must be at least {MIN_INTERVAL_S:g} s: a Deco read takes 2-5 s")
    try:
        macs = [canonical_mac(m) for m in args.macs]
    except ValueError as err:
        parser.error(str(err))
    wd = get_config().network_check.uplink_watchdog
    deco = DecoClient(wd.deco_host, wd.deco_username, wd.deco_password)
    read = _locked_reader(deco, LOCK_WAIT_S)
    if args.once:
        raise SystemExit(once(read, macs, _say))
    try:
        watch(read, macs, args.interval, _say)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
