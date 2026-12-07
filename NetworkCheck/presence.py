#!/usr/bin/env python3
"""Which clients came online or went offline since the last tick. Pure: no I/O.

The Deco lists online clients only, so a MAC that drops out of the list went
offline. The new-device tracker writes the events to `client_presence.jsonl`, from
the client list the gatekeeper tick already read: no second Deco login. The
resolution is one cron tick, so a device that drops out and back between two
ticks leaves no event.
"""

from dataclasses import dataclass
from typing import Any, Optional

from NetworkCheck.gatekeeper_policy import canonical_mac

# MAC -> {"ip": ..., "interface": ...} as last seen online.
Present = dict[str, dict[str, Any]]


@dataclass(frozen=True)
class PresenceEvent:
    mac: str
    event: str  # "online" or "offline"
    ip: Optional[str]
    interface: Optional[str]


def present(clients: list[dict[str, Any]]) -> Present:
    """The online clients of one Deco read, keyed by canonical MAC. A row with a
    missing or malformed MAC is skipped, so one bad row cannot fail the whole tick."""
    rows: Present = {}
    for c in clients:
        if not c.get("online", True):
            continue
        try:
            mac = canonical_mac(c.get("mac"))
        except ValueError:
            continue
        rows[mac] = {"ip": c.get("ip"), "interface": c.get("interface")}
    return rows


def diff_presence(last: Optional[Present], now: Present) -> list[PresenceEvent]:
    """One event per MAC that changed. `last` is None on the first tick: no events,
    since nothing says when those clients joined. An offline event carries the IP and
    interface the client had when last seen."""
    if last is None:
        return []
    events = [
        PresenceEvent(mac, "online", row.get("ip"), row.get("interface"))
        for mac, row in sorted(now.items())
        if mac not in last
    ]
    events += [
        PresenceEvent(mac, "offline", row.get("ip"), row.get("interface"))
        for mac, row in sorted(last.items())
        if mac not in now
    ]
    return events
