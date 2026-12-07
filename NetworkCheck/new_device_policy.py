#!/usr/bin/env python3
"""Which Deco clients the new-device ledger records, and which it alerts on.
Pure: no network, no clock, no I/O.

Every client never seen before is recorded, on all three SSIDs. Only a new
fixed vendor MAC with no label alerts: a random (private) MAC is a phone or a
laptop that makes a new one per network, and alerting on those is noise. A MAC
on the watch list is recorded each time it joins, and alerts at most once per
`watch_cooldown_s`: a sleepy ESP board drops out and back every few ticks. The first
run has no history, so it records everything online as a silent baseline.
"""

from dataclasses import dataclass, field
from typing import Any, Optional

from NetworkCheck.gatekeeper_policy import canonical_mac
from NetworkCheck.presence import Present

# Bit 1 of the first octet: set on a locally administered address, which is
# what Private Wi-Fi Address on iOS, Android and macOS hands out.
_LOCAL_BIT = 0x02


def is_random_mac(mac: str) -> bool:
    return bool(int(canonical_mac(mac)[:2], 16) & _LOCAL_BIT)


@dataclass
class Seen:
    """What survives between ticks: when each MAC was first seen, which watched
    MACs were online on the last tick, when each watched MAC last alerted, and
    every client online on the last tick (None before the first presence tick)."""

    first_seen: dict[str, float] = field(default_factory=dict)
    watch_online: list[str] = field(default_factory=list)
    watch_alerted: dict[str, float] = field(default_factory=dict)
    online: Optional[Present] = None


@dataclass(frozen=True)
class Sighting:
    mac: str
    reason: str  # "baseline", "new" or "watch_join"
    client: dict[str, Any]


@dataclass(frozen=True)
class Decision:
    records: list[Sighting]
    alerts: list[Sighting]
    seen: Seen


def decide(
    clients: list[dict[str, Any]],
    seen: Optional[Seen],
    labelled: frozenset[str],
    watch: frozenset[str],
    now: float = 0.0,
    watch_cooldown_s: float = 0.0,
) -> Decision:
    """One tick's records and alerts. `seen` is None on the very first run."""
    online = {canonical_mac(c["mac"]): c for c in clients if c.get("mac") and c.get("online", True)}
    if seen is None:
        baseline = [Sighting(mac, "baseline", c) for mac, c in sorted(online.items())]
        watch_online = sorted(watch & online.keys())
        return Decision(baseline, [], Seen({m: now for m in online}, watch_online))

    records: list[Sighting] = []
    alerts: list[Sighting] = []
    watch_alerted = dict(seen.watch_alerted)
    for mac, c in sorted(online.items()):
        if mac in watch and mac not in seen.watch_online:
            hit = Sighting(mac, "watch_join", c)
            records.append(hit)
            last = watch_alerted.get(mac)
            if last is None or now - last >= watch_cooldown_s:
                alerts.append(hit)
                watch_alerted[mac] = now
        elif mac not in seen.first_seen:
            hit = Sighting(mac, "new", c)
            records.append(hit)
            if not is_random_mac(mac) and mac not in labelled:
                alerts.append(hit)

    first_seen = dict(seen.first_seen)
    for mac in online:
        first_seen.setdefault(mac, now)
    watch_alerted = {m: ts for m, ts in watch_alerted.items() if m in watch}
    return Decision(records, alerts, Seen(first_seen, sorted(watch & online.keys()), watch_alerted))
