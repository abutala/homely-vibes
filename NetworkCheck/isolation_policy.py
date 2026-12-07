#!/usr/bin/env python3
"""Does each online client's reachability match `isolated_macs`? Pure: no I/O, no clock.

The Deco app can isolate a client from the LAN, and the local API can neither read nor
write that setting. So `isolated_macs` in config mirrors the app's list by hand, and this
checks the copy against what the host sees: an isolated client never answers the host's
ARP or ping. Two mismatches alert, each once per change:

- `isolation_lost`: a listed MAC answers. The app setting was lost or never made.
- `unlisted_isolated`: an unlisted MAC is silent. Probably isolated in the app, so a
  capture or probe of it will read as an idle device.

One probe can miss a sleepy device, so a reading counts only after `confirm_ticks` in a
row. A tick where almost nothing answers means the host cannot probe, not that every
device is isolated, so it changes nothing.
"""

from dataclasses import dataclass, field

ANSWERS, SILENT = "answers", "silent"
OK, ISOLATION_LOST, UNLISTED_ISOLATED = "ok", "isolation_lost", "unlisted_isolated"
CONFIRM_TICKS = 3
# Fewer answering clients than this is a blind host (no route, probe tool missing).
MIN_ANSWERING = 3
# A MAC not probed for this long is dropped from state, so random MACs do not pile up.
FORGET_S = 7 * 86400


@dataclass
class Track:
    """One MAC across ticks: the reading on a run, how long the run is, and the verdict
    last confirmed (the one alerted on, if any)."""

    reading: str = ""
    streak: int = 0
    verdict: str = OK
    last_probed: float = 0.0


@dataclass(frozen=True)
class Alert:
    mac: str
    verdict: str  # ISOLATION_LOST or UNLISTED_ISOLATED


@dataclass(frozen=True)
class Assessment:
    alerts: list[Alert]
    tracks: dict[str, Track]
    blind: bool = False
    cleared: list[str] = field(default_factory=list)


def verdict(listed: bool, reading: str) -> str:
    if listed and reading == ANSWERS:
        return ISOLATION_LOST
    if not listed and reading == SILENT:
        return UNLISTED_ISOLATED
    return OK


def assess(
    answered: dict[str, bool],
    isolated: frozenset[str],
    tracks: dict[str, Track],
    now: float,
    confirm_ticks: int = CONFIRM_TICKS,
    min_answering: int = MIN_ANSWERING,
    forget_s: float = FORGET_S,
) -> Assessment:
    """One tick. `answered` maps each probed MAC (canonical) to whether it answered;
    `tracks` is the last tick's state. Returns new alerts and the next state."""
    kept = {mac: t for mac, t in tracks.items() if now - t.last_probed < forget_s}
    if not answered:
        return Assessment([], kept)
    if sum(answered.values()) < min(min_answering, len(answered)):
        return Assessment([], kept, blind=True)
    alerts: list[Alert] = []
    cleared: list[str] = []
    for mac, ok in sorted(answered.items()):
        prev = kept.get(mac, Track())
        reading = ANSWERS if ok else SILENT
        streak = prev.streak + 1 if reading == prev.reading else 1
        now_verdict = prev.verdict
        if streak >= confirm_ticks:
            now_verdict = verdict(mac in isolated, reading)
        if now_verdict != prev.verdict:
            if now_verdict == OK:
                cleared.append(mac)
            else:
                alerts.append(Alert(mac, now_verdict))
        kept[mac] = Track(reading, streak, now_verdict, now)
    return Assessment(alerts, kept, cleared=cleared)
