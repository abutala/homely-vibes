"""Tests for the isolation check: the pure policy, then one tick with an injected probe."""

import json
import logging
from pathlib import Path
from typing import Any

import pytest

from NetworkCheck.conftest import FakeNotifier
from NetworkCheck.isolation_check import (
    IsolationCheck,
    neighbour_confirmed,
    probe_targets,
    reachable,
)
from NetworkCheck.isolation_policy import (
    ISOLATION_LOST,
    OK,
    UNLISTED_ISOLATED,
    Alert,
    Track,
    assess,
)

A, B, C, D = (f"AC-DE-48-00-00-0{i}" for i in range(1, 5))
NOW = 1_764_700_000.0
TICK = 300.0


def run_ticks(
    readings: list[dict[str, bool]], isolated: frozenset[str] = frozenset()
) -> tuple[list[list[Alert]], dict[str, Track]]:
    tracks: dict[str, Track] = {}
    alerts = []
    for i, answered in enumerate(readings):
        result = assess(answered, isolated, tracks, NOW + i * TICK)
        alerts.append(result.alerts)
        tracks = result.tracks
    return alerts, tracks


def lan(a: bool | None = None) -> dict[str, bool]:
    """B, C and D answer every tick, so the host is never blind; A answers as given."""
    return {B: True, C: True, D: True, **({} if a is None else {A: a})}


class TestPolicy:
    def test_a_listed_mac_that_answers_alerts_once_after_confirmation(self) -> None:
        alerts, _ = run_ticks([lan(a=True)] * 5, frozenset({A}))
        assert alerts == [[], [], [Alert(A, ISOLATION_LOST)], [], []]

    def test_an_unlisted_silent_mac_alerts_once_after_confirmation(self) -> None:
        alerts, _ = run_ticks([lan(a=False)] * 4)
        assert alerts == [[], [], [Alert(A, UNLISTED_ISOLATED)], []]

    def test_a_flapping_reading_never_confirms(self) -> None:
        alerts, _ = run_ticks([lan(a=False), lan(a=True)] * 3)
        assert all(a == [] for a in alerts)

    def test_matching_readings_never_alert(self) -> None:
        alerts, tracks = run_ticks([{**lan(), A: False}] * 4, frozenset({A}))
        assert all(a == [] for a in alerts)
        assert tracks[A].verdict == OK

    def test_a_second_change_alerts_again(self) -> None:
        readings = [lan(a=False)] * 3 + [lan(a=True)] * 3 + [lan(a=False)] * 3
        alerts, _ = run_ticks(readings)
        flat = [a for tick in alerts for a in tick]
        assert flat == [Alert(A, UNLISTED_ISOLATED), Alert(A, UNLISTED_ISOLATED)]

    def test_a_flapping_device_does_not_realert_on_each_silent_run(self) -> None:
        # One answering tick between silent runs does not clear the verdict: clearing
        # needs 3 answering ticks too, the same as setting it.
        readings = [lan(a=False)] * 3 + [lan(a=True), lan(a=True)] + [lan(a=False)] * 3
        flat = [a for tick in run_ticks(readings)[0] for a in tick]
        assert flat == [Alert(A, UNLISTED_ISOLATED)]

    def test_a_blind_host_changes_nothing(self) -> None:
        tracks = {A: Track("silent", 2, OK, NOW)}
        result = assess({A: False, B: False, C: False, D: True}, frozenset(), tracks, NOW + TICK)
        assert result.blind and result.alerts == []
        assert result.tracks == tracks

    def test_a_mac_not_probed_for_a_week_is_forgotten(self) -> None:
        tracks = {A: Track("silent", 5, UNLISTED_ISOLATED, NOW)}
        result = assess(lan(), frozenset(), tracks, NOW + 8 * 86400)
        assert A not in result.tracks

    def test_an_offline_mac_keeps_its_verdict(self) -> None:
        tracks = {A: Track("silent", 5, UNLISTED_ISOLATED, NOW)}
        result = assess(lan(), frozenset(), tracks, NOW + TICK)
        assert result.tracks[A] == tracks[A]


def client(mac: str, ip: str = "192.0.2.10", interface: str = "main") -> dict[str, Any]:
    return {"mac": mac, "ip": ip, "interface": interface, "online": True}


def test_guest_and_ipless_clients_are_not_probed() -> None:
    got = probe_targets([client(A), client(B, interface="guest"), {"mac": C, "online": True}])
    assert got == {A: "192.0.2.10"}


@pytest.mark.parametrize(
    ("line", "ok"),
    [
        ("192.0.2.10 dev eth0 lladdr ac:de:48:00:00:01 REACHABLE", True),
        ("192.0.2.10 dev eth0 lladdr ac:de:48:00:00:01 STALE", False),
        ("192.0.2.10 dev eth0 lladdr ac:de:48:00:00:01 DELAY", False),
        ("192.0.2.10 dev eth0 lladdr ac:de:48:00:00:01 PROBE", False),
        ("192.0.2.10 dev eth0  INCOMPLETE", False),
        ("192.0.2.10 dev eth0  FAILED", False),
        ("", False),
    ],
)
def test_only_a_reachable_neighbour_counts(line: str, ok: bool) -> None:
    assert neighbour_confirmed(line) is ok


def make_check(
    tmp_path: Path, n: FakeNotifier, silent: set[str], isolated: list[str]
) -> IsolationCheck:
    return IsolationCheck(
        state_file=str(tmp_path / "isolation.json"),
        isolated_macs=isolated,
        notifier=n,
        logger=logging.getLogger("test"),
        reach=lambda ip: ip not in silent,
    )


def lan_clients() -> list[dict[str, Any]]:
    return [client(m, f"192.0.2.{i}", "iot") for i, m in enumerate((A, B, C, D), start=1)]


def test_one_tick_pushes_each_mismatch_once_at_its_priority(tmp_path: Path) -> None:
    n = FakeNotifier()
    for i in range(4):
        check = make_check(tmp_path, n, silent={"192.0.2.2"}, isolated=["ac:de:48:00:00:01"])
        check.check(lan_clients(), NOW + i * TICK)
    assert [(p, msg.splitlines()[0]) for msg, _, p in n.sent] == [
        (1, f"Isolation lost: {A} · 192.0.2.1 · iot"),
        (-1, f"Probably isolated: {B} · 192.0.2.2 · iot"),
    ]
    saved = json.loads((tmp_path / "isolation.json").read_text())
    assert saved[A]["verdict"] == ISOLATION_LOST


def test_a_malformed_isolated_mac_raises_at_construction(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        make_check(tmp_path, FakeNotifier(), set(), ["not-a-mac"])


def test_a_raising_probe_counts_as_silent_and_the_tick_goes_on(tmp_path: Path) -> None:
    def boom(ip: str) -> bool:
        if ip == "192.0.2.2":
            raise OSError("no ping")
        return True

    check = IsolationCheck(
        str(tmp_path / "isolation.json"), [], FakeNotifier(), logging.getLogger("test"), boom
    )
    for i in range(3):
        alerts = check.check(lan_clients(), NOW + i * TICK)
    assert alerts == [Alert(B, UNLISTED_ISOLATED)]


def probe_once(ping_ok: bool, states: list[str]) -> tuple[bool, list[str]]:
    """Run `reachable` with a fake ping, sleep and `ip neigh`, recording the order."""
    events: list[str] = []
    entry = {"state": states[0]}

    def sleep(secs: float) -> None:
        events.append(f"sleep {secs:g}")
        entry["state"] = states[-1]  # the kernel's probe cycle runs during the wait

    def neigh(ip: str) -> str:
        events.append(f"neigh {entry['state']}")
        return f"{ip} dev eth0 lladdr ac:de:48:00:00:01 {entry['state']}"

    ok = reachable("192.0.2.10", lambda ip: ping_ok, neigh, sleep, 6.0)
    return ok, events


def test_a_ping_answer_needs_no_arp_wait() -> None:
    assert probe_once(True, ["DELAY"]) == (True, [])


def test_an_arp_answer_is_read_only_after_the_probe_wait() -> None:
    # Read at once, the entry is DELAY (no answer yet); after the wait it is REACHABLE.
    assert not neighbour_confirmed("192.0.2.10 dev eth0 lladdr ac:de:48:00:00:01 DELAY")
    assert probe_once(False, ["DELAY", "REACHABLE"]) == (True, ["sleep 6", "neigh REACHABLE"])


def test_no_arp_answer_after_the_wait_is_silent() -> None:
    assert probe_once(False, ["DELAY", "FAILED"]) == (False, ["sleep 6", "neigh FAILED"])
