"""Tests for the presence diff: pure, no I/O."""

from typing import Any

from NetworkCheck.presence import PresenceEvent, diff_presence, present

A, B, C = "AC-DE-48-00-00-01", "AC-DE-48-00-00-02", "AC-DE-48-00-00-03"


def row(mac: str, ip: str = "192.0.2.10", interface: str = "main", **extra: Any) -> dict[str, Any]:
    return {"mac": mac, "ip": ip, "interface": interface, "online": True, **extra}


def test_present_keys_on_canonical_mac_and_skips_offline_rows() -> None:
    got = present([row("ac:de:48:00:00:01"), row(B, online=False), {"ip": "192.0.2.9"}])
    assert got == {A: {"ip": "192.0.2.10", "interface": "main"}}


def test_present_skips_a_malformed_mac_instead_of_raising() -> None:
    assert present([row("not-a-mac"), row(A)]) == {A: {"ip": "192.0.2.10", "interface": "main"}}


def test_first_tick_has_no_events() -> None:
    assert diff_presence(None, present([row(A)])) == []


def test_a_join_and_a_departure_each_give_one_event() -> None:
    last = present([row(A, "192.0.2.11", "iot"), row(B)])
    now = present([row(B), row(C, "192.0.2.13", "guest")])
    assert diff_presence(last, now) == [
        PresenceEvent(C, "online", "192.0.2.13", "guest"),
        PresenceEvent(A, "offline", "192.0.2.11", "iot"),
    ]


def test_no_change_gives_no_events() -> None:
    clients = present([row(A), row(B)])
    assert diff_presence(clients, dict(clients)) == []


def test_a_new_ip_while_online_is_not_an_event() -> None:
    assert diff_presence(present([row(A, "192.0.2.10")]), present([row(A, "192.0.2.20")])) == []
