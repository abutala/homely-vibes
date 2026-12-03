"""Tests for which Deco clients the new-device ledger records and alerts on."""

from typing import Any

from NetworkCheck.new_device_policy import Seen, decide, is_random_mac

VENDOR = "AC-DE-48-00-00-01"  # fixed vendor MAC
RANDOM = "AE-DE-48-00-00-02"  # locally administered bit set
LABELLED = "AC-DE-48-00-00-04"


def client(mac: str, interface: str = "main", **extra: Any) -> dict[str, Any]:
    row: dict[str, Any] = {"mac": mac, "interface": interface, "online": True}
    row.update(extra)
    return row


def test_random_mac_is_the_locally_administered_bit() -> None:
    assert is_random_mac(RANDOM)
    assert is_random_mac("0A-00-00-00-00-03")
    assert not is_random_mac(VENDOR)
    assert not is_random_mac("00-11-22-33-44-55")


def test_first_run_is_a_silent_baseline() -> None:
    d = decide([client(VENDOR), client(RANDOM)], None, frozenset(), frozenset())
    assert {r.mac for r in d.records} == {VENDOR, RANDOM}
    assert all(r.reason == "baseline" for r in d.records)
    assert d.alerts == []
    assert set(d.seen.first_seen) == {VENDOR, RANDOM}


def test_new_fixed_vendor_mac_alerts() -> None:
    d = decide([client(VENDOR, "iot")], Seen(), frozenset(), frozenset())
    assert [r.mac for r in d.alerts] == [VENDOR]
    assert d.alerts[0].reason == "new"


def test_new_random_mac_is_recorded_without_alert() -> None:
    d = decide([client(RANDOM, "guest")], Seen(), frozenset(), frozenset())
    assert [r.mac for r in d.records] == [RANDOM]
    assert d.alerts == []


def test_new_labelled_mac_is_recorded_without_alert() -> None:
    d = decide([client(LABELLED)], Seen(), frozenset({LABELLED}), frozenset())
    assert [r.mac for r in d.records] == [LABELLED]
    assert d.alerts == []


def test_seen_mac_is_quiet() -> None:
    seen = Seen(first_seen={VENDOR: 1.0})
    d = decide([client(VENDOR)], seen, frozenset(), frozenset())
    assert d.records == [] and d.alerts == []


def test_offline_row_is_ignored() -> None:
    d = decide([client(VENDOR, online=False)], Seen(), frozenset(), frozenset())
    assert d.records == [] and d.alerts == []


def test_watched_mac_alerts_on_every_join_not_every_tick() -> None:
    watch = frozenset({VENDOR})
    seen = Seen(first_seen={VENDOR: 1.0})
    joined = decide([client(VENDOR)], seen, frozenset({VENDOR}), watch)
    assert [(r.mac, r.reason) for r in joined.alerts] == [(VENDOR, "watch_join")]

    still_on = decide([client(VENDOR)], joined.seen, frozenset({VENDOR}), watch)
    assert still_on.alerts == []

    left = decide([], still_on.seen, frozenset({VENDOR}), watch)
    back = decide([client(VENDOR)], left.seen, frozenset({VENDOR}), watch)
    assert [r.reason for r in back.alerts] == ["watch_join"]


def test_watched_mac_on_first_sight_alerts_once() -> None:
    d = decide([client(VENDOR)], Seen(), frozenset({VENDOR}), frozenset({VENDOR}))
    assert [r.reason for r in d.alerts] == ["watch_join"]
    assert len(d.records) == 1


def test_mac_case_and_separator_are_canonical() -> None:
    d = decide([client("ac:de:48:00:00:01")], Seen(), frozenset(), frozenset())
    assert d.alerts[0].mac == VENDOR


def test_a_flapping_watched_mac_is_recorded_each_join_but_alerts_once_per_cooldown() -> None:
    watch, labelled = frozenset({VENDOR}), frozenset({VENDOR})
    seen = Seen(first_seen={VENDOR: 1.0})
    first = decide([client(VENDOR)], seen, labelled, watch, now=0.0, watch_cooldown_s=3600)
    gone = decide([], first.seen, labelled, watch, now=300.0, watch_cooldown_s=3600)
    back = decide([client(VENDOR)], gone.seen, labelled, watch, now=600.0, watch_cooldown_s=3600)
    assert [r.reason for r in back.records] == ["watch_join"]
    assert back.alerts == []

    gone2 = decide([], back.seen, labelled, watch, now=3700.0, watch_cooldown_s=3600)
    later = decide([client(VENDOR)], gone2.seen, labelled, watch, now=4000.0, watch_cooldown_s=3600)
    assert [r.reason for r in later.alerts] == ["watch_join"]
