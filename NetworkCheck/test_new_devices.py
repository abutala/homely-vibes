"""Tests for the new-device ledger tick: state, ledger file, probes and pushes.
Probes, the vendor lookup and the notifier are injected fakes; no patching."""

import json
import logging
from pathlib import Path
from typing import Any, Optional

from NetworkCheck.conftest import FakeNotifier
import pytest

from NetworkCheck.new_devices import (
    MAX_ENRICHED_PER_TICK,
    TICK_BUDGET_S,
    NewDeviceTracker,
    capture_command,
)

VENDOR = "AC-DE-48-00-00-01"
RANDOM = "AE-DE-48-00-00-02"
NOW = 1_764_700_000.0


def client(mac: str, interface: str = "iot", **extra: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "mac": mac,
        "interface": interface,
        "online": True,
        "ip": "192.168.1.91",
        "connection_type": "band2_4",
        "client_type": "iot_device",
        "name": "ZXNwcmVzc2lm",  # "espressif"
        "access_host": "AC-DE-48-00-00-FE",
    }
    row.update(extra)
    return row


class Probes:
    def __init__(self) -> None:
        self.probed: list[str] = []

    def __call__(self, ip: str) -> dict[str, Any]:
        self.probed.append(ip)
        return {"rdns": None, "mdns": "esp.local", "open_tcp": [80], "http_title": "Setup"}


def tracker(
    tmp_path: Path,
    notifier: FakeNotifier,
    probes: Probes,
    watch: Optional[list[str]] = None,
    labels: Optional[dict[str, str]] = None,
) -> NewDeviceTracker:
    return NewDeviceTracker(
        state_file=str(tmp_path / "state.json"),
        ledger_file=str(tmp_path / "ledger.jsonl"),
        presence_file=str(tmp_path / "presence.jsonl"),
        watch_macs=watch or [],
        labels=labels or {},
        notifier=notifier,
        logger=logging.getLogger("test"),
        probe=probes,
        vendor=lambda mac: "Espressif Inc.",
    )


def ledger(tmp_path: Path) -> list[dict[str, Any]]:
    path = tmp_path / "ledger.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def test_first_tick_writes_a_baseline_and_sends_nothing(tmp_path: Path) -> None:
    n, p = FakeNotifier(), Probes()
    tracker(tmp_path, n, p).track([client(VENDOR)], NOW)
    assert n.sent == [] and p.probed == []
    assert [r["reason"] for r in ledger(tmp_path)] == ["baseline"]


def test_new_vendor_device_is_probed_recorded_and_pushed(tmp_path: Path) -> None:
    n, p = FakeNotifier(), Probes()
    tracker(tmp_path, n, p).track([], NOW)
    tracker(tmp_path, n, p).track([client(VENDOR)], NOW + 300)

    rec = ledger(tmp_path)[-1]
    assert rec["mac"] == VENDOR and rec["reason"] == "new"
    assert rec["vendor"] == "Espressif Inc." and rec["random_mac"] is False
    assert rec["self_name"] == "espressif" and rec["ssid"] == "iot"
    assert rec["probe"]["open_tcp"] == [80]
    assert p.probed == ["192.168.1.91"]
    ((message, _, priority),) = n.sent
    assert priority == 0 and VENDOR in message and "Espressif" in message


def test_new_random_device_is_recorded_quietly_without_probes(tmp_path: Path) -> None:
    n, p = FakeNotifier(), Probes()
    tracker(tmp_path, n, p).track([], NOW)
    tracker(tmp_path, n, p).track([client(RANDOM, "guest")], NOW + 300)
    assert n.sent == [] and p.probed == []
    assert ledger(tmp_path)[-1]["mac"] == RANDOM


def test_guest_device_is_not_probed(tmp_path: Path) -> None:
    n, p = FakeNotifier(), Probes()
    tracker(tmp_path, n, p).track([], NOW)
    tracker(tmp_path, n, p).track([client(VENDOR, "guest")], NOW + 300)
    assert p.probed == []
    assert len(n.sent) == 1


def test_watched_join_push_carries_the_capture_command(tmp_path: Path) -> None:
    n, p = FakeNotifier(), Probes()
    tracker(tmp_path, n, p, watch=[VENDOR]).track([], NOW)
    tracker(tmp_path, n, p, watch=[VENDOR]).track([client(VENDOR)], NOW + 300)
    ((message, _, _),) = n.sent
    assert capture_command("192.168.1.91", VENDOR) in message


def test_watched_join_push_leads_with_the_saved_label(tmp_path: Path) -> None:
    n, p = FakeNotifier(), Probes()
    labels = {VENDOR: "GoPro Hero 10"}
    tracker(tmp_path, n, p, watch=[VENDOR], labels=labels).track([], NOW)
    tracker(tmp_path, n, p, watch=[VENDOR], labels=labels).track([client(VENDOR)], NOW + 300)
    ((message, _, _),) = n.sent
    assert message.splitlines()[0] == 'Watched device joined on iot: GoPro Hero 10 ("espressif")'


def test_a_failed_probe_still_records_and_pushes(tmp_path: Path) -> None:
    def broken(ip: str) -> dict[str, Any]:
        raise OSError("no route")

    n = FakeNotifier()
    t = NewDeviceTracker(
        state_file=str(tmp_path / "state.json"),
        ledger_file=str(tmp_path / "ledger.jsonl"),
        presence_file=str(tmp_path / "presence.jsonl"),
        watch_macs=[],
        labels={},
        notifier=n,
        logger=logging.getLogger("test"),
        probe=broken,
        vendor=lambda mac: None,
    )
    t.track([], NOW)
    t.track([client(VENDOR)], NOW + 300)
    assert ledger(tmp_path)[-1]["probe"] == {"error": "no route"}
    assert len(n.sent) == 1


def test_seen_set_survives_between_ticks(tmp_path: Path) -> None:
    n, p = FakeNotifier(), Probes()
    tracker(tmp_path, n, p).track([], NOW)
    tracker(tmp_path, n, p).track([client(VENDOR)], NOW + 300)
    tracker(tmp_path, n, p).track([client(VENDOR)], NOW + 600)
    assert len(n.sent) == 1


def fixed(i: int) -> str:
    return f"AC-DE-48-00-01-{i:02X}"


def test_enrichment_is_capped_per_tick_but_every_device_is_pushed(tmp_path: Path) -> None:
    n, p = FakeNotifier(), Probes()
    tracker(tmp_path, n, p).track([], NOW)
    tracker(tmp_path, n, p).track([client(fixed(i)) for i in range(5)], NOW + 300)
    assert len(p.probed) == MAX_ENRICHED_PER_TICK
    assert len(n.sent) == 5
    assert len(ledger(tmp_path)) == 5


def test_enrichment_stops_when_the_tick_budget_is_spent(tmp_path: Path) -> None:
    readings: list[float] = []
    n, p = FakeNotifier(), Probes()
    t = NewDeviceTracker(
        state_file=str(tmp_path / "state.json"),
        ledger_file=str(tmp_path / "ledger.jsonl"),
        presence_file=str(tmp_path / "presence.jsonl"),
        watch_macs=[],
        labels={},
        notifier=n,
        logger=logging.getLogger("test"),
        probe=p,
        vendor=lambda mac: None,
        clock=lambda: readings.pop(0) if readings else 0.0,
    )
    t.track([], NOW)
    readings.extend([0.0, TICK_BUDGET_S + 1, TICK_BUDGET_S + 2])  # start, then past it
    t.track([client(fixed(1)), client(fixed(2))], NOW + 300)
    assert p.probed == []
    assert len(n.sent) == 2


def test_a_raising_vendor_lookup_still_records_and_pushes(tmp_path: Path) -> None:
    def broken(mac: str) -> Optional[str]:
        raise RuntimeError("truncated body")

    n = FakeNotifier()
    t = NewDeviceTracker(
        state_file=str(tmp_path / "state.json"),
        ledger_file=str(tmp_path / "ledger.jsonl"),
        presence_file=str(tmp_path / "presence.jsonl"),
        watch_macs=[],
        labels={},
        notifier=n,
        logger=logging.getLogger("test"),
        probe=Probes(),
        vendor=broken,
    )
    t.track([], NOW)
    t.track([client(VENDOR)], NOW + 300)
    assert ledger(tmp_path)[-1]["vendor"] is None
    assert len(n.sent) == 1


class StateCheckingNotifier(FakeNotifier):
    """Fails the test if a push goes out before the tick's state is saved."""

    def __init__(self, state_file: Path) -> None:
        super().__init__()
        self.state_file = state_file

    def send_message(self, message: str, title: Optional[str] = None, priority: int = 0) -> bool:
        assert VENDOR in json.loads(self.state_file.read_text())["first_seen"]
        return super().send_message(message, title, priority)


def test_state_is_saved_before_any_push(tmp_path: Path) -> None:
    n = StateCheckingNotifier(tmp_path / "state.json")
    tracker(tmp_path, n, Probes()).track([], NOW)
    tracker(tmp_path, n, Probes()).track([client(VENDOR)], NOW + 300)
    assert len(n.sent) == 1


def test_a_malformed_watch_mac_raises_at_construction(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        tracker(tmp_path, FakeNotifier(), Probes(), watch=["not-a-mac"])


def presence(tmp_path: Path) -> list[dict[str, Any]]:
    path = tmp_path / "presence.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def test_presence_log_records_joins_and_departures_from_the_same_list(tmp_path: Path) -> None:
    n, p = FakeNotifier(), Probes()
    tracker(tmp_path, n, p).track([client(VENDOR)], NOW)
    assert presence(tmp_path) == []
    tracker(tmp_path, n, p).track([client(RANDOM, "main")], NOW + 300)
    events = [(e["mac"], e["event"], e["interface"]) for e in presence(tmp_path)]
    assert events == [(RANDOM, "online", "main"), (VENDOR, "offline", "iot")]
    assert {"ts", "ip"} <= presence(tmp_path)[0].keys()


def test_presence_state_from_before_the_log_is_a_baseline(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"first_seen": {VENDOR: NOW}}))
    tracker(tmp_path, FakeNotifier(), Probes()).track([client(RANDOM, "main")], NOW + 300)
    assert presence(tmp_path) == []
    assert json.loads(state.read_text())["online"] == {
        RANDOM: {"ip": "192.168.1.91", "interface": "main"}
    }
