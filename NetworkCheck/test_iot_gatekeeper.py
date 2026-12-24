"""Tests for the IoT gatekeeper tick. A fake Deco behind the GateControl
Protocol stands in for the router; no patching."""

import base64
import logging
import time
from pathlib import Path
from typing import Any, Optional

import pytest

from lib.config import DecoLogConfig, IotGatekeeperConfig
from NetworkCheck.conftest import NOW, FakeNotifier
from NetworkCheck.deco_client import DecoAPIError, DecoAuthError, DecoLoad
from NetworkCheck.iot_gatekeeper import (
    AUTH_PAUSE_S,
    MAX_NAME_CHARS,
    NOTICE_INTERVAL_S,
    READ_FAILURES_BEFORE_ALERT,
    GatekeeperState,
    IotGatekeeper,
    _check_restart,
    _save_log,
    decode_name,
    push_label,
)

KNOWN = "AA-AA-AA-AA-AA-01"
STRANGER = "BB-BB-BB-BB-BB-02"


def iot(mac: str, **extra: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "mac": mac,
        "interface": "iot",
        "connection_type": "band2_4",
        "online": True,
        "client_type": "phone",
        "name": "U2VjcmV0IFBob25l",  # "Secret Phone"
    }
    row.update(extra)
    return row


class FakeDeco:
    def __init__(self, clients: list[dict[str, Any]], read_error: Optional[Exception] = None):
        self.clients = clients
        self.blocked: list[dict[str, Any]] = []
        self.read_error = read_error
        self.block_error: Optional[Exception] = None
        self.block_calls: list[tuple[str, str, str]] = []
        self.unblocked: list[str] = []
        self.deco_load = DecoLoad(cpu=0.04, mem=0.29)
        self.load_error: Optional[Exception] = None

    def load(self) -> DecoLoad:
        if self.load_error:
            raise self.load_error
        return self.deco_load

    def list_clients(self) -> list[dict[str, Any]]:
        if self.read_error:
            raise self.read_error
        return self.clients

    def list_blocked(self) -> list[dict[str, Any]]:
        return self.blocked

    def block(self, mac: str, name: str, client_type: str) -> None:
        if self.block_error:
            raise self.block_error
        self.block_calls.append((mac, name, client_type))
        self.blocked.append({"mac": mac})

    def unblock(self, macs: list[str]) -> None:
        self.unblocked += macs


def make(
    tmp_path: Path,
    deco: FakeDeco,
    allowed: Optional[list[Any]] = None,
    enforce: Optional[list[str]] = None,
    shadow: Optional[list[str]] = None,
    labels: Optional[dict[str, str]] = None,
) -> tuple[IotGatekeeper, FakeNotifier]:
    cfg = IotGatekeeperConfig(
        enabled=True,
        allowed_macs=[KNOWN] if allowed is None else allowed,
        enforce_interfaces=["iot"] if enforce is None else enforce,
        shadow_interfaces=shadow or [],
        max_blocks_per_tick=3,
        max_unknown_share=0.25,
        state_file="state.json",
        cpu_alert=0.9,
        mem_alert=0.85,
        load_alert_ticks=3,
    )
    notifier = FakeNotifier()
    gk = IotGatekeeper(
        cfg, deco, notifier, logging.getLogger("test"), str(tmp_path / "state.json"), labels or {}
    )
    return gk, notifier


def test_blocks_a_stranger_and_pushes_its_name_but_never_logs_it(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    deco = FakeDeco([iot(KNOWN), iot(STRANGER)])
    gk, notifier = make(tmp_path, deco)
    with caplog.at_level(logging.DEBUG):
        assert gk.check_once(NOW) == [STRANGER]
    assert deco.block_calls == [(STRANGER, "U2VjcmV0IFBob25l", "phone")]
    assert len(notifier.sent) == 1
    message = notifier.sent[0][0]
    assert message.startswith(f'"Secret Phone"\n{STRANGER} · phone\n')
    assert "Secret Phone" not in caplog.text


def test_a_blocked_labelled_device_is_named_by_its_saved_label(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN), iot(STRANGER)])
    gk, notifier = make(tmp_path, deco, labels={STRANGER: "Reader - Owner"})
    assert gk.check_once(NOW) == [STRANGER]
    assert notifier.sent[0][0].startswith("Reader - Owner\n")


def test_a_label_saved_under_another_mac_form_still_names_the_device(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN), iot(STRANGER)])
    gk, notifier = make(
        tmp_path, deco, labels={STRANGER.replace("-", ":").lower(): "Reader - Owner"}
    )
    gk.check_once(NOW)
    assert notifier.sent[0][0].startswith("Reader - Owner\n")


def test_a_bad_label_mac_fails_at_start_not_mid_tick(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        make(tmp_path, FakeDeco([]), labels={"not-a-mac": "x"})


def test_the_unblock_push_leads_with_the_saved_label(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN), iot(STRANGER)])
    labels = {STRANGER: "GoPro Hero 10"}
    make(tmp_path, deco, labels=labels)[0].check_once(NOW)
    deco.blocked = []  # unblocked in the Deco app
    gk2, notifier2 = make(tmp_path, deco, labels=labels)
    gk2.check_once(NOW + 300)
    assert notifier2.sent[0][0].startswith(f"GoPro Hero 10\n{STRANGER}\n")


def test_each_blocked_device_gets_its_own_push(tmp_path: Path) -> None:
    other = "BB-BB-BB-BB-BB-03"
    deco = FakeDeco([iot(KNOWN), iot(STRANGER), iot(other)])
    gk, notifier = make(tmp_path, deco)
    assert gk.check_once(NOW) == [STRANGER, other]
    assert [m for m, _, _ in notifier.sent if STRANGER in m] == [notifier.sent[0][0]]
    assert [m for m, _, _ in notifier.sent if other in m] == [notifier.sent[1][0]]


def test_a_refusal_pushes_once_per_device_with_its_name_but_never_logs_it(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    strangers = [iot(f"BB-BB-BB-BB-BB-{i:02X}") for i in range(4)]
    deco = FakeDeco([iot(KNOWN), *strangers])
    gk, notifier = make(tmp_path, deco)
    with caplog.at_level(logging.DEBUG):
        gk.check_once(NOW)
    assert len(notifier.sent) == 4
    for (message, _, priority), client in zip(notifier.sent, strangers):
        assert client["mac"] in message and '"Secret Phone"' in message and priority == 1
    assert "Secret Phone" not in caplog.text


def test_a_refusal_with_no_strangers_pushes_once(tmp_path: Path) -> None:
    deco = FakeDeco([iot(STRANGER)])
    gk, notifier = make(tmp_path, deco, allowed=[])
    gk.check_once(NOW)
    assert len(notifier.sent) == 1 and "allowlist is empty" in notifier.sent[0][0]


def test_each_shared_mac_gets_its_own_push(tmp_path: Path) -> None:
    other = "BB-BB-BB-BB-BB-03"
    rows = [iot(KNOWN), iot(STRANGER), iot(other)]
    deco = FakeDeco(rows + [{**r, "interface": "main"} for r in rows[1:]])
    gk, notifier = make(tmp_path, deco)
    gk.check_once(NOW)
    assert [m.splitlines()[1].split(" ")[0] for m, _, _ in notifier.sent] == [STRANGER, other]
    assert all(m.startswith('"Secret Phone"') for m, _, _ in notifier.sent)


class TestPushLabel:
    def test_a_saved_label_leads_the_push(self) -> None:
        label = push_label(iot(STRANGER), {STRANGER: "Reader - Owner"})
        assert label == f'Reader - Owner\n"Secret Phone"\n{STRANGER} · phone'

    def test_a_device_without_a_name_shows_mac_and_type(self) -> None:
        assert push_label(iot(STRANGER, name="")) == f"{STRANGER} · phone"

    def test_control_characters_are_dropped(self) -> None:
        raw = base64.b64encode(b"Evil\nPhone\x1b[0m").decode()
        assert push_label(iot(STRANGER, name=raw)) == f'"EvilPhone[0m"\n{STRANGER} · phone'

    def test_a_quote_in_the_name_cannot_fake_label_text(self) -> None:
        raw = base64.b64encode(b'x" AA-AA-AA-AA-AA-01 (phone) "').decode()
        assert push_label(iot(STRANGER, name=raw)).count('"') == 2

    def test_a_long_name_is_cut(self) -> None:
        raw = base64.b64encode(b"x" * 100).decode()
        label = push_label(iot(STRANGER, name=raw))
        assert label.startswith('"' + "x" * MAX_NAME_CHARS + '…"')


def test_a_blocked_stranger_is_not_blocked_or_alerted_again(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN), iot(STRANGER)])
    gk, notifier = make(tmp_path, deco)
    gk.check_once(NOW)
    assert gk.check_once(NOW + 300) == []
    assert len(deco.block_calls) == 1 and len(notifier.sent) == 1


def test_a_dry_run_blocks_nothing_and_pushes_nothing(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN), iot(STRANGER)])
    gk, notifier = make(tmp_path, deco)
    assert gk.check_once(NOW, dry_run=True) == [STRANGER]
    assert deco.block_calls == [] and notifier.sent == []


def test_a_malformed_allowlist_blocks_nothing_and_alerts(tmp_path: Path) -> None:
    deco = FakeDeco([iot(STRANGER)])
    gk, notifier = make(tmp_path, deco, allowed=[KNOWN, 123456])
    assert gk.check_once(NOW) == []
    assert deco.block_calls == []
    assert len(notifier.sent) == 1 and notifier.sent[0][2] == 1


def test_unblock_works_while_the_allowlist_is_malformed(tmp_path: Path) -> None:
    deco = FakeDeco([])
    gk, _ = make(tmp_path, deco, allowed=["not-a-mac"])
    assert gk.unblock(STRANGER) == STRANGER


def test_a_client_with_a_bad_mac_counts_as_a_failed_read(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN), iot(STRANGER), {**iot("N/A"), "interface": "main"}])
    gk, _ = make(tmp_path, deco)
    assert gk.check_once(NOW) == []
    assert gk.state.read_failures == 1 and deco.block_calls == []


def test_a_dry_run_leaves_the_live_state_alone(tmp_path: Path) -> None:
    deco = FakeDeco([iot(STRANGER)], read_error=DecoAuthError("bad password"))
    gk, _ = make(tmp_path, deco)
    gk.check_once(NOW, dry_run=True)
    again, _ = make(tmp_path, deco)
    assert again.state.auth_paused_until is None


def test_old_notices_are_pruned(tmp_path: Path) -> None:
    deco = FakeDeco([iot(STRANGER)], read_error=DecoAuthError("bad password"))
    gk, _ = make(tmp_path, deco)
    gk.check_once(NOW)
    assert "auth" in gk.state.notices
    deco.read_error = None
    gk.check_once(NOW + NOTICE_INTERVAL_S + AUTH_PAUSE_S)
    assert "auth" not in gk.state.notices


def test_a_refusal_alerts_once_a_day_per_device(tmp_path: Path) -> None:
    strangers = [iot(f"BB-BB-BB-BB-BB-{i:02X}") for i in range(4)]
    deco = FakeDeco([iot(KNOWN), *strangers])
    gk, notifier = make(tmp_path, deco)
    gk.check_once(NOW)
    gk.check_once(NOW + 300)
    assert deco.block_calls == []
    assert len(notifier.sent) == 4
    gk.check_once(NOW + NOTICE_INTERVAL_S)
    assert len(notifier.sent) == 8


def test_read_failures_block_nothing_and_alert_only_after_several(tmp_path: Path) -> None:
    deco = FakeDeco([iot(STRANGER)], read_error=DecoAPIError("timeout"))
    gk, notifier = make(tmp_path, deco)
    for tick in range(READ_FAILURES_BEFORE_ALERT - 1):
        gk.check_once(NOW + tick * 300)
    assert notifier.sent == []
    gk.check_once(NOW + 3000)
    assert len(notifier.sent) == 1
    assert deco.block_calls == []


def test_a_good_read_resets_the_failure_count(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN)], read_error=DecoAPIError("timeout"))
    gk, _ = make(tmp_path, deco)
    gk.check_once(NOW)
    deco.read_error = None
    gk.check_once(NOW + 300)
    assert gk.state.read_failures == 0


def test_a_failed_login_pauses_for_an_hour(tmp_path: Path) -> None:
    deco = FakeDeco([iot(STRANGER)], read_error=DecoAuthError("bad password"))
    gk, notifier = make(tmp_path, deco)
    gk.check_once(NOW)
    deco.read_error = None
    assert gk.check_once(NOW + 300) == []
    assert len(notifier.sent) == 1 and notifier.sent[0][2] == 0
    assert gk.check_once(NOW + AUTH_PAUSE_S) == [STRANGER]


def test_a_failed_block_stops_the_tick_and_alerts(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN), iot(STRANGER), iot("BB-BB-BB-BB-BB-03")])
    deco.block_error = DecoAPIError("Maximum number exceeded")
    gk, notifier = make(tmp_path, deco)
    assert gk.check_once(NOW) == []
    assert len(notifier.sent) == 1 and "Maximum number exceeded" in notifier.sent[0][0]


def test_state_survives_a_restart(tmp_path: Path) -> None:
    deco = FakeDeco([iot(STRANGER)], read_error=DecoAPIError("timeout"))
    gk, _ = make(tmp_path, deco)
    gk.check_once(NOW)
    again, _ = make(tmp_path, deco)
    assert again.state.read_failures == 1


def test_snapshot_lists_only_the_iot_network_as_quoted_macs(tmp_path: Path) -> None:
    deco = FakeDeco([iot("aa:aa:aa:aa:aa:01"), {**iot(STRANGER), "interface": "main"}])
    gk, _ = make(tmp_path, deco)
    lines = gk.snapshot()
    assert lines[1] == '- "AA-AA-AA-AA-AA-01"  # phone: Secret Phone'
    assert len(lines) == 2


def test_snapshot_of_the_main_network_skips_wired_clients(tmp_path: Path) -> None:
    rows = [
        iot(KNOWN),
        iot(STRANGER, interface="main"),
        iot("CC-CC-CC-CC-CC-03", interface="main", connection_type="wired"),
    ]
    gk, _ = make(tmp_path, FakeDeco(rows))
    lines = gk.snapshot("main")
    assert lines[0].startswith("# 1 client(s) on the main network")
    assert lines[1].startswith(f'- "{STRANGER}"')


def test_unblock_canonicalizes_the_mac(tmp_path: Path) -> None:
    deco = FakeDeco([])
    gk, _ = make(tmp_path, deco)
    assert gk.unblock("bb:bb:bb:bb:bb:02") == STRANGER
    assert deco.unblocked == [STRANGER]


def test_decode_name_falls_back_to_the_raw_value() -> None:
    assert decode_name("not base64!") == "not base64!"


def test_clients_are_kept_only_after_a_clean_read(tmp_path: Path) -> None:
    rows = [iot(KNOWN), {**iot(STRANGER), "interface": "guest"}]
    gk, _ = make(tmp_path, FakeDeco(rows))
    gk.check_once(NOW)
    assert gk.clients == rows

    broken, _ = make(tmp_path, FakeDeco(rows, read_error=DecoAPIError("timeout")))
    broken.check_once(NOW)
    assert broken.clients == []


def test_a_config_notice_pushes_once_a_day_and_persists(tmp_path: Path) -> None:
    gk, notifier = make(tmp_path, FakeDeco([iot(KNOWN)]))
    gk.config_notice("new_devices", "bad MAC", NOW)
    gk.config_notice("new_devices", "bad MAC", NOW + 60)
    assert [(m, p) for m, _, p in notifier.sent] == [("bad MAC", 1)]

    again, notifier2 = make(tmp_path, FakeDeco([iot(KNOWN)]))
    again.config_notice("new_devices", "bad MAC", NOW + 120)
    assert notifier2.sent == []


def test_a_shadow_stranger_is_pushed_once_a_day_and_never_blocked(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN), iot(STRANGER, interface="main")])
    gk, notifier = make(tmp_path, deco, shadow=["main"])
    assert gk.check_once(NOW) == []
    gk.check_once(NOW + 300)
    assert deco.block_calls == []
    assert len(notifier.sent) == 1
    message, _, priority = notifier.sent[0]
    assert STRANGER in message and "Would block on the main Wi-Fi" in message and priority == 0


def test_more_shadow_strangers_than_the_cap_push_one_summary(tmp_path: Path) -> None:
    shadows = [iot(f"DD-DD-DD-DD-DD-{i:02X}", interface="main") for i in range(4)]
    gk, notifier = make(tmp_path, FakeDeco([iot(KNOWN), *shadows]), shadow=["main"])
    gk.check_once(NOW)
    assert len(notifier.sent) == 1
    assert "4 unknown devices on shadow networks" in notifier.sent[0][0]
    assert "Secret Phone" not in notifier.sent[0][0]


def test_the_block_push_names_the_network(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN), iot(STRANGER, interface="main")])
    gk, notifier = make(tmp_path, deco, enforce=["iot", "main"])
    assert gk.check_once(NOW) == [STRANGER]
    assert "Blocked on the main Wi-Fi." in notifier.sent[0][0]


def test_an_unblock_in_the_deco_app_is_honoured_and_pushed(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN), iot(STRANGER)])
    gk, notifier = make(tmp_path, deco)
    assert gk.check_once(NOW) == [STRANGER]
    deco.blocked = []  # Amit unblocks it in the Deco app
    gk2, notifier2 = make(tmp_path, deco)  # next cron tick, state from disk
    assert gk2.check_once(NOW + 300) == []
    assert len(deco.block_calls) == 1
    assert len(notifier2.sent) == 1
    message, _, priority = notifier2.sent[0]
    assert STRANGER in message and "Deco app" in message and "allowed_macs" in message
    assert priority == 0
    gk3, notifier3 = make(tmp_path, deco)
    assert gk3.check_once(NOW + 600) == [] and notifier3.sent == []


def test_a_mac_added_to_the_allowlist_leaves_the_released_list(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN), iot(STRANGER)])
    gk, _ = make(tmp_path, deco)
    gk.check_once(NOW)
    deco.blocked = []
    make(tmp_path, deco)[0].check_once(NOW + 300)
    gk3, _ = make(tmp_path, deco, allowed=[KNOWN, STRANGER])
    gk3.check_once(NOW + 600)
    assert gk3.state.released == {}


def test_a_cli_unblock_is_not_reblocked(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN), iot(STRANGER)])
    gk, _ = make(tmp_path, deco)
    gk.check_once(NOW)
    make(tmp_path, deco)[0].unblock(STRANGER)
    deco.blocked = []
    gk3, notifier3 = make(tmp_path, deco)
    assert gk3.check_once(NOW + 300) == []
    assert notifier3.sent == []  # the CLI already said it; no app-unblock push


def test_each_clean_tick_logs_the_deco_load(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    gk, _ = make(tmp_path, FakeDeco([iot(KNOWN)]))
    with caplog.at_level(logging.INFO):
        gk.check_once(NOW)
    assert "cpu 4%" in caplog.text and "mem 29%" in caplog.text


def test_high_memory_alerts_only_after_several_ticks(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN)])
    deco.deco_load = DecoLoad(cpu=0.1, mem=0.9)
    gk, notifier = make(tmp_path, deco)
    for tick in range(2):
        gk.check_once(NOW + tick * 300)
    assert notifier.sent == []
    gk.check_once(NOW + 600)
    assert len(notifier.sent) == 1
    assert "mem 90%" in str(notifier.sent[0])


def test_high_cpu_alerts_too(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN)])
    deco.deco_load = DecoLoad(cpu=0.95, mem=0.2)
    gk, notifier = make(tmp_path, deco)
    for tick in range(3):
        gk.check_once(NOW + tick * 300)
    assert len(notifier.sent) == 1


def test_a_normal_reading_resets_the_high_load_count(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN)])
    deco.deco_load = DecoLoad(cpu=0.1, mem=0.9)
    gk, notifier = make(tmp_path, deco)
    gk.check_once(NOW)
    gk.check_once(NOW + 300)
    deco.deco_load = DecoLoad(cpu=0.1, mem=0.3)
    gk.check_once(NOW + 600)
    deco.deco_load = DecoLoad(cpu=0.1, mem=0.9)
    gk.check_once(NOW + 900)
    assert notifier.sent == []


def test_a_failed_load_read_still_gates_and_never_alerts(tmp_path: Path) -> None:
    deco = FakeDeco([iot(STRANGER)])
    deco.load_error = DecoAPIError("timeout")
    gk, notifier = make(tmp_path, deco)
    for tick in range(5):
        gk.check_once(NOW + tick * 300)
    assert [c[0] for c in deco.block_calls] == [STRANGER]
    assert gk.state.read_failures == 0
    assert all("load" not in str(m).lower() for m in notifier.sent)


def test_a_failed_load_read_resets_the_high_load_count(tmp_path: Path) -> None:
    deco = FakeDeco([iot(KNOWN)])
    deco.deco_load = DecoLoad(cpu=0.1, mem=0.9)
    gk, notifier = make(tmp_path, deco)
    gk.check_once(NOW)
    gk.check_once(NOW + 300)
    deco.load_error = DecoAPIError("timeout")
    gk.check_once(NOW + 600)
    deco.load_error = None
    gk.check_once(NOW + 900)
    assert notifier.sent == []


DECO_LOG = DecoLogConfig(folder="deco", keep_days=14, restart_alert=True, state_file="r.json")


class OneLineLog:
    def read_log(self) -> list[str]:
        return [time.strftime("%a %b %d %H:%M:%S %Y daemon: hello")]


@pytest.mark.parametrize(
    ("state", "dry_run", "copies"),
    [
        (GatekeeperState(), False, 1),
        (GatekeeperState(), True, 0),
        (GatekeeperState(read_failures=1), False, 0),
        (GatekeeperState(auth_paused_until=NOW), False, 0),
    ],
    ids=["clean", "dry run", "failed read", "login paused"],
)
def test_the_deco_log_is_saved_only_after_a_clean_live_read(
    tmp_path: Path, state: GatekeeperState, dry_run: bool, copies: int
) -> None:
    logger = logging.getLogger("test")
    _save_log(OneLineLog(), state, DECO_LOG, str(tmp_path), logger, dry_run)
    assert len(list((tmp_path / "deco").glob("*.log.gz"))) == copies


@pytest.mark.parametrize(("enabled", "pushes"), [(True, 1), (False, 0)])
def test_the_restart_alert_follows_its_switch(tmp_path: Path, enabled: bool, pushes: int) -> None:
    cfg = DecoLogConfig(folder="deco", keep_days=14, restart_alert=enabled, state_file="r.json")
    start = time.time() - 300
    burst = [start, start + 10, start + 20]
    notifier = FakeNotifier()
    _check_restart(cfg, str(tmp_path), lambda _: burst, notifier, logging.getLogger("test"))
    assert len(notifier.sent) == pushes


def test_a_broken_kernel_log_read_never_stops_the_tick(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(_since: float) -> list[float]:
        raise FileNotFoundError("journalctl")

    _check_restart(DECO_LOG, str(tmp_path), broken, FakeNotifier(), logging.getLogger("test"))
    assert "restart check failed" in caplog.text
