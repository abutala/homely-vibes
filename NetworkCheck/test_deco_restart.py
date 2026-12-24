"""Tests for the Deco restart alert. Query times stand in for the kernel log."""

import logging
from pathlib import Path

import pytest

from NetworkCheck.conftest import NOW, FakeNotifier
from NetworkCheck.deco_restart import (
    LOOKBACK_S,
    RestartWatch,
    find_restarts,
    journal_query_times,
    parse_query_times,
)

STEADY = [NOW - 1000 + i * 125 for i in range(5)]  # ends at NOW - 500
# Offsets measured on a real restart: silence, then queries 3, 17, 10 and 31 s apart.
START = NOW - 279
BURST = [START, START + 3, START + 20, START + 30, START + 61]


def watch(tmp_path: Path, times: list[float], notifier: FakeNotifier) -> RestartWatch:
    return RestartWatch(
        str(tmp_path / "restart.json"),
        lambda since: [t for t in times if t >= since],
        notifier,
        logging.getLogger("test"),
    )


def test_steady_queries_are_not_a_restart() -> None:
    assert find_restarts(STEADY) == []


def test_a_burst_is_one_restart_with_the_silence_before_it() -> None:
    (restart,) = find_restarts(STEADY + BURST + [BURST[-1] + 125])
    assert restart.at == START
    assert restart.silence_s == pytest.approx(221)


def test_one_short_gap_is_not_a_restart() -> None:
    assert find_restarts([*STEADY, STEADY[-1] + 20, STEADY[-1] + 145]) == []


def test_two_restarts_are_told_apart() -> None:
    later = [t + 1200 for t in BURST]
    assert [r.at for r in find_restarts(BURST + later)] == [BURST[0], later[0]]


def test_a_burst_with_no_query_before_it_has_an_unknown_silence() -> None:
    (restart,) = find_restarts(BURST)
    assert restart.silence_s is None


def test_a_restart_pushes_once(tmp_path: Path) -> None:
    notifier = FakeNotifier()
    for tick in range(3):  # a fresh watch each time, as cron does
        watch(tmp_path, STEADY + BURST, notifier).check(NOW + tick * 300)
    assert len(notifier.sent) == 1
    message, _, priority = notifier.sent[0]
    assert "restarted" in message and "221 s" in message
    assert priority == 0


def test_a_half_seen_burst_does_not_push_twice(tmp_path: Path) -> None:
    notifier = FakeNotifier()
    watch(tmp_path, STEADY + BURST[:3], notifier).check(NOW)
    watch(tmp_path, STEADY + BURST, notifier).check(NOW + 300)
    assert len(notifier.sent) == 1


def test_a_burst_cut_by_the_window_edge_does_not_push_twice(tmp_path: Path) -> None:
    notifier = FakeNotifier()
    watch(tmp_path, STEADY + BURST, notifier).check(NOW)
    # The window now starts just after the burst's first query.
    watch(tmp_path, STEADY + BURST, notifier).check(START + 1 + LOOKBACK_S)
    assert len(notifier.sent) == 1


@pytest.mark.parametrize("broken", [FakeNotifier(succeed=False), FakeNotifier(raises=True)])
def test_a_failed_push_is_tried_again(tmp_path: Path, broken: FakeNotifier) -> None:
    watch(tmp_path, STEADY + BURST, broken).check(NOW)
    notifier = FakeNotifier()
    watch(tmp_path, STEADY + BURST, notifier).check(NOW + 300)
    assert len(notifier.sent) == 1


def test_no_queries_at_all_warns_that_the_alert_is_blind(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    notifier = FakeNotifier()
    watch(tmp_path, [], notifier).check(NOW)
    assert notifier.sent == []
    assert "cannot see" in caplog.text


def test_only_the_router_general_queries_are_parsed() -> None:
    text = (
        "1700000000.25 host kernel: [UFW BLOCK] SRC=192.0.2.1 DST=224.0.0.1 PROTO=2\n"
        "1700000001.00 host kernel: [UFW BLOCK] SRC=192.0.2.10 DST=224.0.0.1 PROTO=2\n"
        "1700000002.00 host kernel: [UFW BLOCK] SRC=192.0.2.1 DST=224.0.0.251 PROTO=2\n"
        "-- Boot 0123 --\n"
    )
    assert parse_query_times(text, "192.0.2.1") == [1700000000.25]


def test_the_kernel_log_is_read_across_boots_from_the_given_time(tmp_path: Path) -> None:
    args = tmp_path / "args"
    fake = tmp_path / "journalctl"
    line = "1700000000.25 host kernel: [UFW BLOCK] SRC=192.0.2.1 DST=224.0.0.1 PROTO=2"
    fake.write_text(f'#!/bin/sh\necho "$@" > "{args}"\necho "{line}"\n')
    fake.chmod(0o755)
    assert journal_query_times("192.0.2.1", str(fake))(1699996400.0) == [1700000000.25]
    sent = args.read_text().split()
    assert "_TRANSPORT=kernel" in sent and "@1699996400" in sent
    assert not {"-k", "-b"} & set(sent)
