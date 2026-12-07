"""Tests for the Deco client watch: the line formats and the poll loop, with a fake read."""

from typing import Any

from lib.file_lock import LockTimeoutError
from NetworkCheck.deco_watch import full_rows, once, status_line, watch

A, B = "AC-DE-48-00-00-01", "AC-DE-48-00-00-02"
CLIENTS: list[dict[str, Any]] = [
    {
        "mac": "ac:de:48:00:00:01",
        "ip": "192.0.2.10",
        "interface": "iot",
        "up_speed": 3,
        "down_speed": 4,
        "online": True,
    },
    {"mac": "not-a-mac", "ip": "192.0.2.99"},
]


def test_status_line_marks_online_and_offline() -> None:
    line = status_line(CLIENTS, [A, B])
    assert line == f"{A}: ONLINE 192.0.2.10 iot up/down 3/4 | {B}: offline"


def test_an_offline_row_reads_as_offline() -> None:
    assert status_line([{**CLIENTS[0], "online": False}], [A]) == f"{A}: offline"


def test_full_rows_keep_the_order_asked() -> None:
    rows = full_rows(CLIENTS, [B, A])
    assert rows[0] == f"{B}: offline"
    assert "192.0.2.10" in rows[1]


class Clock:
    def __init__(self) -> None:
        self.t = 0.0
        self.slept: list[float] = []

    def now(self) -> float:
        return self.t

    def sleep(self, secs: float) -> None:
        self.slept.append(secs)
        self.t += secs


def test_a_failed_read_prints_one_line_and_the_watch_goes_on() -> None:
    answers: list[Any] = [CLIENTS, RuntimeError("timed out"), LockTimeoutError("busy"), []]
    clock = Clock()

    def read() -> list[dict[str, Any]]:
        clock.t += 2.0  # a Deco read takes seconds
        got = answers.pop(0)
        if isinstance(got, Exception):
            raise got
        return list(got)

    lines: list[str] = []
    watch(read, [A], 5.0, lines.append, clock.now, clock.sleep, lambda: "10:00:00", polls=4)
    assert lines == [
        f"10:00:00  {A}: ONLINE 192.0.2.10 iot up/down 3/4",
        "10:00:00  read failed: timed out",
        "10:00:00  skipped: another script holds the Deco admin session",
        f"10:00:00  {A}: offline",
    ]
    assert clock.slept == [3.0, 3.0, 3.0]  # start to start, the read time taken off


def test_once_prints_rows_and_exits_zero() -> None:
    lines: list[str] = []
    assert once(lambda: CLIENTS, [A], lines.append) == 0
    assert "192.0.2.10" in lines[0]


def test_once_says_busy_instead_of_a_traceback() -> None:
    def busy() -> list[dict[str, Any]]:
        raise LockTimeoutError("held")

    lines: list[str] = []
    assert once(busy, [A], lines.append) == 1
    assert lines == ["skipped: another script holds the Deco admin session"]
