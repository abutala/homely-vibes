"""Tests for the saved Deco system log. A fake reader stands in for the router."""

import gzip
import logging
import os
import stat
import time
from pathlib import Path

import pytest

from NetworkCheck.conftest import NOW
from NetworkCheck.deco_client import DecoAPIError
from NetworkCheck.deco_log import save_deco_log

DAY = 86400
LOGGER = logging.getLogger("test")


def line(text: str, age_s: float = 0) -> str:
    """A log line as the router writes it, `age_s` before NOW."""
    return time.strftime("%a %b %e %H:%M:%S %Y", time.localtime(NOW - age_s)) + f" daemon: {text}"


CUT = [line("older", 700), line("cut here", 460)]
WHOLE = [*CUT, line("newest", 2)]


class FakeLogReader:
    """Gives each of `logs` in turn, then repeats the last."""

    def __init__(self, *logs: list[str], error: Exception | None = None) -> None:
        self.logs = list(logs) or [WHOLE]
        self.error = error
        self.reads = 0

    def read_log(self) -> list[str]:
        if self.error:
            raise self.error
        self.reads += 1
        return self.logs[min(self.reads, len(self.logs)) - 1]


def content(folder: Path) -> list[str]:
    (path,) = saved(folder)
    return gzip.decompress(path.read_bytes()).decode().splitlines()


def saved(folder: Path) -> list[Path]:
    return sorted(folder.glob("*.log.gz"))


def test_saves_the_whole_log_compressed_and_private(tmp_path: Path) -> None:
    folder = tmp_path / "deco"
    lines = [line("one", 5), line("two é")]
    reader = FakeLogReader(lines)
    save_deco_log(reader, folder, 14, NOW, LOGGER)
    assert content(folder) == lines
    assert reader.reads == 1
    (path,) = saved(folder)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_each_tick_keeps_its_own_copy(tmp_path: Path) -> None:
    for tick in range(3):
        save_deco_log(FakeLogReader(), tmp_path, 14, NOW + tick * 300, LOGGER)
    assert len(saved(tmp_path)) == 3


def test_deletes_only_saved_logs_past_the_limit(tmp_path: Path) -> None:
    for name, age_days in (("old.log.gz", 15), ("recent.log.gz", 13), ("notes.txt", 99)):
        (tmp_path / name).write_text("x")
        os.utime(tmp_path / name, (NOW - age_days * DAY,) * 2)
    save_deco_log(FakeLogReader(), tmp_path, 14, NOW, LOGGER)
    names = {p.name for p in tmp_path.iterdir()}
    assert "old.log.gz" not in names
    assert {"recent.log.gz", "notes.txt"} <= names


def test_a_failed_read_is_logged_and_keeps_every_copy(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    old = tmp_path / "old.log.gz"
    old.write_text("x")
    os.utime(old, (NOW - 99 * DAY,) * 2)
    save_deco_log(FakeLogReader(error=DecoAPIError("timeout")), tmp_path, 14, NOW, LOGGER)
    assert saved(tmp_path) == [old]
    assert "Deco log save failed" in caplog.text


def test_an_empty_log_saves_nothing(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    save_deco_log(FakeLogReader([]), tmp_path, 14, NOW, LOGGER)
    assert saved(tmp_path) == []
    assert "empty" in caplog.text


def test_a_log_cut_short_is_read_again(tmp_path: Path) -> None:
    reader = FakeLogReader(CUT, WHOLE)
    save_deco_log(reader, tmp_path, 14, NOW, LOGGER)
    assert reader.reads == 2
    assert content(tmp_path) == WHOLE


@pytest.mark.parametrize("log", [CUT, ["no date on this line"]], ids=["stale", "undated"])
def test_a_log_that_stays_cut_is_saved_with_a_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, log: list[str]
) -> None:
    reader = FakeLogReader(log)
    save_deco_log(reader, tmp_path, 14, NOW, LOGGER)
    assert reader.reads == 3
    assert content(tmp_path) == log
    assert "may be cut short" in caplog.text


def test_a_slow_cut_read_is_not_repeated(tmp_path: Path) -> None:
    ticks = iter([0.0, 21.0])
    reader = FakeLogReader(CUT)
    save_deco_log(reader, tmp_path, 14, NOW, LOGGER, clock=lambda: next(ticks))
    assert reader.reads == 1
    assert content(tmp_path) == CUT


def test_the_longest_cut_copy_is_the_one_kept(tmp_path: Path) -> None:
    save_deco_log(FakeLogReader(CUT, CUT[:1], []), tmp_path, 14, NOW, LOGGER)
    assert content(tmp_path) == CUT


def test_zero_days_turns_the_save_off(tmp_path: Path) -> None:
    save_deco_log(FakeLogReader(error=AssertionError("read")), tmp_path, 0, NOW, LOGGER)
    assert saved(tmp_path) == []


def test_the_log_never_reaches_our_own_log(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG):
        save_deco_log(FakeLogReader([line("device_hostname:Secret")]), tmp_path, 14, NOW, LOGGER)
    assert "Secret" not in caplog.text
