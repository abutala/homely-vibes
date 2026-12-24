"""Save the Deco's own system log on each gatekeeper tick.

The router keeps about ten minutes of log and loses it on a restart, so a copy every
five minutes is the only record of what came before one. The copies hold device names
and MACs: they are 0600, and the content never goes to our own log.

About one read in fourteen came back cut short, with no error and minutes of the newest
lines missing (Logbook). So a log whose last line is not recent is read again.
"""

import gzip
import logging
import time
from pathlib import Path
from typing import Callable, Protocol

from lib.secure_io import write_secret_atomic

DAY_S = 86400
SUFFIX = ".log.gz"
READ_ATTEMPTS = 3
# No new read after this long: the read holds the Deco admin lock, which others wait for.
READ_BUDGET_S = 20
# The router logs several lines a second, so the last one is seconds old.
MAX_LAST_LINE_AGE_S = 60
STAMP_CHARS = 24  # "Thu Jan  1 09:49:01 2026"


class LogReader(Protocol):
    """The slice of `DecoClient` this needs."""

    def read_log(self) -> list[str]: ...


def save_deco_log(
    deco: LogReader,
    folder: Path,
    keep_days: int,
    now: float,
    logger: logging.Logger,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Write one copy, then delete copies older than `keep_days` (0 turns this off).
    A failure is logged only: it must never stop the gating."""
    if keep_days <= 0:
        return
    try:
        lines = _read_whole(deco, now, logger, clock)
        if not lines:
            logger.warning("Deco log is empty; nothing saved")
            return
        stamp = time.strftime("%Y%m%dT%H%M%S", time.localtime(now))
        text = "\n".join(lines) + "\n"
        write_secret_atomic(folder / f"{stamp}{SUFFIX}", gzip.compress(text.encode()))
        _prune(folder, now - keep_days * DAY_S)
        logger.info("Deco log saved: %d lines", len(lines))
    except Exception as err:
        logger.error("Deco log save failed: %s", err)


def _read_whole(
    deco: LogReader, now: float, logger: logging.Logger, clock: Callable[[], float]
) -> list[str]:
    """The first log that ends near `now`; failing that, the longest one read."""
    longest: list[str] = []
    deadline = clock() + READ_BUDGET_S
    for _ in range(READ_ATTEMPTS):
        lines = deco.read_log()
        if lines and _ends_near(lines[-1], now):
            return lines
        longest = max(longest, lines, key=len)
        if clock() >= deadline:
            break
    if longest:
        logger.warning("Deco log may be cut short: its last line is not recent")
    return longest


def _ends_near(line: str, now: float) -> bool:
    try:
        written = time.mktime(time.strptime(line[:STAMP_CHARS], "%a %b %d %H:%M:%S %Y"))
    except ValueError:
        return False
    return abs(now - written) <= MAX_LAST_LINE_AGE_S


def _prune(folder: Path, cutoff: float) -> None:
    for path in folder.glob(f"*{SUFFIX}"):
        if path.stat().st_mtime < cutoff:
            path.unlink()
