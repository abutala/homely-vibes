"""Push once when the Deco restarts.

The Deco shows no uptime and its log does not survive a restart. But a multicast
router sends a general IGMP query every 125 s, and a quick burst of them when it
starts. The host's firewall logs each one, so the kernel log holds the start times.
Measurements and limits: Logbook.
"""

import json
import logging
import subprocess
import time
from dataclasses import dataclass
from itertools import pairwise
from typing import Callable, Optional

from lib.notifications import Notifier
from lib.secure_io import write_secret_atomic

ALERT_TITLE = "Deco restart"
ALL_HOSTS = "224.0.0.1"
LOOKBACK_S = 3600
# Startup queries came at most 31 s apart; steady ones never under 100 s.
BURST_GAP_S = 60
BURST_GAPS = 2
JOURNAL_TIMEOUT_S = 20

QueryTimes = Callable[[float], list[float]]


@dataclass(frozen=True)
class Restart:
    at: float
    # Seconds with no query before it; None when the window holds no earlier query.
    silence_s: Optional[float]


def find_restarts(times: list[float]) -> list[Restart]:
    """Each run of `BURST_GAPS` or more short gaps, dated by its first query."""
    restarts: list[Restart] = []
    first, short_gaps = 0, 0
    for i, (earlier, later) in enumerate(pairwise(times)):
        if later - earlier >= BURST_GAP_S:
            first, short_gaps = i + 1, 0
            continue
        short_gaps += 1
        if short_gaps == BURST_GAPS:
            silence = times[first] - times[first - 1] if first else None
            restarts.append(Restart(times[first], silence))
    return restarts


def parse_query_times(text: str, router_ip: str) -> list[float]:
    """Times of the router's general queries in `journalctl -o short-unix` output."""
    wanted = {f"SRC={router_ip}", f"DST={ALL_HOSTS}"}
    return [float(line.split()[0]) for line in text.splitlines() if wanted <= set(line.split())]


def journal_query_times(router_ip: str, journalctl: str = "journalctl") -> QueryTimes:
    def read(since: float) -> list[float]:
        # Not `-k`: that reads the current boot only, and would hide a restart
        # from just before the host rebooted.
        command = [journalctl, "_TRANSPORT=kernel", "--no-pager", "-o", "short-unix"]
        command += ["--since", f"@{since:.0f}"]
        result = subprocess.run(
            command, capture_output=True, text=True, check=True, timeout=JOURNAL_TIMEOUT_S
        )
        return parse_query_times(result.stdout, router_ip)

    return read


class RestartWatch:
    """One check per cron tick. The state holds the last restart that was pushed."""

    def __init__(
        self, state_file: str, query_times: QueryTimes, notifier: Notifier, logger: logging.Logger
    ) -> None:
        self.state_file = state_file
        self.query_times = query_times
        self.notifier = notifier
        self.logger = logger

    def check(self, now: float) -> None:
        times = self.query_times(now - LOOKBACK_S)
        if not times:
            self.logger.warning("Restart alert cannot see the Deco: no IGMP query in the last hour")
            return
        last = self._last_pushed()
        # The window's edge can cut a burst, which would date it later: a restart
        # this close to the last one is the same one.
        for restart in find_restarts(times):
            if restart.at <= last + BURST_GAP_S * BURST_GAPS:
                continue
            if not self._push(restart):
                return
            last = restart.at
            write_secret_atomic(self.state_file, {"last_restart": last})

    def _last_pushed(self) -> float:
        try:
            with open(self.state_file) as fh:
                return float(json.load(fh)["last_restart"])
        except (OSError, ValueError, KeyError, TypeError):
            return 0.0

    def _push(self, restart: Restart) -> bool:
        clock = time.strftime("%a %H:%M:%S", time.localtime(restart.at))
        silence = (
            "" if restart.silence_s is None else f"\nSilent for {restart.silence_s:.0f} s before."
        )
        message = f"The Deco restarted, or reloaded its network, at {clock}.{silence}"
        self.logger.warning(message.replace("\n", " "))
        try:
            return self.notifier.send_message(message, title=ALERT_TITLE, priority=0)
        except Exception as err:
            self.logger.error("Notifier raised: %s", err)
            return False
