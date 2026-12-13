"""Foscam motion detection and night vision follow the Ring mode.

Ring Home or Away: motion detection on, night vision auto. Ring Disarmed: both off.
A camera in `foscam_arming.night_vision_off` keeps night vision off in every mode.
Only an explicit Disarmed disarms: an unreadable or unknown mode arms the cameras: a failure never turns a backup off.

Stateless: each run reads the Ring mode and every camera, and writes only what differs.
Cron on the prod host: */5 * * * * cd ~/Code && uv run python -m FoscamArming.arming
"""

import asyncio
import re
import sys
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass

import requests

from lib.config import NodeType, get_config
from lib.file_lock import acquire_lock
from lib.logger import get_logger
from RingSecurity.ring_manager import open_auth

DISARMED = "disarmed"
IR_AUTO, IR_MANUAL = "0", "1"
APP = "https://app.ring.com"

# One CGI call: (command, params) -> the reply's fields, "result" included.
Cgi = Callable[[str, dict[str, str]], dict[str, str]]


@dataclass(frozen=True)
class Target:
    """What one camera should be: motion detection on or off, night vision auto or off."""

    motion: bool
    night_vision: bool


def target_for(ring_mode: str | None, night_vision_off: bool) -> Target:
    armed = ring_mode != DISARMED
    return Target(motion=armed, night_vision=armed and not night_vision_off)


def make_cgi(ip: str, user: str, password: str, http: requests.Session) -> Cgi:
    def call(cmd: str, params: dict[str, str]) -> dict[str, str]:
        query = urllib.parse.urlencode({"cmd": cmd, **params, "usr": user, "pwd": password})
        text = http.get(f"http://{ip}:88/cgi-bin/CGIProxy.fcgi?{query}", timeout=10).text
        return dict(re.findall(r"<(\w+)>([^<]*)</\1>", text))

    return call


def _checked(cgi: Cgi, cmd: str, params: dict[str, str] | None = None) -> dict[str, str]:
    reply = cgi(cmd, params or {})
    if reply.get("result") != "0":
        raise RuntimeError(f"{cmd}: result {reply.get('result')}")
    return reply


def _motion_commands(cgi: Cgi) -> tuple[str, dict[str, str]]:
    """HD models (FI9900P) answer getMotionDetectConfig1; others getMotionDetectConfig."""
    for suffix in ("1", ""):
        reply = cgi(f"getMotionDetectConfig{suffix}", {})
        if reply.get("result") == "0":
            return f"setMotionDetectConfig{suffix}", reply
    raise RuntimeError("camera answers neither motion-config command")


def enforce(cgi: Cgi, target: Target) -> list[str]:
    """Bring one camera to the target. Returns the changes made, empty when it already matched."""
    changes: list[str] = []
    set_cmd, motion = _motion_commands(cgi)
    want_motion = "1" if target.motion else "0"
    if motion.get("isEnable") != want_motion:
        fields = {k: v for k, v in motion.items() if k != "result"}
        _checked(cgi, set_cmd, {**fields, "isEnable": want_motion})
        changes.append(f"motion {'on' if target.motion else 'off'}")
    mode = _checked(cgi, "getInfraLedConfig").get("mode")
    if target.night_vision:
        if mode != IR_AUTO:
            _checked(cgi, "setInfraLedConfig", {"mode": IR_AUTO})
            changes.append("night vision auto")
        return changes
    if mode != IR_MANUAL:
        _checked(cgi, "setInfraLedConfig", {"mode": IR_MANUAL})
        changes.append("night vision manual")
    if _checked(cgi, "getDevState").get("infraLedState") != "0":
        _checked(cgi, "closeInfraLed")
        changes.append("night vision off")
    return changes


async def _ring_mode(token_file: str, location_id: str) -> str:
    async with open_auth(token_file) as auth:
        reply = await auth.async_query(f"{APP}/api/v1/mode/location/{location_id}")
        return str(reply.json()["mode"])


def read_ring_mode(token_file: str, location_id: str) -> str | None:
    """The Ring mode, or None when it cannot be read (the token rotates, so hold its lock)."""
    try:
        with acquire_lock(token_file):
            return asyncio.run(_ring_mode(token_file, location_id))
    except Exception as e:  # any failure arms the cameras; the log says why
        get_logger(__name__).error(f"Ring mode unreadable, arming cameras: {type(e).__name__}: {e}")
        return None


def main() -> int:
    logger = get_logger(__name__)
    cfg = get_config()
    ring_mode = read_ring_mode(cfg.ring.token_file, cfg.foscam_arming.ring_location_id)
    http = requests.Session()
    failed = 0
    for name, node in cfg.node_check.node_configs.items():
        if node.node_type != NodeType.FOSCAM or not node.username or not node.password:
            continue
        target = target_for(ring_mode, name in cfg.foscam_arming.night_vision_off)
        try:
            changes = enforce(make_cgi(node.ip, node.username, node.password, http), target)
        except requests.RequestException as e:  # its text holds the URL, login included
            logger.error(f"{name}: unreachable ({type(e).__name__})")
            failed += 1
            continue
        except RuntimeError as e:
            logger.error(f"{name}: {e}")
            failed += 1
            continue
        if changes:
            logger.info(f"{name} (Ring {ring_mode or 'unknown'}): {', '.join(changes)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
