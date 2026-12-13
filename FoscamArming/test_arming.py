"""Tests for FoscamArming/arming.py — a fake camera stands in for the CGI API, no network."""

import pytest

from FoscamArming.arming import Target, enforce, target_for


class FakeCamera:
    """Answers Foscam CGI commands from a small state; records every set."""

    def __init__(self, hd: bool, motion: str = "1", ir_mode: str = "0", ir_led: str = "1") -> None:
        self.suffix = "1" if hd else ""
        self.motion = {"isEnable": motion, "linkage": "10", "sensitivity": "1", "schedule0": "x"}
        self.ir_mode, self.ir_led = ir_mode, ir_led
        self.sets: list[str] = []

    def __call__(self, cmd: str, params: dict[str, str]) -> dict[str, str]:
        if cmd == f"getMotionDetectConfig{self.suffix}":
            return {"result": "0", **self.motion}
        if cmd == f"setMotionDetectConfig{self.suffix}":
            assert set(params) == set(self.motion), "a set must send back every field"
            self.motion = dict(params)
        elif cmd == "getInfraLedConfig":
            return {"result": "0", "mode": self.ir_mode}
        elif cmd == "setInfraLedConfig":
            self.ir_mode = params["mode"]
        elif cmd == "getDevState":
            return {"result": "0", "infraLedState": self.ir_led}
        elif cmd == "closeInfraLed":
            self.ir_led = "0"
        else:
            return {"result": "-3"}
        self.sets.append(cmd)
        return {"result": "0"}


@pytest.mark.parametrize(
    ("mode", "nv_off", "expected"),
    [
        ("home", False, Target(motion=True, night_vision=True)),
        ("away", False, Target(motion=True, night_vision=True)),
        ("disarmed", False, Target(motion=False, night_vision=False)),
        ("home", True, Target(motion=True, night_vision=False)),
        (None, False, Target(motion=True, night_vision=True)),
        ("custom", False, Target(motion=True, night_vision=True)),
    ],
)
def test_target_follows_ring_mode(mode: str | None, nv_off: bool, expected: Target) -> None:
    assert target_for(mode, nv_off) == expected


@pytest.mark.parametrize("hd", [True, False])
def test_disarm_turns_motion_and_night_vision_off(hd: bool) -> None:
    cam = FakeCamera(hd=hd)
    changes = enforce(cam, Target(motion=False, night_vision=False))
    assert changes == ["motion off", "night vision manual", "night vision off"]
    assert (cam.motion["isEnable"], cam.motion["linkage"], cam.ir_mode, cam.ir_led) == (
        "0",
        "10",
        "1",
        "0",
    )


def test_arm_restores_motion_and_auto_night_vision() -> None:
    cam = FakeCamera(hd=True, motion="0", ir_mode="1", ir_led="0")
    assert enforce(cam, Target(motion=True, night_vision=True)) == [
        "motion on",
        "night vision auto",
    ]
    assert (cam.motion["isEnable"], cam.ir_mode) == ("1", "0")


def test_matching_camera_gets_no_writes() -> None:
    cam = FakeCamera(hd=False, motion="1", ir_mode="0")
    assert enforce(cam, Target(motion=True, night_vision=True)) == []
    assert cam.sets == []


def test_led_back_on_after_reboot_is_closed_again() -> None:
    cam = FakeCamera(hd=False, motion="1", ir_mode="1", ir_led="1")
    assert enforce(cam, Target(motion=True, night_vision=False)) == ["night vision off"]


def test_failed_set_raises() -> None:
    def refuses(cmd: str, params: dict[str, str]) -> dict[str, str]:
        if cmd.startswith("get"):
            return {"result": "0", "isEnable": "1", "mode": "0"}
        return {"result": "-4"}

    with pytest.raises(RuntimeError, match="result -4"):
        enforce(refuses, Target(motion=False, night_vision=False))
