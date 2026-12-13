"""Tests for AlexaRoutines/schedules.py and the plan in routines.py — synthetic routines, no network."""

import json

import pytest

from AlexaRoutines import schedules as S
from AlexaRoutines.routines import live_schedules, make_plan

DIRECTORY = S.Directory(
    names_by_id={"uuid-lamp": "Lamp", "uuid-path": "Path Lights"}, customer_id="CUST"
)
TIME_PAYLOAD = {
    "schedule": {
        "@type": "RRULE",
        "triggerTime": "230000",
        "triggerTimes": None,
        "timeZoneId": "America/Los_Angeles",
        "recurrence": "RRULE:FREQ=WEEKLY;INTERVAL=1;BYDAY=SU,MO,TU,WE,TH,FR,SA",
    },
    "customer": {"@id": "CUST", "@type": "ac:Person"},
}
SUNSET_PAYLOAD = {
    "recurrencePattern": "RRULE:FREQ=WEEKLY;INTERVAL=1;BYDAY=MO,FR",
    "timeZoneId": "America/Los_Angeles",
    "timeOffset": -1800,
}


def as_live(body: dict, automation_id: str = "a1") -> dict:
    """Turn a write body back into the shape the read API returns."""
    trigger = json.loads(body["triggerJson"])
    trigger["payload"] = json.loads(trigger["payload"])
    return {
        "automationId": automation_id,
        "name": body["name"],
        "status": body["status"],
        "triggers": [trigger],
        "sequence": json.loads(body["sequenceJson"]),
    }


SPEC = {
    "name": "lights off",
    "at": "22:52",
    "actions": [
        {
            "parallel": [
                {"device": "Lamp", "ops": [{"type": "turnOff"}]},
                {"devices": ["Lamp"], "virtual": "LIGHT", "ops": [{"type": "turnOn"}]},
            ]
        },
        {"wait": 30},
        {"device": "Path Lights", "ops": [{"type": "turnOn"}]},
        {"raw": {"type": "DoNothing", "skillId": "noop", "operationPayload": {"doNothing": []}}},
    ],
}


def test_spec_survives_write_and_read() -> None:
    body = S.spec_to_body(SPEC, TIME_PAYLOAD, DIRECTORY, None)
    assert S.routine_to_spec(as_live(body), DIRECTORY) == S.canonical(SPEC)


def test_body_resolves_names_and_time() -> None:
    body = S.spec_to_body(SPEC, TIME_PAYLOAD, DIRECTORY, "b1")
    assert body["behaviorId"] == "b1" and body["status"] == "ENABLED"
    assert (
        json.loads(json.loads(body["triggerJson"])["payload"])["schedule"]["triggerTime"]
        == "225200"
    )
    nodes = json.loads(body["sequenceJson"])["startNode"]["nodesToExecute"]
    assert nodes[2]["operationPayload"]["target"] == "uuid-path"
    assert nodes[0]["nodesToExecute"][1]["operationPayload"]["target"] == "virtual@LIGHT@CUST"


def test_sunset_offset_and_days_round_trip() -> None:
    spec = {
        "name": "s",
        "sunset": -30,
        "days": ["FR", "MO"],
        "enabled": False,
        "actions": [{"wait": 5}],
    }
    body = S.spec_to_body(spec, SUNSET_PAYLOAD, DIRECTORY, None)
    assert S.routine_to_spec(as_live(body), DIRECTORY) == {
        "name": "s",
        "enabled": False,
        "sunset": -30,
        "days": ["MO", "FR"],
        "actions": [{"wait": 5}],
    }


def test_canonical_drops_every_day_list() -> None:
    assert "days" not in S.canonical(
        {"name": "x", "at": "20:00", "days": S.ALL_DAYS, "actions": []}
    )


def test_unquoted_time_is_refused() -> None:
    with pytest.raises(ValueError, match="quote the time"):
        S.canonical({"name": "x", "at": 1200, "actions": []})


def test_unknown_or_ambiguous_device_is_refused() -> None:
    twin = S.Directory(names_by_id={"a": "Lamp", "b": "Lamp"}, customer_id="C")
    with pytest.raises(ValueError, match="2 matches"):
        twin.target("Lamp")
    assert twin.target("id:a") == "a"


def test_plan_sorts_routines() -> None:
    same = as_live(S.spec_to_body(SPEC, TIME_PAYLOAD, DIRECTORY, None), "a1")
    moved = as_live(S.spec_to_body({**SPEC, "name": "moved"}, TIME_PAYLOAD, DIRECTORY, None), "a2")
    extra = as_live(S.spec_to_body({**SPEC, "name": "extra"}, TIME_PAYLOAD, DIRECTORY, None), "a3")
    voice = {"name": "voice", "triggers": [{"type": "CustomUtterance"}]}
    live = live_schedules([same, moved, extra, voice])
    desired = {
        n: S.canonical(s)
        for n, s in {
            "lights off": SPEC,
            "moved": {**SPEC, "name": "moved", "at": "23:00"},
            "new": {**SPEC, "name": "new"},
        }.items()
    }
    plan = make_plan(desired, live, DIRECTORY)
    assert (plan.create, plan.update, plan.unchanged, plan.unlisted) == (
        ["new"],
        ["moved"],
        ["lights off"],
        ["extra"],
    )


def test_loose_values_settle_after_one_write() -> None:
    spec = {"name": "loose", "at": "8:05", "actions": [{"parallel": [{"wait": "5"}]}]}
    body = S.spec_to_body(spec, TIME_PAYLOAD, DIRECTORY, None)
    assert S.routine_to_spec(as_live(body), DIRECTORY) == S.canonical(spec)
    assert S.canonical(spec)["at"] == "08:05"
