"""Alexa schedule routines as plain specs: read a live routine into a spec, and build a write body.

A spec is what config/local.yaml holds under alexa.schedules:

    name: evening lights off
    enabled: true
    at: "23:00"            # or sunset: <minutes offset>, or sunrise: <minutes offset>
    days: [MO, TU]         # left out when every day
    actions:               # run in order; a parallel item runs its list at once
      - device: Porch Light
        ops: [{type: turnOff}]
      - wait: 30
      - parallel: [...]
      - raw: {type: ..., skillId: ..., operationPayload: {...}}

Only routines with a time, sunset or sunrise trigger are schedules. Others stay app-managed.
"""

import copy
import json
from dataclasses import dataclass
from typing import Any

TIME = "AbsoluteTimeSchedule"
SUNSET = "Alexa.Trigger.Event.Sunset"
SUNRISE = "Alexa.Trigger.Event.Sunrise"
TRIGGER_KEYS = {TIME: "at", SUNSET: "sunset", SUNRISE: "sunrise"}
ALL_DAYS = ["SU", "MO", "TU", "WE", "TH", "FR", "SA"]
SCHEDULE_SKILL = "amzn1.ask.1p.routines.schedule"
BATCH, WAIT = "Alexa.SmartHome.Batch", "Alexa.System.Wait"
SKILLS = {BATCH: "amzn1.ask.1p.smarthome", WAIT: "amzn1.ask.1p.wait"}
MODEL = "com.amazon.alexa.behaviors.model."
SERIAL, PARALLEL, OP_NODE = (
    MODEL + "SerialNode",
    MODEL + "ParallelNode",
    MODEL + "OpaquePayloadOperationNode",
)


@dataclass(frozen=True)
class Directory:
    """Smart-home target ids and their Alexa names, both ways."""

    names_by_id: dict[str, str]
    customer_id: str

    def name(self, target: str) -> str:
        return self.names_by_id.get(target, f"id:{target}")

    def target(self, name: str) -> str:
        if name.startswith("id:"):
            return name[3:]
        ids = [i for i, n in self.names_by_id.items() if n == name]
        if len(ids) != 1:
            raise ValueError(f"Alexa device or group {name!r}: {len(ids)} matches, need 1")
        return ids[0]


def is_schedule(routine: dict) -> bool:
    triggers = routine.get("triggers") or []
    return len(triggers) == 1 and triggers[0]["type"] in TRIGGER_KEYS


def canonical(spec: dict) -> dict:
    """Fill defaults so a hand-written spec compares equal to one read from Alexa."""
    out = {"name": spec["name"], "enabled": spec.get("enabled", True)}
    when = [k for k in ("at", "sunset", "sunrise") if spec.get(k) is not None]
    if len(when) != 1:
        raise ValueError(f"{spec['name']!r}: give exactly one of at, sunset, sunrise")
    out[when[0]] = _canonical_at(spec) if when[0] == "at" else int(spec[when[0]])
    days = spec.get("days") or ALL_DAYS
    if sorted(days, key=ALL_DAYS.index) != ALL_DAYS:
        out["days"] = sorted(days, key=ALL_DAYS.index)
    out["actions"] = [_canonical_action(a) for a in spec["actions"]]
    return out


def _canonical_at(spec: dict) -> str:
    """'8:00' and '08:00' are one time. A bare 20:00 in YAML is a number, so refuse it."""
    if not isinstance(spec["at"], str):
        raise ValueError(
            f'{spec["name"]!r}: quote the time, at: "20:00" (YAML reads 20:00 as a number)'
        )
    hh, mm = spec["at"].split(":")
    return f"{int(hh):02d}:{int(mm):02d}"


def _canonical_action(action: dict) -> dict:
    for kind in ("serial", "parallel"):
        if kind in action:
            return {kind: [_canonical_action(a) for a in action[kind]]}
    if "wait" in action:
        return {"wait": int(action["wait"])}
    return action


def routine_to_spec(routine: dict, directory: Directory) -> dict:
    trigger = routine["triggers"][0]
    payload = trigger["payload"]
    key = TRIGGER_KEYS[trigger["type"]]
    spec: dict[str, Any] = {"name": routine["name"], "enabled": routine["status"] == "ENABLED"}
    if key == "at":
        hhmmss = payload["schedule"]["triggerTime"]
        spec["at"] = f"{hhmmss[:2]}:{hhmmss[2:4]}"
        rule = payload["schedule"]["recurrence"]
    else:
        spec[key] = int(payload.get("timeOffset") or 0) // 60
        rule = payload["recurrencePattern"]
    spec["days"] = _rule_days(rule)
    spec["actions"] = _node_actions(routine["sequence"]["startNode"], directory)
    return canonical(spec)


def _rule_days(rule: str) -> list[str]:
    for part in rule.removeprefix("RRULE:").split(";"):
        if part.startswith("BYDAY="):
            return part[len("BYDAY=") :].split(",")
    return list(ALL_DAYS)


def _node_actions(node: dict, directory: Directory) -> list[dict]:
    if node["@type"] != SERIAL:
        return [_node_action(node, directory)]
    return [_node_action(child, directory) for child in node["nodesToExecute"]]


def _node_action(node: dict, directory: Directory) -> dict:
    if node["@type"] == SERIAL:
        return {"serial": [_node_action(c, directory) for c in node["nodesToExecute"]]}
    if node["@type"] == PARALLEL:
        return {"parallel": [_node_action(c, directory) for c in node["nodesToExecute"]]}
    if node["type"] not in (WAIT, BATCH):
        return {
            "raw": {
                "type": node["type"],
                "skillId": node["skillId"],
                "operationPayload": node["operationPayload"],
            }
        }
    payload = {k: v for k, v in node["operationPayload"].items() if k != "customerId"}
    if node["type"] == WAIT:
        return {"wait": payload["waitTimeInSeconds"]}
    if node["type"] == BATCH and set(payload) <= {"target", "operations", "filter"}:
        action: dict[str, Any] = {"ops": payload["operations"]}
        if "filter" in payload:
            action["devices"] = [directory.name(i) for i in payload["filter"]["includeList"]]
            action["virtual"] = payload["filter"]["deviceType"]
        else:
            action["device"] = directory.name(payload["target"])
        return action
    return {
        "raw": {
            "type": node["type"],
            "skillId": node["skillId"],
            "operationPayload": node["operationPayload"],
        }
    }


def spec_to_body(
    spec: dict, template_payload: dict, directory: Directory, behavior_id: str | None
) -> dict:
    """Build the PUT/POST body the Alexa behaviors API takes (format in my-bin alexa_routines.md)."""
    spec = canonical(spec)
    trigger_type, payload = _trigger(spec, template_payload)
    trigger_json = json.dumps(
        {
            "@type": MODEL + "Trigger",
            "id": None,
            "skillId": SCHEDULE_SKILL,
            "type": trigger_type,
            "payload": json.dumps(payload),
        }
    )
    start = {
        "@type": SERIAL,
        "name": None,
        "nodesToExecute": [_action_node(a, directory) for a in spec["actions"]],
    }
    body = {
        "name": spec["name"],
        "status": "ENABLED" if spec["enabled"] else "DISABLED",
        "triggerJson": trigger_json,
        "triggerJsonList": [trigger_json],
        "sequenceJson": json.dumps({"@type": MODEL + "Sequence", "startNode": start}),
    }
    if behavior_id is not None:
        body["behaviorId"] = behavior_id
    return body


def trigger_type_of(spec: dict) -> str:
    key = next(k for k in ("at", "sunset", "sunrise") if k in canonical(spec))
    return {v: k for k, v in TRIGGER_KEYS.items()}[key]


def _trigger(spec: dict, template_payload: dict) -> tuple[str, dict]:
    payload = copy.deepcopy(template_payload)
    days = spec.get("days", ALL_DAYS)
    rule = f"RRULE:FREQ=WEEKLY;INTERVAL=1;BYDAY={','.join(days)}"
    if "at" in spec:
        hh, mm = spec["at"].split(":")
        payload["schedule"].update(
            {
                "triggerTime": f"{int(hh):02d}{int(mm):02d}00",
                "triggerTimes": None,
                "recurrence": rule,
            }
        )
        return TIME, payload
    key = "sunset" if "sunset" in spec else "sunrise"
    payload.update({"timeOffset": int(spec[key]) * 60, "recurrencePattern": rule})
    return (SUNSET if key == "sunset" else SUNRISE), payload


def _action_node(action: dict, directory: Directory) -> dict:
    for kind in ("serial", "parallel"):
        if kind in action:
            return {
                "@type": SERIAL if kind == "serial" else PARALLEL,
                "name": None,
                "nodesToExecute": [_action_node(a, directory) for a in action[kind]],
            }
    if "wait" in action:
        return _op(WAIT, SKILLS[WAIT], {"waitTimeInSeconds": int(action["wait"])})
    if "raw" in action:
        raw = action["raw"]
        return _op(raw["type"], raw["skillId"], raw["operationPayload"])
    payload: dict[str, Any] = {"customerId": directory.customer_id, "operations": action["ops"]}
    if "virtual" in action:
        payload["target"] = f"virtual@{action['virtual']}@{directory.customer_id}"
        payload["filter"] = {
            "deviceType": action["virtual"],
            "includeList": [directory.target(n) for n in action["devices"]],
        }
    else:
        payload["target"] = directory.target(action["device"])
    return _op(BATCH, SKILLS[BATCH], payload)


def _op(op_type: str, skill_id: str, payload: dict) -> dict:
    return {
        "@type": OP_NODE,
        "type": op_type,
        "skillId": skill_id,
        "operationPayload": payload,
        "context": None,
    }
