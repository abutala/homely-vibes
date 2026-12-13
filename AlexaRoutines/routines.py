"""Manage Alexa schedule routines from config/local.yaml (alexa.schedules).

  uv run python -m AlexaRoutines.routines export          # live schedules as YAML, for local.yaml
  uv run python -m AlexaRoutines.routines plan            # what apply would change
  uv run python -m AlexaRoutines.routines apply [--prune] # write; --prune deletes unlisted schedules

Apply reads every written routine back and fails if it differs from the config.
"""

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import cast

import requests
from omegaconf import OmegaConf

from AlexaRoutines.alexa_client import AlexaClient, AlexaSession
from AlexaRoutines.schedules import (
    BATCH,
    Directory,
    canonical,
    is_schedule,
    routine_to_spec,
    spec_to_body,
    trigger_type_of,
)
from lib.config import get_config


@dataclass(frozen=True)
class Plan:
    """Differences between the config and the live schedule routines, by name."""

    create: list[str]
    update: list[str]
    unchanged: list[str]
    unlisted: list[str]


def directory(client: AlexaClient, routines: list[dict]) -> Directory:
    names = {
        e["legacyAppliance"]["entityId"]: e["friendlyName"]
        for e in client.endpoints_with_entity_ids()
        if e.get("legacyAppliance")
    }
    for group in client.groups()["applianceGroups"]:
        names[group["groupId"]] = group["name"]
    return Directory(names_by_id=names, customer_id=_customer_id(routines))


def _customer_id(routines: list[dict]) -> str:
    for routine in routines:
        stack = [routine["sequence"]["startNode"]]
        while stack:
            node = stack.pop()
            stack.extend(node.get("nodesToExecute") or [])
            if node.get("type") == BATCH:
                return cast(str, node["operationPayload"]["customerId"])
    raise ValueError("No smart-home action in any routine, so no customer id to copy")


def live_schedules(routines: list[dict]) -> dict[str, dict]:
    found: dict[str, dict] = {}
    for routine in filter(is_schedule, routines):
        if routine["name"] in found:
            raise ValueError(f"Two Alexa schedule routines are named {routine['name']!r}")
        found[routine["name"]] = routine
    return found


def make_plan(desired: dict[str, dict], live: dict[str, dict], d: Directory) -> Plan:
    current = {name: routine_to_spec(r, d) for name, r in live.items()}
    return Plan(
        create=[n for n in desired if n not in live],
        update=[n for n in desired if n in live and desired[n] != current[n]],
        unchanged=[n for n in desired if n in live and desired[n] == current[n]],
        unlisted=[n for n in live if n not in desired],
    )


def template_payload(trigger_type: str, own: dict | None, routines: list[dict]) -> dict:
    """A trigger payload to edit: the routine's own, else any routine's of the same type."""
    if own is not None and own["triggers"][0]["type"] == trigger_type:
        return cast(dict, own["triggers"][0]["payload"])
    for routine in routines:
        if is_schedule(routine) and routine["triggers"][0]["type"] == trigger_type:
            return cast(dict, routine["triggers"][0]["payload"])
    raise ValueError(f"No existing {trigger_type} routine to copy a trigger from")


def apply(client: AlexaClient, desired: dict[str, dict], prune: bool) -> int:
    routines = client.routines()
    live = live_schedules(routines)
    d = directory(client, routines)
    plan = make_plan(desired, live, d)
    for name in plan.create + plan.update:
        own = live.get(name)
        payload = template_payload(trigger_type_of(desired[name]), own, routines)
        body = spec_to_body(desired[name], payload, d, own["automationId"] if own else None)
        client.write_routine(body, own["automationId"] if own else None)
        print(f"{'updated' if own else 'created'}: {name}")
    if prune:
        for name in plan.unlisted:
            client.delete_routine(live[name]["automationId"])
            print(f"deleted: {name}")
    after = make_plan(desired, live_schedules(client.routines()), d)
    if after.create or after.update:
        print(f"Read-back differs from config: {after.create + after.update}")
        return 1
    print(f"Read-back matches config: {len(after.unchanged)} schedules")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["export", "plan", "apply"])
    parser.add_argument("--prune", action="store_true", help="delete schedules not in config")
    args = parser.parse_args()
    cfg = get_config().alexa
    client = AlexaClient(
        AlexaSession.from_token_file(Path(cfg.token_file)), cfg.base_url, requests.Session()
    )
    if args.command == "export":
        routines = client.routines()
        d = directory(client, routines)
        specs = [routine_to_spec(r, d) for r in live_schedules(routines).values()]
        print(OmegaConf.to_yaml(OmegaConf.create({"alexa": {"schedules": specs}})))
        return 0
    desired = {s["name"]: canonical(s) for s in cfg.schedules}
    if len(desired) != len(cfg.schedules):
        raise ValueError("alexa.schedules has two entries with one name")
    if args.prune and not desired:
        raise ValueError("Refusing --prune with no schedules in config: it would delete them all")
    if args.command == "apply":
        return apply(client, desired, args.prune)
    routines = client.routines()
    plan = make_plan(desired, live_schedules(routines), directory(client, routines))
    for label, names in vars(plan).items():
        print(f"{label}: {names}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
