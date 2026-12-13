# AlexaRoutines

Gotchas and history: [Logbook.md](Logbook.md).

`config/local.yaml` holds every Alexa **schedule** routine (time, sunset or sunrise trigger) under
`alexa.schedules`. This module syncs Alexa to that list. Voice, alarm, occupancy and arm-state routines
are not touched.

| Command | Does |
|---|---|
| `uv run python -m AlexaRoutines.routines export` | Prints the live schedules as YAML for `local.yaml` |
| `uv run python -m AlexaRoutines.routines plan` | Lists what `apply` would create or update, and live schedules missing from the config |
| `uv run python -m AlexaRoutines.routines apply` | Writes the changes, then reads every schedule back and fails on any difference |
| `... apply --prune` | Also deletes live schedules missing from the config. Refused when the list is empty |
| `uv run python -m AlexaRoutines.dump <dir>` | Saves the raw routines, devices and groups as JSON |

## Setup

1. `make node-deps`
2. Sign in once: `node AlexaRoutines/login.cjs config/tokens/alexa_cookie.json`, then open
   http://127.0.0.1:3456 and sign in to Amazon. Amazon lists a new device, "homely-vibes AlexaRoutines".
   Run the same command again later to refresh the cookie without a browser.

## A schedule spec

```yaml
alexa:
  schedules:
    - name: evening path lights on
      enabled: true
      at: "20:00"              # quote it: YAML reads 20:00 as a number. Or sunset: -30 / sunrise: 0 (minutes)
      days: [MO, TU]           # leave out for every day
      actions:                 # in order; {parallel: [...]} runs a list at once
        - device: Path Lights  # Alexa device or group name; id:<entityId> when it has no name
          ops: [{type: turnOn, instance: zone-1}]   # Alexa's own operations, as read
        - wait: 30
        - raw: {type: ..., skillId: ..., operationPayload: {...}}   # any other action, kept as read
```

A light group that Alexa targets virtually reads as `devices: [names]` with `virtual: LIGHT`.
A new routine copies its trigger from a live routine of the same trigger type.
