# RingBeams

Gotchas, incidents and error reference: [Logbook.md](Logbook.md).

Daily health check for **Ring Beams** motion sensors and **Ring Alarm** contact/motion sensors, keypads, and range extenders.

Complements `RingSecurity/`, which covers Ring's cameras and doorbells via REST. Beams + Alarm state is only available on Ring's socket.io real-time channel, which no maintained Python library speaks — so this module shells out to a small Node.js sidecar (`fetch_status.js`) built on `ring-client-api` (dgreif/ring).

- **P1 alert** — battery below `battery_threshold_pct` (default 25%) OR Ring's own `batteryStatus` of `low` / `warn`
- **P1 alert** — sensor offline: `commStatus` other than `ok`, `lastCommTime` older than `offline_after_hours` (default 36: contact sensors poll every 12 h), or `acStatus == "error"` (base station on backup battery). A sensor that stopped talking (comm error or last seen too long ago) keeps its last battery report, so a low level is appended to its offline line (`last battery 16%`) instead of a separate low-battery alert. Mains loss alone does not count: the base station still talks, so its level is current
- **P1 alert** — `tamperStatus == "tamper"`, on any device
- **P1 alert** — partial sidecar failure (some locations returned errors), zero devices returned, or generic sidecar error
- **P0 alert** — sidecar auth failure (needs re-auth)
- **P-2 ping** — `Ring Sensors: healthy` / `Devices N · Health ok · Tamper ok · Locations ok` when every check passes. Health covers battery, comm and mains power. Any finding sends only its alert, no ping, so a morning with neither means the job did not run

The battery threshold skips wired devices (base stations, adapters, keypads, range extenders on mains): `batteryLevel: null` or `batteryStatus in {"none", "charging", "charged"}`. Ring's own `low` / `warn` status still alerts on them. Offline and tamper apply to every device. Hubs and adapters send `lastCommTime: 0` (no time), so `commStatus` (and `acStatus` on the base station) covers them. Contact sensors reporting `faulted: true` (a door currently open) are ignored — that's user state, not sensor health.

## Setup

### 1. Node.js runtime

```bash
brew install node          # macOS
# or apt-get install nodejs npm on Linux
```

### 2. Install sidecar deps

```bash
make node-deps
```
Creates `RingBeams/node_modules/` (gitignored). Runs `npm ci --ignore-scripts`:
`ring-client-api` pulls in `ffmpeg-for-homebridge`, whose postinstall downloads a
69 MB static ffmpeg from GitHub Releases. RingBeams never streams camera video, so
skipping install scripts halves the tree (150 MB -> 80 MB) and removes the only
network- and arch-dependent install step.

### 3. Reuse RingSecurity token

RingBeams reads `config/tokens/ring_auth_token.json` — the same OAuth token RingSecurity maintains. Do a one-time 2FA auth via RingSecurity if you haven't already:

```bash
uv run python RingSecurity/ring_manager.py auth
```

If the token later expires, RingBeams emits a P0 "Ring: Auth Required" Pushover; re-run the RingSecurity auth command.

### 4. Pushover token

Reuses the `Ring Security` token slot in `config/local.yaml` (same app as RingSecurity):
```yaml
pushover:
  tokens:
    Ring Security: <your-pushover-app-token>
```

## Daily run

```bash
uv run python RingBeams/beams_manager.py check 2>&1 | tee /tmp/ring_beams.log
```

## Cron

```
0 9 * * * cd $HOMELY_VIBES && uv run python RingBeams/beams_manager.py check >> ~/logs/ring_beams.log 2>&1
```

Node must be on `PATH` inside the cron env. If cron can't find `node`, add to the top of your crontab:
```
PATH=/opt/homebrew/bin:/usr/bin:/bin
```
(Adjust for Linux — usually `/usr/local/bin` or `/usr/bin`.)

## Config dump

A backup of every Ring device, which changes no device setting: cameras, doorbells, chimes, modes, alarm sensors,
keypads and Beams. Run it from the primary checkout, because the token path is relative:

```bash
uv run python RingBeams/config_dump.py --out /path/outside/this/repo 2>&1 | tee /tmp/ring_config_dump.log
```

It writes `ring_dump.json` and `devices.md`, both `0600`. Keep them out of this repo:
`ring_dump.json` holds the home address, and `devices.md` holds room names. The dump's own REST
calls are all GETs, and the sidecar only asks for the device list. Login and `ring-client-api` still
write to Ring's record of this client (session, push token), as the daily checks do. The refresh
token rotates, so the run holds the token flock.

`devices.md` lists each camera's mode rules: motion, motion warning and live view in Disarmed, Home
and Away. The per-device motion flags in `ring_dump.json` show only the mode at the time of the dump.

It writes nothing if the account device list, the sidecar, the secret check or the index render fails. An
optional endpoint that fails is recorded in `_fetch_log`.

## Tests

```bash
uv run python -m pytest RingBeams -v
```
Sidecar subprocess is mocked with a tiny `sh` script for the happy-path / auth-error tests — no `patch()` on production code.

## Architecture

```
cron ──> beams_manager.py ──subprocess──> fetch_status.js ──socket.io──> Ring
             │                                    │
             │ parses JSON stdout                 │ authenticates via refresh_token
             └──> Pushover alerts                 └──> writes rotated refresh_token back
```

`beams_manager` holds the Ring token flock (shared with RingSecurity) across the sidecar and hands the sidecar the lock's fd, so the lock outlives a hard-killed parent for as long as the sidecar runs. The sidecar bounds itself with `RING_BEAMS_TIMEOUT_S` (set from `sidecar_timeout_seconds`) via `watchdog.js`.

The sidecar exits promptly (~3s on your account) after emitting one JSON burst. It also writes any rotated refresh_token back to the same file, preserving the Python OAuth JSON envelope.
