# NetworkCheck

Gotchas, incidents and error reference: [Logbook.md](Logbook.md).

Network uplink monitoring — speed tests and external IP tracking for the home network. Reports via email and Pushover.

## Components

### `test_uplink.py` — Speed test

Runs `speedtest-cli` and classifies the link:

| Status | Condition |
|--------|-----------|
| **Good** | DL ≥ `min_dl_bw` AND UL ≥ `min_ul_bw` |
| **Degraded** | DL ≥ 80% threshold AND UL ≥ 80% threshold |
| **Bad** | Below 80% of either threshold |

Supports `--max_retries N` (waits 60s between attempts) and `--always_email` to force email delivery.

Thresholds configured in `config/default.yaml` → `network_check`:
```yaml
network_check:
  min_dl_bw: 150  # Mbps
  min_ul_bw: 4    # Mbps
```

### `external_ip_reporter.py` — IP change monitor

Fetches the current external IP from a cascade of services (ipify → icanhazip → checkip) and reports via email + Pushover. Useful for detecting dynamic IP changes.

## Notifications

Both scripts use:
- **Email** via `lib.Mailer`
- **Pushover** via the `NetworkCheck` app token (`config/local.yaml` → `pushover.tokens.NetworkCheck`)

## Prerequisites

### Speedtest CLI

The uplink test requires the [Speedtest CLI by Ookla](https://www.speedtest.net/apps/cli). It is auto-detected via `PATH`.

**macOS:**
```bash
brew install speedtest
```

**Linux (Debian/Ubuntu):**
```bash
sudo apt-get install speedtest
```

**Linux (Raspberry Pi / snap):**
```bash
sudo snap install speedtest
```

Verify with:
```bash
speedtest --version
```

## Usage

```bash
# Speed test (single attempt)
uv run python -m NetworkCheck.test_uplink

# Speed test with 3 retries
uv run python -m NetworkCheck.test_uplink --max_retries 3

# Speed test with email
uv run python -m NetworkCheck.test_uplink --always_email

# External IP report
uv run python -m NetworkCheck.external_ip_reporter
```

---

## `uplink_watchdog.py` — Deco watchdog (deadman's switch)

Detects independent failures — a wedged WAN plane, and a mesh that has stopped
serving Wi-Fi — and reboots the Deco **over its own local admin API**: no power
cut, no cloud, no hardware. What each fault looks like, and why the admin API is
still reachable during it: [Logbook.md](Logbook.md).

### Module layout

One concern per file, so the risky part is small enough to read in one sitting:

| File | Job |
|---|---|
| `probes.py` | The only code that touches the real network |
| `modem_client.py` | The upstream gateway's admin UI. Reboot only, by construction |
| `watchdog_state.py` | What survives between cron ticks, and its atomic write |
| `watchdog_policy.py` | **When to act,** for both faults. Pure function of (state, now, config) — the entire risk surface |
| `uplink_watchdog.py` | Orchestration + CLI |
| `deco_client.py` | The Deco local admin API |
| `common.py` | Notifier, invocation banner and the shared Deco admin lock |

### How it works

Cron runs `check` every few minutes. Each tick:

1. **Probe the internet** — raw `ip:port` TCP connects, no DNS. A DNS-based
   probe reports a false outage when only the Deco's DNS proxy died, and false
   health when a captive resolver answers.
2. **Count the radios** — only when the uplink is up and `min_wireless_clients`
   is set: ask the Deco for its client list and count the clients that are not
   wired. Below the floor is a fault; an unreadable census counts as zero. There
   is deliberately no LAN/gateway probe — see [Logbook.md](Logbook.md).
3. **Decide** — `should_act()` is the entire policy surface; see
   [Logbook.md](Logbook.md).
4. **Act** — reboot **every** unit in the mesh over the local API, in a single
   call (the router takes the whole `mac_list`). All of them, not just the
   master: a wedged mesh is not reliably a master-only fault, and satellites
   re-establish backhaul faster from a cold start than against a master that
   just restarted under them.
5. **Persist** — outage clock, action log and queued notifications go to
   `{logging_dir}/uplink_watchdog_state.json` via an atomic tmp + `os.replace`.
   A truncated state file would silently reset the outage clock.

On a **healthy** tick it instead runs the Wi-Fi cycle and the daily credential
check (both described in [Logbook.md](Logbook.md)).

### Configuration

Safe defaults live in `config/default.yaml` under `network_check.uplink_watchdog`;
the **admin password goes in `config/local.yaml`** (gitignored, symlinked to the
private personal-config repo — same place every other credential in this repo
lives, alongside `august:`, `ring:`, `tesla:`, `rheem:`):

```yaml
# config/local.yaml
network_check:
  uplink_watchdog:
    enabled: true
    deco_password: your_deco_admin_password   # the TP-Link *local* admin password
    deco_host: "http://192.168.x.x"
    min_wireless_clients: 25                  # measure yours with `clients` first
    modem_host: "http://10.0.0.1"             # optional second lever
    modem_password: your_gateway_admin_password
```

The watchdog ships `enabled: false`. Nothing runs until you flip it.

| Key | Default | Meaning |
|---|---|---|
| `outage_threshold_secs` | `7200` | Confirmed downtime before the first action |
| `retry_interval_secs` | `7200` | Minimum gap between actions |
| `max_actions_per_day` | `0` | `0` = unlimited. A cap keeps a multi-day ISP outage from becoming an all-night reboot loop |
| `auth_check_interval_secs` | `86400` | Credential check cadence. Only fires when the radio check is off — with it on, every healthy cycle already logs in. `0` disables |
| `probe_targets` | raw `ip:port` list | DNS-free reachability targets |
| `min_wireless_clients` | `0` | Radio-check floor. `0` disables — measure yours with `clients` first |
| `modem_host` | `""` | Upstream gateway, rebooted first on an internet fault. `""` disables |
| `modem_username` / `modem_password` | `admin` / `""` | Gateway admin credential; password in `local.yaml` |

### Usage

```bash
# One-shot check (this is what cron runs)
uv run python -m NetworkCheck.uplink_watchdog check

# Decide and log, never act -- also exercises the full login handshake
uv run python -m NetworkCheck.uplink_watchdog check --dry-run

# Dump persisted state; no side effects
uv run python -m NetworkCheck.uplink_watchdog status

# Credential smoke test: log in and list the mesh. Read-only -- the only
# command that exercises the full handshake without rebooting anything.
# Run this FIRST on any new host.
uv run python -m NetworkCheck.uplink_watchdog probe

# Wireless client census -- read-only. Run this before setting
# min_wireless_clients, and again overnight when the count bottoms out.
uv run python -m NetworkCheck.uplink_watchdog clients

# Operator escape hatches. Both take the network down; neither is read-only.
uv run python -m NetworkCheck.uplink_watchdog reboot-all      # the mesh, ~2-3 min
uv run python -m NetworkCheck.uplink_watchdog reboot-modem    # the gateway, ~4 min

# Operator escape hatch: reboot the whole mesh right now (~2-3 min outage)
uv run python -m NetworkCheck.uplink_watchdog reboot-all
```

Cron on the Linux prod host:

```
*/10 * * * * cd $HOMELY_VIBES && uv run python -m NetworkCheck.uplink_watchdog check >> ~/logs/uplink_watchdog.log 2>&1
```

### Alert priorities

Per the repo convention (`P{N}` == Pushover `priority=N`):

- **P1** — an action was taken (either fault); the Deco could not be reached to
  reboot it; a reboot that did not confirm.
- **P0** — Deco admin auth failure, or a failed gateway check (bad password, or
  `btn1` no longer labelled as the reboot). Both are chores, not emergencies.
- **P-1** — recovered (silent, informational). Skipped entirely when the whole
  fault window was an unreadable census — see fail-closed in
  [Logbook.md](Logbook.md).
- **silent** — a failed client census and a failed modem reboot. Both are
  logged; neither is worth a notification, because the clock keeps running and
  the reboot that follows carries its own P1.

### Testing

```bash
uv run python -m pytest NetworkCheck/ -v
```

Fake sessions and injected probes/clients — no `patch()`, per repo convention.
The Deco tests speak the real wire format: replies are AES-encrypted with the
client's own session key and the `sign` blob is RSA-decrypted and asserted on,
so the crypto is genuinely exercised rather than mocked away.

---

## `iot_gatekeeper.py` — IoT network gatekeeper

Blocks any device whose MAC is not on an allowlist, on each network in
`enforce_interfaces` (by default only **IoT**). On each network in
`shadow_interfaces` it only pushes what it would block, so a network can be
watched before it is enforced. Networks in neither list are never touched, so
devices there may change their MAC freely. On an enforced network, an iPhone
needs a fixed (not rotating) private address. Use it when a password is widely
known and the devices are too hard to re-provision with a new one. Why not the Deco's own
Allow List, and what was measured: [Logbook.md](Logbook.md).

| File | Job |
|---|---|
| `gatekeeper_policy.py` | **Who to block.** Pure function of (clients, allowlist, blocklist) |
| `iot_gatekeeper.py` | Orchestration, state, alerts, CLI |

Each tick reads the client list and the blocklist, then blocks every online,
wireless client on an enforced interface that is not allowlisted and not already
blocked. A stranger on a shadow interface gets one push a day and no block; more
of them than `max_blocks_per_tick` gets one summary push instead. It blocks
**nothing** that tick, and alerts, when:

- the allowlist is empty, or an enforced network shows no clients;
- `enforce_interfaces` is empty (to stop blocking, set `enabled: false`), or an
  interface name is unknown, or is both enforced and shadowed;
- more unknown devices appear than `max_blocks_per_tick` AND they are more than
  `max_unknown_share` of the live wireless clients on the enforced networks (a
  broken allowlist). Fewer than that share: it blocks the first
  `max_blocks_per_tick` (by MAC) and the rest on later ticks, so spoofing a few
  MACs cannot trip the cap;
- the Deco cannot be read (alert after 3 ticks in a row);
- the login fails (and pauses for an hour, so it cannot lock the account).

A MAC that is unknown on an enforced network but also present on a network that
is not enforced is reported, not blocked: the Deco blocklist is mesh-wide.

The block takes the device off the Wi-Fi. A blocked device stays blocked on every
later join until you unblock it, on every SSID: a visitor blocked on main cannot
join guest either until it is unblocked.

**Undo from the phone:** unblock the device in the Deco app (Blocked clients). The
job records every MAC it blocks; one that leaves the blocklist without the job
unblocking it was unblocked by hand, so the job stops blocking it and pushes once
with the `allowed_macs` line to add. It stays allowed until then (`released` in
the state file); the CLI `unblock` does the same.

### Setup

```bash
# 1. Print a network's wireless clients as allowlist lines (shows device names --
#    run by hand, never from cron). Delete every line that is not yours.
uv run python -m NetworkCheck.iot_gatekeeper snapshot --interface iot 2>&1 | tee /tmp/iot_snapshot.log

# 2. Paste the kept lines under allowed_macs in config/local.yaml (quoted).

# 3. Watch what it would block, then set enabled: true.
uv run python -m NetworkCheck.iot_gatekeeper check --dry-run

# Undo a wrong block (or unblock it in the Deco app); it stays allowed.
uv run python -m NetworkCheck.iot_gatekeeper unblock AA-BB-CC-DD-EE-FF
```

```yaml
# config/local.yaml
network_check:
  iot_gatekeeper:
    enabled: true
    allowed_macs:
      - "AA-BB-CC-DD-EE-01"  # iot_device: thermostat
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | `check` does nothing until set; `--dry-run` works regardless |
| `allowed_macs` | `[]` | Quoted MACs, any separator or case. One malformed entry blocks nothing and alerts |
| `enforce_interfaces` | `["iot"]` | Deco interfaces (`main`, `guest`, `iot`) whose strangers are blocked |
| `shadow_interfaces` | `[]` | Interfaces whose strangers are only pushed. Shadow a network before you enforce it |
| `max_blocks_per_tick` | `3` | Most blocks in one tick |
| `max_unknown_share` | `0.25` | Over the cap AND over this share of live wireless clients: block nothing and alert |
| `state_file` | `iot_gatekeeper_state.json` | Failure count, login pause, alert dedupe, MACs it blocked and MACs unblocked by hand; under `logging_dir` |
| `cpu_alert` / `mem_alert` | `0.75` / `0.75` | The Deco master's CPU or memory share that counts as high. Each clean tick logs `Deco load: cpu N% mem N%` |
| `load_alert_ticks` | `2` | High readings in a row before a P1 (two 5-min readings: high for 5 min); a failed reading resets the count, pushed at most once a day |

The Deco login is `uplink_watchdog`'s (`deco_host`, `deco_username`,
`deco_password`).

Cron on the Linux prod host, offset from the watchdog's `*/10`:

```
2-57/5 * * * * cd $HOMELY_VIBES && uv run python -m NetworkCheck.iot_gatekeeper check >> ~/logs/iot_gatekeeper.log 2>&1
```

Both scripts hold one file lock (`{logging_dir}/deco_admin.lock`) for as long
as they talk to the Deco: the admin account is single-session.

### Config backup (`deco_config_dump.py`)

A read-only dump of what the Deco's local API answers: mesh units, Wi-Fi networks, clients, the
blocklist and WAN settings. It writes `deco_dump.json` and `devices.md` to `--out`, both `0600`, and
writes nothing if any read fails. The JSON holds Wi-Fi passwords, so keep it out of this repo.

```bash
uv run python -m NetworkCheck.deco_config_dump --out /path/outside/this/repo 2>&1 | tee /tmp/deco_dump.log
```

An empty answer for the mesh units, clients or Wi-Fi counts as a failed read. It logs in, so it can evict a session on another host. Run it where the other NetworkCheck scripts
run, because `deco_admin_lock` works only within one host. The local API does not answer for IoT
network settings, DHCP, reservations or port forwarding, so the dump lacks those.

### Client labels (`deco_names.py`)

The Deco's client names are whatever each device advertises. `network_check.deco_names`
in `config/local.yaml` holds the labels you want, MAC to label. While the gatekeeper is
enabled, each `check` tick that read the Deco cleanly re-applies them on the same login,
at most 10 renames a tick. The Deco lists only clients that are online, so a label for a
device that is off today is applied on the first tick after it reconnects. Labels are
cosmetic: a failed rename is logged and retried next tick, never alerted. Logs carry
MACs only.

```bash
# Online clients with no label yet, as config lines (prints names -- run by hand)
uv run python -m NetworkCheck.deco_names list | tee /tmp/deco_names.txt

# Apply now instead of waiting for the next tick
uv run python -m NetworkCheck.deco_names sync --dry-run
uv run python -m NetworkCheck.deco_names sync

# Every online client, blocked device and labelled device that is off (prints names)
uv run python -m NetworkCheck.deco_names status | tee /tmp/deco_status.txt
```

### Naming an unknown client (`deco_discovery.py`)

A vendor's app often hides the MAC, so match on what the device announces: its vendor ID,
which the app and Alexa also show. Each command joins that ID to the client's MAC through
its IP. Run them by hand: they print labels and hold the admin session.

```bash
# eWeLink (Sonoff) devices, by mDNS. macOS only: it uses dns-sd
uv run python -m NetworkCheck.deco_discovery ewelink | tee /tmp/deco_ewelink.txt

# Tuya (Smart Life) devices, by their UDP broadcast
uv run python -m NetworkCheck.deco_discovery tuya --secs 30 | tee /tmp/deco_tuya.txt
```

An August lock's own MAC and its bridge come from `August/august_manager.py details`.

```yaml
# config/local.yaml
network_check:
  deco_names:
    "AA-BB-CC-DD-EE-01": "Fan - Basement"   # quote every MAC
```

One blank label or malformed MAC renames nothing at all, and logs the error each tick.
A phone or laptop with a private
(rotating) Wi-Fi address keeps its label only while the device keeps that address.

### Watching clients live (`deco_watch.py`)

Polls the Deco for a few MACs and prints one timestamped line per poll, each MAC
`ONLINE <ip> <interface> up/down <x>/<y>` or `offline`. Use it to see a device drop and rejoin
within seconds; the presence log below sees only one tick in five minutes. Read-only.

```bash
# Every 5 s until Ctrl-C
uv run python -m NetworkCheck.deco_watch AA-BB-CC-DD-EE-01 AA-BB-CC-DD-EE-02 2>&1 | tee -i /tmp/deco_watch.log

# Each full Deco row once (prints device names: run by hand)
uv run python -m NetworkCheck.deco_watch --once AA-BB-CC-DD-EE-01 | tee /tmp/deco_watch_once.log
```

`--interval` is at least 5 s: one Deco read takes 2 to 5 s. The admin account holds one session
at a time, so the watch competes with the cron jobs: each poll takes the shared Deco admin lock
(`deco_admin_lock`), waits at most 0.5 s for it, and prints `skipped` while a cron job holds it.
Run it on the host that runs the cron jobs, because the lock works only within one host. A
failed read prints one line and the watch goes on. `--once` prints that one line and exits 1. It logs in with `uplink_watchdog`'s Deco credential.

### Capturing a client's traffic (`client_capture.py`)

For a device that the steps above cannot name: no open ports, no broadcast, no mDNS. It
records where the device connects for a few minutes, then prints its DNS questions, TLS server
names, peers and connection pattern. How it works and what a first run found:
[Logbook.md](Logbook.md).

```bash
# On the wired Linux host, from the repo root. You type the sudo password.
sudo .venv/bin/python -B -m NetworkCheck.client_capture capture 192.0.2.10 AA-BB-CC-DD-EE-01 --secs 600 2>&1 | tee -i /tmp/client_capture.log

# Same, and make the device reconnect now, with no power cycle
sudo .venv/bin/python -B -m NetworkCheck.client_capture capture 192.0.2.10 AA-BB-CC-DD-EE-01 --secs 180 --reset 2>&1 | tee -i /tmp/client_capture.log

# Read a capture again, anywhere: no root needed. Use the file the capture printed.
uv run python -m NetworkCheck.client_capture summary /tmp/client_capture-20261207-101500.pcap AA-BB-CC-DD-EE-01
```

Each run writes a new file, `/tmp/client_capture-<timestamp>.pcap`, unless you pass `--out`. It
refuses, changing nothing, when that file already exists. It fails, after the undo, and exits 1
when:

- tcpdump exits at once, or with an error: its stderr is printed on `tcpdump:` lines;
- tcpdump wrote no file;
- the client sent no frame in the first 30 s: `no frames from <mac> in 30 s: device isolated or
  offline`. Change the 30 with `--silence-secs`; `0` never stops. A device isolated in the Deco
  app (see `isolated_macs` below) always ends here.

It tells only that client that the gateway is at this host, turns on forwarding with ICMP
redirects off, allows the client in the `FORWARD` chain, and runs `tcpdump`. Every change is
undone on Ctrl-C, SIGTERM, a dropped SSH session or an error, and each undo step is reported;
`tee -i` keeps the log through a Ctrl-C. A second Ctrl-C during the undo skips only the step it
lands in. SIGKILL or a power cut undoes nothing. It refuses, changing
nothing, unless the host's ARP table shows that IP at that MAC.

A device names its server only when it connects, and a device that is already connected may
not connect again for hours. Power-cycle it after the capture starts, or pass `--reset`: the
host then answers each packet of a connection the device opened before the capture with a TCP
reset, as if from the server, and prints one `reset` line per connection. A connection that starts
during the capture is never reset, and neither is one to the host's LAN address, such as your SSH
session. The redirect repeats every 0.1 s, with or without `--reset`.
`--reset` is not yet tried on a device.

The host forwards the device's traffic, so the device stays connected, but that traffic passes
through the host for that time. The capture holds only that device's packets. On Debian,
tcpdump writes it as the `tcpdump` user, so delete it with `sudo rm` when done.

### Deco log copies and restart alert (`deco_log.py`, `deco_restart.py`)

The Deco keeps about ten minutes of its own log and loses it on a restart. So each gatekeeper tick
that read the Deco cleanly also saves the whole log, on the same login, to
`{logging_dir}/deco/<local time>.log.gz` (`0600`). The copies hold device names and MACs. Read the
ones around a restart with:

```bash
zcat ~/logs/deco/20260101T02*.log.gz | sort -u | less
```

With `restart_alert` on, a tick also pushes a P0 once when the Deco restarted, with the time and how
long it was silent before. It reads the host's kernel log, not the Deco, so it also works after a failed
Deco read. A reload of the Deco's network can look the same: [Logbook.md](Logbook.md).

| Key (`network_check.deco_log`) | Default | Meaning |
|---|---|---|
| `folder` | `deco` | Where the copies go, under `logging_dir` |
| `keep_days` | `14` | Days to keep a copy (~9 MB a day); `0` turns the save off |
| `restart_alert` | `false` | Needs a Linux host with `ufw` logging on, and a user who may read the kernel log |
| `state_file` | `deco_restart_state.json` | The last restart pushed; under `logging_dir` |

Both need `iot_gatekeeper.enabled` and never run in a dry run. A failure is logged, never alerted.

### New-device ledger (`new_devices.py`)

Records every device that first joins main, guest or IoT, from the gatekeeper's own client
read: no second login. Each first join appends one JSON line to `new_devices.jsonl` in the
logging dir: the SSID, band, IP, the device's self-reported name, the Deco's type guess and the
Deco unit. The rules are in `new_device_policy.py`.

| Device | Ledger | Vendor | Probes | Push |
|---|---|---|---|
| New fixed vendor MAC, no label | yes | yes | yes, except on guest | P0, once |
| New random (private) MAC | yes | no | no | none |
| New MAC that has a `deco_names` label | yes | no | no | none |
| MAC in `watch_macs`, on each join | yes, every join | yes | yes, except on guest | P0 at most once per 6 h, with the capture command; it leads with the saved label when the MAC has one |

The vendor comes from maclookup.app; only the first three octets leave the house. The probes
run as the normal user and take a few seconds: reverse DNS, the mDNS name (when
`avahi-resolve-address` is installed), a sweep of common IoT TCP ports, and the HTTP page
title. Guest is isolated from the LAN, and isolated IoT devices do not answer it, so those get
the Deco row and the vendor, with no probes. The first run has no history: it records every online client as
`baseline` and pushes nothing.

It runs after the Deco admin lock is released, so the probes never hold up the watchdog.
At most 3 devices a tick get the vendor and probes, within 20 s; the rest still get the
row and the push. State is saved before any push, so a failure part-way can drop a push but
never repeat one each tick.

It needs `iot_gatekeeper.enabled`, and runs only after a clean read and never in a dry run.
It changes no access. A malformed MAC in `watch_macs` or `deco_names` pushes a P1 once a
day; any other failure is logged, never alerted. Enable it in `local.yaml`:

```yaml
network_check:
  new_devices:
    enabled: true
    watch_macs:
      - "AA-BB-CC-DD-EE-01"  # an unidentified device: push on every join
```

The ledger and the push carry device names; the cron log carries MACs only.

#### Presence log

The same tick appends one line to `client_presence.jsonl` in the logging dir for each MAC that
came online or went offline since the last tick, on every SSID:

```json
{"ts": "2026-12-07T10:15:00-0800", "mac": "AA-BB-CC-DD-EE-01", "event": "offline", "ip": "192.0.2.10", "interface": "iot"}
```

An `offline` line carries the IP and SSID the device had when last seen. The resolution is one
tick (5 min): a device that drops out and back between two ticks leaves no line. For seconds,
use `deco_watch` above. The first tick only records who is online. The file name is
`network_check.new_devices.presence_file`; it needs `new_devices.enabled`.

```bash
# One device's timeline
grep AA-BB-CC-DD-EE-01 ~/logs/client_presence.jsonl | tee /tmp/presence.log
```

### Client isolation check (`isolation_check.py`)

The Deco app can isolate a client from the LAN, and the local API can neither read nor write
that setting. An isolated client never answers this host's ARP or ping, so every probe and
capture of it comes back empty and reads as an idle device. List those MACs by hand, as a copy
of the app's list:

```yaml
# config/local.yaml
network_check:
  isolated_macs:
    - "AA-BB-CC-DD-EE-01"  # isolated in the Deco app
```

While the gatekeeper is enabled, each tick that read the Deco cleanly pings every online client
(not on guest, which is isolated by design), from the same client list: no second login. A
client that drops ping but answers ARP counts as answering: after a failed ping the check waits
6 s for the kernel's ARP probe, then reads `ip neigh`, and only `REACHABLE` is an answer. So a
silent client costs about 7 s; up to 32 are probed at once. Once per change:

| Mismatch | Action |
|---|---|
| A listed MAC answers: isolation lost | P1 push |
| An unlisted MAC is silent: probably isolated, not in `isolated_macs` | log line only |

Only an answer is proof. On the prod host many open Wi-Fi devices (smart speakers, cameras)
missed both ping and the ARP probe while in power save, so a silent reading is a hint: grep
the gatekeeper log for `unlisted_isolated` when building or checking the list.

A reading counts after 3 ticks in a row, both to set a mismatch and to clear it, so a device
that misses one ping does not push, and one that flaps does not push again on each silent run. A tick
where fewer than 3 clients answer is skipped as a host that cannot probe. State is in
`isolation_check_state.json` in the logging dir; a MAC not seen for 7 days is dropped. A
malformed MAC in `isolated_macs` turns the check off and pushes a P1 once a day. Pushes and logs
carry MAC, IP and SSID only.

### Alert priorities

- **P1** — blocked nothing because of a refusal (cap, an enforced network with no
  clients, an empty `enforce_interfaces`, an unknown or overlapping interface
  name, a malformed `allowed_macs`);
  the Deco unreadable for 3 ticks; a block the router refused. At most once a day each.
- **P0** — a device blocked, with the undo; a device unblocked by hand in the
  Deco app (once). Also, at most once a day each: a MAC skipped because it is also on another network; a stranger on a
  shadow network; a failed login.

Every device gets its own push, never a list: our saved label (`deco_names`) first
when the MAC has one, then the device's self-reported name, then its MAC and type,
then what happened. A refusal pushes
once a day per unknown device. One exception: more shadow strangers than
`max_blocks_per_tick` get one count-only push instead. The cron log shows only MAC and type. A device
picks its own name, so trust the MAC, not the name.
