# RachioFlume — Logbook

Learnings and landmines. How to use this module: [README.md](README.md).

---

## Incidents

### 2026-11-07 — the weekly email hid its problems

The 10/31–11/07 email was a 40-column `<pre>` table. Z8 ran at 4.2 GPM against a
1.8 limit, Z13 crossed its limit once, and Z2 ran 6 minutes with 0 gallons measured.
The first two were a `1` in the `Alrt` column; the third had no flag at all. Four
lines of disabled zones and a skipped-runs list repeated what never changes. The
email is now HTML: a `Needs attention` box first, the subject carries the problem
count, and expected idle zones fold into grey `Not run:` lines. A zone that ran with no
water measured is a problem: a dead valve or a Flume gap looks exactly like that.

### 2026-10-25 — Skipped zones vanished from the weekly email

The 10/18–10/25 report listed 10 rows and silently left out Z6, Z10 and Z11. The
report only listed zones with a session in the period, and the collector already stored
the reason, a `WEATHER_INTELLIGENCE_SKIP` event on 10/21. A skip event names its
schedule, never its zones ("Back Trees was scheduled for 10/21 at 06:05 AM"), and
Rachio truncates long names ("Front Beds Sum..."). The schedule-to-zones map lives
only on the device payload (`scheduleRules[].zones[].zoneId`), so the report fetches it
live and matches names by prefix. `SCHEDULE_RULE_SKIP_ADDED` ("The season is changing")
is a seasonal-adjustment notice, not a skipped run: only `*_SKIP` subtypes count.

The same week, the hose valve's zone-end Pushover carried "Flow sensor: NOT detected"
on every run. The valve's `flowDetected` stays false while Flume measures the water, so
the line was dropped; the value is still stored on the session.

### 2026-10-07 / 08 — two real leaks, no Leak alert

Flume saw a steady trickle on both days: 164 min at 0.17 GPM on Oct 7 evening,
110 min at 0.18 GPM on Oct 8 morning. The Leak rule (0.1 GPM for 120 min) had
never fired since it was added. Two independent causes:

- **The CV gate rejected a steady leak.** Flume reports in 1/15-gallon steps, so
  0.14 GPM reads as 0.07 / 0.13 / 0.20. One flush or one dropout minute on top
  pushes the CV past the 0.5 cap. The lowest CV in any Oct 7 window was 0.73,
  with no idle minutes in it.
- **Every rule waited for the longest one after irrigation.** The hold was
  `max(duration_minutes) + 10` = 130 min for all rules, measured from the start
  of the last zone. The Oct 8 trickle began 13 min after watering stopped and
  ended inside the hold.

Fix (since reshaped, see the follow-up below): Leak runs over 45 min with `trim_outliers` (drop the top and bottom 5% of
minutes before the mean and CV tests), and each rule waits only for its own
window to clear irrigation plus a 10-min tail. A replay of Sep 1 – Oct 8 prod
data fires Leak on Oct 7 20:38 and Oct 8 08:09 (plus a steady 0.13 GPM run on
Oct 1). Pipe Break / High Flow / Mid Flow fire as before, except one Sep 19
Mid Flow that the old hold had hidden (household use an hour after watering).

Follow-up the same week: every knob moved into YAML per rule (`max_cv`,
`trim_fraction`), the tail became `irrigation_tail_minutes: 2` measured from
the first poll that sees irrigation stopped, rules repeat every window (P1
first, then P2) instead of once a day, and the high-flow rules dropped the
spread check (next entry). The `default.yaml` placeholders now match prod's
windows (Pipe Break 5 min, High Flow 8). Without the once-a-day limit Leak flapped: its
trimmed CV sits near the cap, so one failing poll cleared it and the next
opened a new P1 (Oct 7: P1, P0, P1 within 25 min). A rule now clears only
after `clear_after_minutes: 10` of failing in a row.

### The spread check hid a real high flow

On 2026-10-01, five minutes at ~9 GPM followed a ramp (0.1, 0.1, 1.5, 6.6,
8.8 …). High Flow's mean passed but its CV was ~0.71, over the 0.28 cap, so
only Pipe Break paged. A break that ramps, or one under varying household
use, has a high CV and must still page; one glitch minute cannot fake 8 GPM
for 5 minutes. Pipe Break and High Flow therefore run with `max_cv: null`.
Replaying Sep 1 – Oct 8 without their CV check added only that one fire.

### 2026-09-12 — the weekly report showed Z9 watering for three days

The 2026-09-05 → 09-12 report listed Z9 at 4336 minutes. It ran for eight minutes
on 2026-09-08, as the Rachio app said. Our DB was missing Z9's `ZONE_COMPLETED`.

- **The lost event.** Each poll asked Rachio for exactly `[last poll, now]`. The
  07:03:02 COMPLETED was not yet published when the 07:03:19 poll ran, and the next
  poll's window began after it, so nothing ever asked again. Rachio's API still
  returns the event.
- **The amplifier.** `compute_zone_sessions` paired a START with the next end event
  for that zone however far away. One lost end became a three-day session that
  absorbed three days of whole-house Flume usage. Earlier weeks had carried the same
  failure at a week long.
- **The quieter loss beside it.** Flume's newest minute or two read short at poll
  time. Back-to-back windows plus a "newer than `MAX(timestamp)`" filter froze those
  short values, so every irrigation run was undercounted.
- **The signal that would have caught it was hidden.** The report's `Alrt` column
  read `avg_flow_rate` off per-session rows, a name only the aggregate query
  produces (`AVG(average_flow_rate) AS avg_flow_rate`). Controller zones never
  showed an alert count, even while runs crossed their thresholds.

Fix: every poll re-fetches `FETCH_OVERLAP` of both feeds; events dedup on a unique
key and readings upsert. A START is now closed by the next controller event, since
the controller runs one zone at a time. When that event isn't the zone's own end,
the end was lost and is read off Flume flow: contiguous flow from the START, one dry
minute tolerated, capped. A run with no visible flow is kept as zero-length rather
than dropped, so the weekly report still shows the zone as run.

Prod repair: re-fetched Rachio's event history and inserted the missing rows. The
collector rebuilds sessions from events every cycle, so reports healed on the next
poll, and the report was re-sent. One end (Z11, 2026-08-12) is missing from Rachio's
API too, during a Flume data gap the same morning; only the estimate covers it.

### Deployment runbook — the one-time `rachio_flume.alerts` schema migration

This is the ritual that landed the structured `rachio_flume.alerts` config on
the Linux prod host. It is a record of that migration, not a procedure to
repeat on every deploy.

Production lives on the Linux prod host. The collector runs from cron's `@reboot` wrapped in
`run-one-constantly` (auto-restarts on exit), so deploying new code is a
staged ritual.

Before any production deploy that changes the `rachio_flume.alerts` schema,
**migrate the prod host's `local.yaml` first**. The new structured-config loader is
strict — an outdated schema crashes on startup.

```bash
# 1) Backup the prod host's local.yaml (gitignored, host-specific)
ssh <user>@<prod-host> 'cp ~/bin/Common-configs/Code_config_local.yaml \
    ~/bin/Common-configs/Code_config_local.yaml.bak-$(date +%Y%m%d-%H%M%S)'

# 2) Migrate the rachio_flume block to the new shape — easiest is:
#    a. scp it down, edit locally, scp back
#    b. or edit in place via ssh + python script
scp <user>@<prod-host>:~/bin/Common-configs/Code_config_local.yaml /tmp/prod_local.yaml
# (edit /tmp/prod_local.yaml to match new schema — keep host-specific blocks like node_check, prod_controller unchanged)
scp /tmp/prod_local.yaml <user>@<prod-host>:~/bin/Common-configs/Code_config_local.yaml

# 3) Pull new code on the prod host
ssh <user>@<prod-host> 'cd ~/Code && git fetch origin && git pull origin main'

# 4) Verify new config loads cleanly before restart
ssh <user>@<prod-host> 'cd ~/Code && uv run python -c "
from lib.config import reset_config, get_config; reset_config()
cfg = get_config()
print(\"zone_anomaly:\", cfg.rachio_flume.alerts.zone_anomaly.absolute_gpm)
print(\"flow rules:\", [r.name for r in cfg.rachio_flume.alerts.default_flow_rules])
"'

# 5) Kill the python collector process; run-one-constantly auto-restarts with new code
ssh <user>@<prod-host> 'pkill -f ".venv/bin/python3 RachioFlume/rfmanager.py"'
sleep 12
ssh <user>@<prod-host> 'ps auxf | grep ".venv/bin/python3 RachioFlume/rfmanager.py" | grep -v grep'

# 6) Tail logs to confirm a clean cycle
ssh <user>@<prod-host> 'tail -25 ~/logs/rfmanager.py.log' 2>&1 | tee /tmp/rfmanager-deploy.log
```

The first post-restart cycle should show: zones saved, Flume readings
saved, and hose-timer valves listed (if any).

---

## Landmines

### Never assert on prod data in pytest

`TestRealZoneData` asserted that the prod DB held zone sessions from the last 7
days. In a dry week (2026-10-28, end of season) it failed, and since the
pre-commit hook runs the whole suite, it blocked every commit in the repo. A
freshness check is monitoring, not a code test. The pytest cases now use an
empty temp DB; the prod check runs only on demand
(`python RachioFlume/test_zone_thresholds.py`).

### Never poll a back-to-back window from an API that publishes late

Rachio and Flume both publish late. A `[last poll, now]` window loses anything that
lands after the poll that covered its timestamp, and a "newer than what's stored"
filter turns a value that hadn't settled yet into a permanent one. Re-fetch an
overlap and let the table's unique key dedup: ignore for events, which never change,
upsert for readings, which settle.

### Zone baselines are measurements of the ingestion, not of the pipes

Per-zone `avg_gpm` baselines were tuned on readings that undercounted flow. Any change
to how readings are ingested moves every zone's measured GPM, and with it which runs
cross the P2 anomaly threshold. Re-derive baselines against the new ingestion before
deploying it, or normal runs page as anomalies.

### The minute in progress reads short, so never count it

At poll time Flume reports the current minute at a fraction of its real flow; the
minute before it has already settled. Anything that reads a trailing window ending at
"now" must drop that minute: sustained-flow rules, the zone-end estimate, the status
rate. Counting it pulled the mean down and inflated CV past the tight caps, so Pipe
Break and High Flow almost never matched live and household Mid Flow draws never did.
Hose runs are totalled once their last minute has closed rather than dropping it,
because that minute is part of the run.

### Hose threshold keys must survive a prefix change

Config keys and Rachio's valve names both carry a zone prefix, and prefixes drift.
Z13's key said "Z13 FS - ..." while Rachio reported "Z13 BUD - ...", so the valve ran
with no baseline in the alert path and the report alike, for as long as the logs go
back. Matching compares the valve's own name (after " - ") on both sides, exact match
first, and the report uses the same resolver as the alert path. Two valves sharing an
own name under different prefixes would be ambiguous; the resolver warns and takes
the first.

### The CV variance gate is what keeps the low-flow rules quiet

**Final detector logic for sustained-flow rules** — implemented in
[`AlertEngine._rule_matches`](alert_engine.py). After dropping `trim_fraction`
of the lowest and of the highest minutes, a rule fires when these hold across
the trailing `duration_minutes` window (the second only if `max_cv` is set):

1. **Mean test** — `mean(values) ≥ rule.min_gpm`.
2. **CV variance gate** — `cv = stddev / mean ≤ max_cv`, set per rule in
   YAML (`null` skips it). Rejects spiky windows where a handful of high
   readings drag the mean up past threshold but the rest are zero. The
   values come from the old formula `clip(0.5 − 0.04 × min_gpm, 0.15, 0.5)`,
   rounded; the high-flow rules now run without it (entry above).

Tradeoff: an *intermittent* leak (e.g. a joint that pulses) where most
per-minute readings are zero will fail the CV gate and stay silent.
This is a deliberate choice: we tried removing the CV gate on this
branch (commits a672f9c → 652bb31 in PR #201) and a 7-day replay
showed 6 Leak fires/week of ambiguous origin. Restored the gate;
the proper fix for true intermittent leaks is to lower the per-rule
`duration_minutes` so a shorter window can fully encompass each
pulse, rather than weaken the noise rejection.

The gate also silenced *steady* leaks, which this entry missed: at 0.1–0.2
GPM, Flume's 1/15-gallon steps plus one outlier minute exceed the CV cap.
Leak therefore sets `trim_fraction: 0.05` — the gate stays, but runs on the
middle 90% of minutes (2026-10-07 incident above).

### An alert that is routinely ignored is not an alert

The stale-zone monitor (P2 when a zone had not run in 15 days) was widened from
10 days / P1 because it fired on ordinary seasonal gaps. Even at 15 days it
fired every night at the end of the season (2026-11-01: three zones that
Weather Intelligence had skipped). It was removed: the weekly water report now
lists every zone with why it did not run, which covers the same failure
without paging.

### Config keys follow what the API surfaces, not what reads nicely

**Config key convention**: Controllers key by stringified `zone_number`
(`"1"`, `"2"`, …) because that's what the Rachio API surfaces per run.
Hose valves key by their raw API name (e.g. `"Z13 FS - Upper Deck Planters"`)
for the same reason — the hose API has no zone number. Display strings for
both come from `compact_zone_label()` (splits on `" - "` and takes the head),
so `"Z13 FS - Upper Deck Planters"` shows as `"Z13 FS"` in the email and
Pushover header. No separate `name:` field in config.

### The Ecowitt gateway needs no cloud and no key

A GW1100 serves `GET /get_livedata_info` on the LAN with no auth. Soil probes come back
under `ch_soil` as strings: `{"channel": "1", "name": "", "battery": "2", "humidity": "80%"}`.
`name` is the gateway's local name. Names set in the Ecowitt cloud app never reach it: on
2026-11-29 both channels were named in the app and `get_livedata_info` still returned `""`. So
the report labels channels from `rachio_flume.soil_channel_names`, then `name`, then `Soil CH<n>`. The report ignores `battery`: its scale is not confirmed. A probe with a dead
battery shows as silence instead, flagged after a day.

## 2026-12-12 — soil moves from the gateway's LAN API to the Ecowitt cloud API

DHCP moved the GW1100 from .79 to .55 and the collector read nothing for two hours. Reading
`api.ecowitt.net/api/v3/device/real_time` by MAC removes the IP from config and lets the gateway
be isolated from the LAN. The cloud matched the LAN API (70% and 40%) on the switch. Each reading
is stamped with its upload time, not the poll time: a gateway that stops uploading repeats one
moment, the store keeps one row per moment, and the weekly report's "silent probe" check fires.
