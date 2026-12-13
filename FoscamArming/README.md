# FoscamArming

Gotchas and history: [Logbook.md](Logbook.md).

The Foscam cameras follow the Ring Alarm mode:

| Ring mode | Motion detection (snapshots, clips) | Night vision |
|---|---|---|
| Home or Away | on | auto |
| Disarmed | off | off |
| Unreadable or unknown | on | auto: a failure never turns a backup off |

A camera listed in `foscam_arming.night_vision_off` keeps night vision off in every mode.

Each run is stateless: it reads the Ring mode and every Foscam node in `node_check.node_configs`, and writes
only what differs. So it also undoes a camera reboot that turned the night-vision LEDs back on.

```bash
uv run python -m FoscamArming.arming 2>&1 | tee /tmp/foscam_arming.log
```

Cron on the prod host, every 5 minutes. It uses the RingSecurity token and holds its lock, because the token rotates.

## Config

```yaml
foscam_arming:
  ring_location_id: "<Ring location id>"   # from the Ring config dump
  night_vision_off: ["<node_check name>"]
```
