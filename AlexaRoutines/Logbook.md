# AlexaRoutines — Logbook

- **2026-12-13 — built.** Claude in Chrome refuses alexa.amazon.com, so the client signs in on its own
  through alexa-cookie2's local proxy (pinned to 5.0.6: 5.0.7 was published the day this was built).
- **The write body is not the read object.** `triggerJson`, its `payload` and `sequenceJson` are JSON
  strings inside JSON. A 200 proves nothing: `apply` reads every routine back.
- **A toggle zone is an operation `instance`**, on the device, not a device of its own:
  `{type: turnOn, instance: zone-1}`. Read from a routine made in the app; no public source had it.
- **Wait's skill is `amzn1.ask.1p.wait`**, not `amzn1.ask.1p.system`.
- **Delete works**: DELETE `/api/behaviors/automations/{id}` (tested 2026-12-13).
