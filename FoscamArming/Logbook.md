# FoscamArming — Logbook

- **2026-12-13 — built.** HD models (FI9900P) answer `getMotionDetectConfig1` / `setMotionDetectConfig1`
  and return `-3` to the plain command; the C1 is the reverse. A set must send back every field of the get.
- **Night vision off is two steps:** `setInfraLedConfig mode=1` (manual), then `closeInfraLed`. `mode=0` is auto.
- **Never log a requests exception's text:** it holds the CGI URL, login included.
