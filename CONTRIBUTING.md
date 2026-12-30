# Contributing to ZenuRelay

Thanks for helping. Small, tested changes beat big rewrites.

## Before you start

- Open an issue first for behaviour changes (failover timing, portal UI,
  tuning) so the approach can be agreed before code.
- Reliability rule: idle or bursty client traffic must never trigger a
  repair, renew, or switch. Disruptive action needs corroborating probes.

## Development

```sh
cd firmware
idf.py set-target esp32
idf.py build
sh host_tests/run.sh   # logic/config/fuzz/replay tests, must all pass
```

- ESP-IDF v6.1.1, target `esp32`, 4 MB flash, no PSRAM assumed.
- Keep the portal minimal: Home / Wi-Fi / Settings, dark, phone-first.
- Never commit real SSIDs, passwords, or diagnostic logs containing them.
- TX power must respect the configured country's legal limit.

## Pull requests

- One change per PR; describe what was tested on real hardware and what
  was only host-tested. "Compiles" is not "works on a board".
- Include before/after Copy Log excerpts for failover or tuning changes
  (passwords are never in the log; double-check anyway).
- Releases follow [RELEASING.md](RELEASING.md).
