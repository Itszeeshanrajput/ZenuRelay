<p align="center"><img src="docs/banner.svg" alt="ZenuRelay — multi-uplink Wi-Fi repeater for ESP32" width="100%"></p>

<p align="center">
  <img alt="Version 1.0.0" src="https://img.shields.io/badge/version-1.0.0-38bdf8">
  <img alt="License MIT" src="https://img.shields.io/badge/license-MIT-34d399">
  <img alt="Platform ESP32" src="https://img.shields.io/badge/platform-ESP32-e7352c">
  <img alt="ESP-IDF v6.1.1" src="https://img.shields.io/badge/ESP--IDF-v6.1.1-5c5c5c">
  <a href="https://itszeeshanrajput.github.io/ZenuRelay/flasher/"><img alt="Web flasher" src="https://img.shields.io/badge/web%20flasher-install-8b5cf6"></a>
</p>

**Multi-uplink Wi-Fi repeater firmware for the ESP32-2432S028 (CYD).**
Version **1.0.0** · ESP-IDF v6.1.1 · Web portal only, no display needed.

Save several Wi-Fi networks once. ZenuRelay keeps your phone on the one with
the genuinely best internet — measured by real probes, not signal bars — and
moves by itself when an uplink dies, without disconnecting your phone.

<p align="center">
  <img src="docs/screenshots/portal-home-mobile.png" width="300" alt="ZenuRelay portal — Home">
  <img src="docs/screenshots/portal-wifi-mobile.png" width="300" alt="ZenuRelay portal — Wi-Fi">
</p>

## Install

**Web flasher (easiest):** open the
[ZenuRelay web flasher](docs/flasher/) in Chrome or Edge, plug the board in
with USB, click **Install**. No tools to install.

**OTA:** already running ZenuRelay? Portal → Settings → Update, choose
`release/ZenuRelay-1.0.0-OTA.bin`.

**Build from source:**

```sh
cd firmware
idf.py set-target esp32
idf.py build flash monitor
```

## First setup

1. Power the board. Join the setup Wi-Fi it broadcasts.
2. The portal opens — scan, tap your Wi-Fi networks, enter passwords.
3. Name your repeater network, save. Done: it runs itself from here.

## Portal

Three tabs, dark, phone-first:

- **Home** — health score, live speed and latency, why this uplink was
  chosen, connected clients.
- **Wi-Fi** — every saved network with signal, score and latency; pin one,
  or leave it on auto.
- **Settings** — repeater name/password, sensitivity, OTA update, restart,
  one-tap **Copy Log** diagnostic report (passwords are never included).

<p align="center">
  <img src="docs/screenshots/portal-home-desktop.png" width="640" alt="ZenuRelay portal on desktop">
</p>

## How it stays reliable

- **Patient, not jumpy.** A brief signal fade never triggers a switch;
  real death is confirmed with repeated probes before moving.
- **Phone stays connected.** Channel changes use CSA — no deauth, your
  phone rides through the switch.
- **Fast escape.** Cached leases remove the DHCP wait on switch; hopeless
  networks are skipped; it returns to the last good uplink first.
- **Honest DNS.** Clients get the upstream router's DNS directly — no
  hijacking, no fake "online".
- **Self-recovery.** Watchdog ladder: re-probe → renew → reconnect →
  switch uplink → reboot as a last resort. Faults survive reboot in the log.

## Honest limits

Single radio means every byte crosses the air twice: expect roughly
5–15 Mbps depending on signal, and a short pause (about a second) when an
uplink genuinely dies. Placement and a strong 5 V supply matter more than
any setting. TX power respects your country's legal limit.

## Hardware

| Part | Requirement |
|---|---|
| Board | ESP32-2432S028 "Cheap Yellow Display" 2.8″ (ESP32-D0WD-V3) |
| Flash / PSRAM | 4 MB flash, no PSRAM needed; display not used |
| Power | Strong 5 V / 2 A adapter, short thick cable |
| Placement | High, between router and use area, target RSSI −65 dBm or better |

## Versioning

Product release **1.0.0**. The firmware build number inside stays monotonic
(1.6.5) so OTA updates from earlier builds are always accepted.

## Features

| Feature | Detail |
|---|---|
| Multi-uplink auto-best | Saved networks scored by real internet probes, latency and signal — not bars alone |
| Patient failover | Fades never switch; confirmed death escapes in about a second |
| No phone disconnect | CSA channel moves, no deauth on switch |
| Cached leases | DHCP wait removed on switch, automatic fallback |
| Honest DNS | Upstream router DNS passed through, never hijacked |
| Minimal portal | Home / Wi-Fi / Settings, dark, phone + desktop |
| Diagnostics | One-tap Copy Log, passwords never included |
| Updates | Web flasher + OTA, versioned releases |

## Architecture

One radio, AP + STA: the phone side (`192.168.8.1`, NAT) stays fixed while
the uplink side moves between saved networks. A supervisor probes gateway,
DNS and internet independently; soft evidence (idle/bursty client traffic)
is advisory only and can never trigger a switch. Recovery ladder:
re-probe → renew lease → reconnect → switch uplink → reboot last.

## FAQ / troubleshooting

**Speed is lower than direct Wi-Fi.** Expected on a single radio — every
byte crosses the air twice. Improve placement/signal first; see
"Honest limits" above.

**Portal does not open.** Join the repeater Wi-Fi, then open
`http://192.168.8.1`. Turn off mobile-data auto-switch while testing.

**It switched networks and paused briefly.** That is a genuine uplink
death; the pause is about a second. Repeated switching means weak signal
or power — check Copy Log RSSI and use a strong 5 V / 2 A supply.

**Which network is it using, and why?** Portal → Home shows the health
score and the reason; Wi-Fi tab shows every saved network's score.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports:
[SECURITY.md](SECURITY.md).

## Releasing

See [RELEASING.md](RELEASING.md). Bump `version.json`, replace the encoded
assets in `.assets/`, push to `main` — binaries, flasher manifest and the
GitHub Pages web flasher update automatically.

## License

MIT — see [LICENSE](LICENSE).
