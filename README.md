# ZenuRelay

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

- ESP32-2432S028 "Cheap Yellow Display" 2.8″ (ESP32-D0WD-V3, 4 MB flash)
- Any ESP32 with 4 MB flash should work; the display is not used
- Strong 5 V / 2 A adapter, short thick cable

## Versioning

Product release **1.0.0**. The firmware build number inside stays monotonic
(1.6.5) so OTA updates from earlier builds are always accepted.

## License

MIT — see [LICENSE](LICENSE).
