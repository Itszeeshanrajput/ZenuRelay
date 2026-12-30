# Security Policy

## Supported versions

Only the latest release (see `version.json`) receives fixes.

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's
private vulnerability reporting on this repository
(Security → Report a vulnerability), or contact the maintainer through
their GitHub profile. Include the firmware version, a description, and
steps to reproduce. You will get an acknowledgement as soon as possible.

## Design notes

- The portal is served on the repeater LAN only by default; do not expose
  it to the internet.
- Saved Wi-Fi passwords stay on the device and are never included in the
  Copy Log diagnostic report.
- Clients receive the upstream router's DNS directly; ZenuRelay does not
  intercept or rewrite DNS.
- OTA updates are accepted only for newer firmware builds.
