# Releasing ZenuRelay

`version.json` at the repo root is the single source of truth for the
release version and asset checksums. Everything else is automatic.

## Publish a new version

1. Build the merged (web-flasher) and OTA binaries.
2. Bump `version` in `version.json` and update the `sha256` values:
   `sha256sum <merged.bin> <ota.bin> docs/screenshots/*.png`
3. Encode the binaries/screenshots into `.assets/` (hex-encoded,
   chunked so each file stays small):

   ```sh
   mkdir -p .assets
   xxd -p -c32 merged.bin | split -l 8000 - .assets/merged.hex.
   xxd -p -c32 ota.bin    | split -l 8000 - .assets/ota.hex.
   for f in portal-home-desktop portal-home-mobile portal-wifi-mobile; do
     xxd -p -c32 "docs/screenshots/$f.png" > ".assets/$f.png.hex"
   done
   ```

4. Commit `version.json` + `.assets/` and push to `main`.

## What happens automatically

The `Release pipeline` workflow (`.github/workflows/release.yml`) runs on
every push to `main` touching `.assets/`, `version.json`, or `docs/`:

1. Decodes `.assets/` into `docs/flasher/ZenuRelay-<version>-merged.bin`,
   `release/ZenuRelay-<version>-merged.bin`,
   `release/ZenuRelay-<version>-OTA.bin`, and `docs/screenshots/*.png`.
2. Verifies every file against the `sha256` values in `version.json`
   (the run fails, and nothing is committed, on any mismatch).
3. Updates `docs/flasher/manifest.json` (version + binary filename) from
   `version.json`.
4. Commits the materialized files back to `main` with `[skip ci]` and
   removes `.assets/` — no workflow loops.
5. Deploys `docs/` to GitHub Pages, so the web flasher always serves the
   current version.

Pushes that only touch `docs/` or `version.json` skip decoding, re-sync
the manifest if needed, and redeploy Pages. The pipeline is idempotent:
re-running it with no changes commits nothing and just redeploys.
