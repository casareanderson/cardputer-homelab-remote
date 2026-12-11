# LabLink update mirror

A home copy of the latest signed LabLink release, served by the passkey gate's
Caddy at `https://<gate host>:<port>/updates/`. LabLink 2026.12.11.4 and later
check it first and download over the LAN in seconds; GitHub stays the fallback
(away from home, mirror down or behind, or a download that fails part way).

Trust does not change: the device checks the same ECDSA signature, version and
SHA-256 whichever source it uses. The mirror checks them too before it
publishes a release, holds no keys and needs no secrets.

Files: `mirror.sh` (the sync loop, every 30 min), `Dockerfile`,
`update-public.pem` (must match `src/wake/update_key.h`), `Caddyfile.snippet`,
`compose.snippet.yml`.

Install next to the gate:
1. Copy this folder next to the gate's compose file as `update-mirror/`.
2. Create `<APPDATA>/lablink-updates`, owned by 10002:10002, mode 755.
3. Merge `compose.snippet.yml` and `Caddyfile.snippet` (outside any login rule).
4. Build and start the mirror, recreate Caddy.

Check (from any machine on the LAN, no login):

    curl -fsS https://<gate>:<port>/updates/lablink-update.json
    docker logs lablink-update-mirror   # "mirrored v..." once per release

`mirror.sh --once` runs a single sync and exits (non-zero on failure).
