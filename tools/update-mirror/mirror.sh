#!/bin/sh
# LabLink update mirror: keeps a verified copy of the latest signed LabLink
# release next to the passkey gate, so devices at home download it over the
# LAN instead of from GitHub. Files out (served read-only under /updates/):
#   lablink-update.json, lablink-update.json.sig, v<version>/LabLink.bin
# Nothing here is trusted by the device: it checks the same signature and hash.
# This script checks them too, so a bad release is never mirrored.
# No keys, no secrets: it only reads public GitHub release files.
set -u

REPO=${LABLINK_REPO:-casareanderson/cardputer-homelab-remote}
OUT=${MIRROR_DIR:-/mirror}
KEY=${PUBLIC_KEY:-/etc/lablink/update-public.pem}
EVERY=${INTERVAL:-1800}
BASE="https://github.com/$REPO/releases"

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*"; }
fetch() {  # url max-seconds file
    curl -fsSL --proto '=https' --retry 3 --retry-delay 5 --connect-timeout 20 --max-time "$2" -o "$3" "$1"
}

sync_once() {
    tmp=$(mktemp -d "$OUT/.tmp.XXXXXX") || { log "cannot write to $OUT"; return 1; }
    sync_into "$tmp"; rc=$?
    rm -rf "$tmp"
    return $rc
}

sync_into() {
    t=$1
    fetch "$BASE/latest/download/lablink-update.json" 60 "$t/m.json" || { log "manifest download failed"; return 1; }
    fetch "$BASE/latest/download/lablink-update.json.sig" 60 "$t/m.sig" || { log "signature download failed"; return 1; }
    [ "$(wc -c < "$t/m.json")" -le 2048 ] && [ "$(wc -c < "$t/m.sig")" -le 160 ] || { log "manifest too large"; return 1; }
    openssl dgst -sha256 -verify "$KEY" -signature "$t/m.sig" "$t/m.json" > /dev/null 2>&1 \
        || { log "SIGNATURE CHECK FAILED: release not mirrored"; return 1; }

    app=$(jq -r '.app // empty' "$t/m.json"); file=$(jq -r '.file // empty' "$t/m.json")
    ver=$(jq -r '.version // empty' "$t/m.json"); tag=$(jq -r '.tag // empty' "$t/m.json")
    size=$(jq -r '.size // empty' "$t/m.json"); sha=$(jq -r '.sha256 // empty' "$t/m.json")
    echo "$ver" | grep -Eq '^[0-9]+(\.[0-9]+)*$' && [ "$tag" = "v$ver" ] && [ "$app" = LabLink ] \
        && [ "$file" = LabLink.bin ] && echo "$size" | grep -Eq '^[0-9]{5,8}$' \
        && echo "$sha" | grep -Eq '^[0-9a-f]{64}$' || { log "signed manifest invalid"; return 1; }

    if [ -f "$OUT/$tag/LabLink.bin" ] && cmp -s "$t/m.json" "$OUT/lablink-update.json" \
        && cmp -s "$t/m.sig" "$OUT/lablink-update.json.sig"; then
        return 0   # already current
    fi

    mkdir "$t/$tag"
    if [ -f "$OUT/$tag/LabLink.bin" ] && [ "$(sha256sum < "$OUT/$tag/LabLink.bin" | cut -d' ' -f1)" = "$sha" ]; then
        cp "$OUT/$tag/LabLink.bin" "$t/$tag/LabLink.bin"
    else
        fetch "$BASE/download/$tag/LabLink.bin" 900 "$t/$tag/LabLink.bin" || { log "LabLink.bin download failed"; return 1; }
    fi
    [ "$(wc -c < "$t/$tag/LabLink.bin")" -eq "$size" ] \
        && [ "$(sha256sum < "$t/$tag/LabLink.bin" | cut -d' ' -f1)" = "$sha" ] \
        && [ "$(od -An -tx1 -N1 "$t/$tag/LabLink.bin" | tr -d ' ')" = e9 ] \
        || { log "LabLink.bin does not match the signed manifest: not mirrored"; return 1; }

    old=$(jq -r '.tag // empty' "$OUT/lablink-update.json" 2>/dev/null)
    chmod 755 "$t/$tag"; chmod 644 "$t/$tag/LabLink.bin" "$t/m.json" "$t/m.sig"
    [ -d "$OUT/$tag" ] && { rm -rf "$OUT/.old.$tag"; mv "$OUT/$tag" "$OUT/.old.$tag"; }
    mv "$t/$tag" "$OUT/$tag"
    mv "$t/m.sig" "$OUT/lablink-update.json.sig"
    mv "$t/m.json" "$OUT/lablink-update.json"
    rm -rf "$OUT/.old.$tag"
    # Keep this release and the one before it (a device may be mid-download).
    for d in "$OUT"/v*; do
        [ -d "$d" ] || continue
        case "${d##*/}" in "$tag"|"$old") ;; *) rm -rf "$d" ;; esac
    done
    log "mirrored $tag ($size bytes, sha256 $sha)"
}

[ -r "$KEY" ] || { log "public key $KEY missing"; exit 1; }
rm -rf "$OUT"/.tmp.* 2>/dev/null
if [ "${1:-}" = --once ]; then sync_once; exit $?; fi
log "LabLink update mirror: $REPO every ${EVERY}s"
while :; do
    sync_once && date +%s > /tmp/last-ok || log "sync failed; keeping the current copy"
    sleep "$EVERY"
done
