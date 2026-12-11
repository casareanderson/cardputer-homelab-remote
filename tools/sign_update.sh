#!/usr/bin/env bash
# Sign a LabLink release so Cardputers will accept it as an update.
#
#   tools/sign_update.sh --init                 make the signing key (once)
#   tools/sign_update.sh LabLink.bin VERSION    sign a build, e.g. 2026.12.11
#
# Signing writes lablink-update.json and lablink-update.json.sig beside the
# binary. Attach all three to the GitHub release tagged vVERSION, and mark it
# "latest". The private key stays in KEY_DIR, encrypted with your passphrase:
# never put it in CI, GitHub or this repo.
set -euo pipefail
KEY_DIR=${LABLINK_KEY_DIR:-$HOME/Documents/lablink-provision}
KEY="$KEY_DIR/update-signing-key.pem"
HERE=$(cd "$(dirname "$0")/.." && pwd)
HEADER="$HERE/src/wake/update_key.h"

ask_pass() {
    [ -t 0 ] || { echo "Run this in a Terminal window: it needs to ask for a passphrase" >&2; exit 1; }
    read -rsp "$1" PASS || { echo "No passphrase entered" >&2; exit 1; }
    echo >&2
    export PASS
}
new_pass() { ask_pass "$1"; [ ${#PASS} -ge 12 ] || { echo "Use at least 12 characters" >&2; exit 1; }; }

pubkey() { openssl pkey -in "$KEY" -passin env:PASS -pubout; }

if [ "${1:-}" = "--init" ]; then
    [ -e "$KEY" ] && { echo "$KEY already exists; not replacing it" >&2; exit 1; }
    new_pass "New signing-key passphrase (save it in your password manager first): "
    ask_pass_again=$PASS; ask_pass "Repeat passphrase: "
    [ "$PASS" = "$ask_pass_again" ] || { echo "Passphrases differ" >&2; exit 1; }
    umask 077
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes-256-cbc -pass env:PASS -out "$KEY"
    {
        echo '#pragma once'
        echo '// Public half of the LabLink update-signing key (ECDSA P-256, PEM).'
        echo '// Written by tools/sign_update.sh --init. Empty means updates are switched off.'
        echo "// The private half stays on the owner's computer, never in CI or this repo."
        echo 'static const char UPDATE_PUBLIC_KEY[] ='
        pubkey | sed 's/.*/"&\\n"/'
        echo ';'
    } > "$HEADER"
    unset PASS
    echo "Key: $KEY"
    echo "Public key written to src/wake/update_key.h; build and flash once by USB or Launcher."
    exit 0
fi

BIN=${1:?usage: tools/sign_update.sh LabLink.bin VERSION | --init}
VERSION=${2:?usage: tools/sign_update.sh LabLink.bin VERSION}
[ -f "$KEY" ] || { echo "No signing key; run tools/sign_update.sh --init" >&2; exit 1; }
[[ "$VERSION" =~ ^[0-9]+(\.[0-9]+){1,4}$ ]] || { echo "Version must look like 2026.12.11" >&2; exit 1; }

# The build must really be that version, or devices would offer it forever.
python3 - "$BIN" "$VERSION" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
if data[:1] != b"\xe9":
    sys.exit("Not an ESP32 application image")
if b"\0" + sys.argv[2].encode() + b"\0" not in data:
    sys.exit(f"{sys.argv[1]} does not contain version {sys.argv[2]} (APP_VERSION)")
PY

ask_pass "Signing-key passphrase: "
pubkey >/dev/null 2>&1 || { echo "Wrong passphrase for $KEY" >&2; exit 1; }
# The device trusts only the key compiled into it: refuse a mismatch.
python3 - "$HEADER" <(pubkey) <<'PY'
import re, sys
header = "".join(re.findall(r'"(.*?)\\n"', open(sys.argv[1]).read()))
key = open(sys.argv[2]).read().replace("\n", "")
if header != key:
    sys.exit("This key does not match src/wake/update_key.h")
PY

OUT=$(dirname "$BIN")
SIZE=$(wc -c < "$BIN" | tr -d ' ')
SHA=$(shasum -a 256 "$BIN" | cut -d' ' -f1)
printf '{"app":"LabLink","version":"%s","tag":"v%s","file":"LabLink.bin","size":%s,"sha256":"%s"}\n' \
    "$VERSION" "$VERSION" "$SIZE" "$SHA" > "$OUT/lablink-update.json"
openssl dgst -sha256 -sign "$KEY" -passin env:PASS -out "$OUT/lablink-update.json.sig" "$OUT/lablink-update.json"
openssl dgst -sha256 -verify <(pubkey) -signature "$OUT/lablink-update.json.sig" "$OUT/lablink-update.json" >/dev/null
unset PASS
[ "$(basename "$BIN")" = "LabLink.bin" ] || echo "Note: upload the binary to the release as LabLink.bin" >&2
echo "Signed v$VERSION ($SIZE bytes, sha256 $SHA)"
echo "Attach to release v$VERSION: LabLink.bin, lablink-update.json, lablink-update.json.sig"
