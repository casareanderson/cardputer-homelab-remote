#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 casareanderson
# SPDX-License-Identifier: MIT
"""Check which recovery code opens a LabLink SD backup (wake.vault, CPVBAK02).

    python3 tools/check_recovery_code.py ~/Documents/lablink-backups/.../wake.vault [more files]

The code is typed at a hidden prompt, never printed, logged or saved. Only
"opens" / "does not open" is shown per file; the vault contents are not
decrypted to disk or screen. Same rules as the device: case, spaces and dashes
are ignored, 0 reads as O and 1 as I. Needs: pip install cryptography
"""
import base64, getpass, hashlib, struct, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

def recovery_code_from_prf(prf: bytes) -> str:
    """The recovery code a 32-byte WebAuthn PRF output produces: base32 of its
    first 20 bytes, the same derivation the device uses. The phone's passkey
    (with the gate's salt) reproduces the same 32 bytes, so a wiped device can
    be restored with it instead of typing the code."""
    if len(prf) != 32:
        raise ValueError("a PRF output is 32 bytes")
    return base64.b32encode(prf[:20]).decode().rstrip("=")

def normalize(code: str) -> str:
    out = []
    for c in code:
        if c in "- \t": continue
        c = c.upper()
        out.append({"0": "O", "1": "I"}.get(c, c))
    return "".join(out)

def opens(blob: bytes, code: str) -> bool:
    if len(blob) < 88 or blob[:8] != b"CPVBAK02":
        raise ValueError("not a LabLink v2 SD backup (CPVBAK02)")
    slot, data = blob[8:88], blob[88:]
    salt, iters, nonce = slot[:16], struct.unpack("<I", slot[16:20])[0], slot[20:32]
    if not 1000 <= iters <= 1000000: raise ValueError("bad iteration count")
    kek = hashlib.pbkdf2_hmac("sha256", code.encode(), salt, iters, 32)
    try:
        key = AESGCM(kek).decrypt(nonce, slot[32:64] + slot[64:80], b"CPV2REC_" + slot[:20])
    except InvalidTag:
        return False
    # Confirm the data key also opens the data (CPVAULT2: magic8 nonce12 size4 | ct | tag16).
    if data[:8] != b"CPVAULT2": return True
    size = struct.unpack("<I", data[20:24])[0]
    try:
        AESGCM(key).decrypt(data[8:20], data[24:24 + size + 16], data[:24])
        return True
    except InvalidTag:
        return False

if __name__ == "__main__":
    files = sys.argv[1:]
    if not files: sys.exit(__doc__)
    blobs = [(f, open(f, "rb").read()) for f in files]
    tried = False
    while True:
        code = normalize(getpass.getpass("Recovery code (hidden: nothing shows as you type; Enter on empty line to quit): "))
        if not code:
            if not tried: print("No code entered. Run it again and paste the code, then press Enter.")
            break
        tried = True
        if len(code) != 32: print(f"  that is {len(code)} characters; a recovery code has 32")
        for f, b in blobs:
            try: print(f"  {f}: {'OPENS' if opens(b, code) else 'does not open'}")
            except ValueError as e: print(f"  {f}: {e}")
        code = None
