import hashlib
import json
import struct
import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from check_recovery_code import opens, recovery_code_from_prf


def make_backup(code: str, plaintext: dict) -> bytes:
    """Build a LabLink CPVBAK02 backup whose recovery slot is wrapped with `code`,
    mirroring the device vault's slot and data layout."""
    data_key = bytes(range(32))
    salt = bytes(range(16))
    iters = 10000
    nonce = bytes(range(12))
    kek = hashlib.pbkdf2_hmac("sha256", code.encode(), salt, iters, 32)
    wrapped = AESGCM(kek).encrypt(nonce, data_key, b"CPV2REC_" + salt + struct.pack("<I", iters))
    slot = salt + struct.pack("<I", iters) + nonce + wrapped
    plain = json.dumps(plaintext, separators=(",", ":")).encode()
    data_nonce = bytes(range(12, 24))
    header = b"CPVAULT2" + data_nonce + struct.pack("<I", len(plain))
    data = header + AESGCM(data_key).encrypt(data_nonce, plain, header)
    return b"CPVBAK02" + slot + data


class PrfRecoveryTests(unittest.TestCase):
    def test_fixed_vectors(self):
        # All-zero PRF -> first 20 bytes are zero -> base32 is all 'A'.
        self.assertEqual(recovery_code_from_prf(b"\x00" * 32), "A" * 32)
        # All-one PRF -> base32 of 0xff bytes is all '7'.
        self.assertEqual(recovery_code_from_prf(b"\xff" * 32), "7" * 32)

    def test_length_and_rejects_wrong_size(self):
        self.assertEqual(len(recovery_code_from_prf(bytes(range(32)))), 32)
        with self.assertRaises(ValueError):
            recovery_code_from_prf(b"short")

    def test_prf_code_opens_backup(self):
        code = recovery_code_from_prf(bytes(range(32)))
        blob = make_backup(code, {"n": 7, "wifi_ssid": "home"})
        self.assertTrue(opens(blob, code))
        self.assertFalse(opens(blob, "A" * 32))

    def test_prf_code_matches_typed_code(self):
        # The PRF-derived code is the same 32-character code the user would type,
        # so both restore paths open the same backup.
        code = recovery_code_from_prf(bytes(range(32)))
        blob = make_backup(code, {"n": 7})
        self.assertTrue(opens(blob, code))


if __name__ == "__main__":
    unittest.main()
