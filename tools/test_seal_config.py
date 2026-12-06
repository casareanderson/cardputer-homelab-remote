import base64
import copy
import hashlib
import json
from pathlib import Path
import os
import stat
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
from seal_config import HEADER, ITERATIONS, seal, unseal, write_private, parse_wireguard


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.config = {
            "wifi_ssid": "home", "wifi_password": "private-wifi-password",
            "ssh_host": "192.0.2.10", "ssh_user": "wake-helper",
            "host_fingerprint": "SHA256:" + base64.b64encode(bytes(range(32))).decode().rstrip("="),
            "wake_private_key": "private-fixture-only",
        }
        self.password = "four random words for testing"

    def test_round_trip_and_no_plaintext(self):
        blob = seal(self.config, self.password)
        self.assertEqual(unseal(blob, self.password), self.config)
        self.assertNotIn(b"private-wifi-password", blob)
        self.assertNotIn(b"private-fixture-only", blob)
        magic, salt, nonce, rounds, size = HEADER.unpack_from(blob)
        self.assertEqual((magic, rounds, len(blob)), (b"CPVAULT1", ITERATIONS, 44 + size + 16))

    def test_fresh_randomness(self):
        a, b = seal(self.config, self.password), seal(self.config, self.password)
        self.assertNotEqual(a[8:36], b[8:36])

    def test_wrong_password(self):
        with self.assertRaises(InvalidTag):
            unseal(seal(self.config, self.password), "wrong password")

    def test_tampered_salt_nonce_ciphertext_and_tag(self):
        blob = seal(self.config, self.password)
        for offset in [8, 24, 44, len(blob) - 1]:
            altered = bytearray(blob)
            altered[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(InvalidTag):
                unseal(altered, self.password)

    def test_header_and_size_rejected_before_kdf(self):
        blob = seal(self.config, self.password)
        for altered in [blob[:-1], blob + b"x", b"wronghdr" + blob[8:], blob[:36] + b"\0" * 4 + blob[40:]]:
            with self.assertRaises(ValueError):
                unseal(altered, self.password)

    def test_short_password_and_invalid_config(self):
        with self.assertRaises(ValueError):
            seal(self.config, "1234")
        for key, value in [("wifi_ssid", "x" * 33), ("ssh_port", 65536), ("home_wifi_ssid", "home")]:
            config = copy.deepcopy(self.config)
            config[key] = value
            with self.assertRaises(ValueError):
                seal(config, self.password)

    def test_private_exclusive_output(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "wake.vault"
            write_private(path, b"encrypted")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                write_private(path, b"replacement")
            self.assertEqual(path.read_bytes(), b"encrypted")

    def test_fixed_format_vector(self):
        # Stable binary layout fixture shared with the device implementation.
        with patch("seal_config.os.urandom", side_effect=[bytes(range(16)), bytes(range(12))]):
            blob = seal(self.config, self.password)
        self.assertEqual(blob[:44].hex(),
            "43505641554c5431000102030405060708090a0b0c0d0e0f000102030405060708090a0bc0d40100" +
            len(json.dumps(self.config, ensure_ascii=True, separators=(",", ":")).encode()).to_bytes(4, "little").hex())
        self.assertEqual(unseal(blob, self.password), self.config)

    def test_wireguard_import(self):
        key = base64.b64encode(bytes(range(32))).decode()
        text = f"[Interface]\nPrivateKey={key}\nAddress=10.77.0.2/32\n[Peer]\nPublicKey={key}\nEndpoint=vpn.example.test:51820\nAllowedIPs=0.0.0.0/0\n"
        config = parse_wireguard(text)
        self.assertEqual(config["address"], "10.77.0.2")
        self.assertEqual(config["port"], 51820)
        for altered in [text + "PresharedKey=" + key, text + "PersistentKeepalive=25", text.replace("0.0.0.0/0", "192.0.2.0/24"),
                        text + "[Peer]\nPublicKey=" + key, text.replace("10.77.0.2/32", "::1/128"),
                        text.replace("51820", "0"), text.replace("vpn.example.test", "[::1]")]:
            with self.subTest(text=altered), self.assertRaises(ValueError):
                parse_wireguard(altered)

    def test_legacy_blob_exceeds_write_ceiling(self):
        """A vault with plaintext > MAX_PLAINTEXT (written under the old 12288 limit)
        must still decrypt via unseal(). We construct such a blob directly since
        seal() rejects oversized payloads through validate_config."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from seal_config import MAGIC, MAX_PLAINTEXT, MAX_PLAINTEXT_READ

        password = "four random words for testing"
        salt, nonce = os.urandom(16), os.urandom(12)
        # Build a valid config whose serialized JSON exceeds MAX_PLAINTEXT (7168)
        # but stays within MAX_PLAINTEXT_READ (12288). Padding added to
        # wake_private_key so its encode()-length stays under the 8192-byte
        # validate_config cap. pad=7700 yields ~7918 bytes total.
        fp = base64.b64encode(bytes(range(32))).decode().rstrip("=")  # 32 bytes → 44 chars → 42 without ==
        padded_key = ";" * 7700  # fits validate_config cap (≤8192)
        legacy_config = {
            "wifi_ssid": "home", "wifi_password": "private-wifi-password-home-ssid",
            "ssh_host": "192.0.2.10", "ssh_user": "wake-helper",
            "host_fingerprint": "SHA256:" + fp,
            "wake_private_key": "private-" + padded_key,
        }
        plain = json.dumps(legacy_config, separators=(",", ":")).encode()
        self.assertGreater(len(plain), MAX_PLAINTEXT)
        self.assertLessEqual(len(plain), MAX_PLAINTEXT_READ)
        header = HEADER.pack(MAGIC, salt, nonce, ITERATIONS, len(plain))
        key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS, 32)
        encrypted = AESGCM(key).encrypt(nonce, plain, header)
        blob = header + encrypted
        self.assertEqual(len(blob), HEADER.size + len(plain) + 16)
        # Must not raise; legacy blob is readable despite exceeding write ceiling.
        result = unseal(blob, password)
        self.assertIsInstance(result, dict)
        self.assertEqual(result["wifi_ssid"], legacy_config["wifi_ssid"])


if __name__ == "__main__":
    unittest.main()
