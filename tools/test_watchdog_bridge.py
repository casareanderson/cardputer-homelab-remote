import hashlib
import hmac
import json
from pathlib import Path
import stat
import tempfile
import unittest

from prepare_watchdog_bridge import prepare
from watchdog_bridge import authenticate, read_line, signature

KEY = bytes(range(32))
NONCE = "a" * 64


class Connection:
    def __init__(self, response="UP", command="STATUS_G4", nonce=NONCE, bad_mac=False):
        mac = signature(KEY, nonce, command, response)
        if bad_mac: mac = "0" * 64
        self.data = bytearray(f"WDCP1 {nonce}\n{response} {mac}\n".encode())
        self.sent = b""

    def settimeout(self, timeout): pass
    def recv(self, size):
        value = bytes(self.data[:size]); del self.data[:size]; return value
    def sendall(self, data): self.sent += data


class BridgeTests(unittest.TestCase):
    def test_authenticated_status(self):
        connection = Connection()
        self.assertEqual(authenticate(connection, KEY, "STATUS_G4"), "UP")
        expected = hmac.new(KEY, f"WDCP1\n{NONCE}\nSTATUS_G4\nrequest".encode(), hashlib.sha256).hexdigest()
        self.assertEqual(connection.sent, f"STATUS_G4 {expected}\n".encode())

    def test_authentication_is_command_and_nonce_bound(self):
        a = signature(KEY, NONCE, "WAKE_G4")
        self.assertNotEqual(a, signature(KEY, "b" * 64, "WAKE_G4"))
        self.assertNotEqual(a, signature(KEY, NONCE, "SSH_G4"))
        self.assertNotEqual(a, signature(KEY, NONCE, "WAKE_G4", "WAKE_SENT"))

    def test_wrong_key_and_bad_response(self):
        for connection, key in [(Connection(), bytes([1] * 32)), (Connection(bad_mac=True), KEY)]:
            with self.assertRaises(ValueError): authenticate(connection, key, "STATUS_G4")

    def test_replay_from_different_challenge_fails(self):
        connection = Connection()
        connection.data[:70] = ("WDCP1 " + "b" * 64).encode()
        with self.assertRaises(ValueError): authenticate(connection, KEY, "STATUS_G4")

    def test_unknown_result_rejected_even_with_valid_mac(self):
        with self.assertRaises(ValueError): authenticate(Connection(response="SSH_READY"), KEY, "STATUS_G4")

    def test_request_mac_cannot_be_reflected_as_response(self):
        connection = Connection()
        connection.data = bytearray(f"WDCP1 {NONCE}\nUP {signature(KEY, NONCE, 'STATUS_G4')}\n".encode())
        with self.assertRaises(ValueError): authenticate(connection, KEY, "STATUS_G4")

    def test_malformed_challenge_line(self):
        for line in [b"WDCP2 " + NONCE.encode() + b"\n", b"WDCP1 x\n", b"WDCP1 " + b"z" * 64 + b"\n",
                     b"x" * 129 + b"\n", b"WDCP1 \0\n", b""]:
            connection = Connection(); connection.data = bytearray(line)
            with self.subTest(line=line), self.assertRaises(ValueError): authenticate(connection, KEY, "STATUS_G4")

    def test_fixed_destination_commands_only(self):
        connection = Connection()
        with self.assertRaises(ValueError): authenticate(connection, KEY, "SSH 192.0.2.1 22")
        self.assertEqual(connection.sent, b"")

    def test_signed_wake_and_proxy_replies(self):
        self.assertEqual(authenticate(Connection("WAKE_SENT", "WAKE_G4"), KEY, "WAKE_G4"), "WAKE_SENT")
        connection = Connection("SSH_READY", "SSH_G4")
        connection.data.extend(b"SSH-2.0-fixture\r\n")
        self.assertEqual(authenticate(connection, KEY, "SSH_G4"), "SSH_READY")
        self.assertEqual(connection.recv(4096), b"SSH-2.0-fixture\r\n")

    def test_missing_host_does_not_create_or_modify_private_files(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "wake.json"
            original = json.dumps({"ssh_host": "fixture"})
            config.write_text(original)
            for host in (None, "", "   "):
                with self.assertRaises(ValueError):
                    prepare(config, directory, host=host)
                self.assertFalse((Path(directory) / "bridge-key.yaml").exists())
                self.assertEqual(config.read_text(), original)

    def test_key_preparation_is_private_idempotent_and_keeps_other_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "wake.json"
            config.write_text(json.dumps({"ssh_host": "fixture", "wifi_password": "preserved"}))
            key_file = prepare(config, directory, host="192.0.2.32")
            first_key = key_file.read_text()
            prepare(config, directory, host="192.0.2.32")
            self.assertEqual(first_key, key_file.read_text())
            value = json.loads(config.read_text())
            self.assertEqual(value["wifi_password"], "preserved")
            self.assertFalse(value["watchdog_bridge_enabled"])
            for path in [config, key_file]: self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            value["watchdog_bridge_key"] = "a" * 64
            config.write_text(json.dumps(value))
            with self.assertRaises(ValueError): prepare(config, directory, host="192.0.2.32")
            self.assertEqual(first_key, key_file.read_text())


if __name__ == "__main__": unittest.main()
