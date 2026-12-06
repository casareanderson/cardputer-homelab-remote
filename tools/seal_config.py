#!/usr/bin/env python3
"""Create an encrypted Cardputer provisioning/backup file; never pass secrets on CLI.

Requires cryptography. The passphrase is read with getpass and not saved.
Copy only wake.vault to a FAT32 SD to provision a device with no internal vault.
"""
import argparse
import base64
import configparser
import getpass
import hashlib
import json
import ipaddress
import os
import re
from pathlib import Path
import struct
import tempfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"CPVAULT1"
ITERATIONS = 120_000
MAX_PLAINTEXT = 7_168
# Read/legacy ceiling: vaults sealed under the previous maxPlaintext=12288
# (blob ≤ HEADER.size + 12288 + 16) remain readable because the whole blob
# fits the 20 KiB NVS partition. Only the *write* path needs ~2× headroom.
MAX_PLAINTEXT_READ = 12_288
HEADER = struct.Struct("<8s16s12sII")


def parse_wireguard(text):
    """Import only the single-peer IPv4 full-tunnel format the library supports.

    Reject unsupported routing/security options rather than silently dropping
    them. DNS is not imported; numeric home targets use the tunnel directly.
    """
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    try:
        parser.read_string(text)
    except configparser.Error as exc:
        raise ValueError("Invalid WireGuard configuration") from exc
    if set(parser.sections()) != {"Interface", "Peer"} or parser.defaults():
        raise ValueError("Exactly one Interface and one Peer are required")
    interface, peer = parser["Interface"], parser["Peer"]
    if set(interface) - {"privatekey", "address", "dns"}:
        raise ValueError("Unsupported WireGuard Interface option")
    if set(peer) - {"publickey", "endpoint", "allowedips"}:
        raise ValueError("Unsupported WireGuard Peer option (including PresharedKey/Keepalive)")
    try:
        address = ipaddress.IPv4Interface(interface["Address"].strip())
        if address.ip.is_unspecified or address.ip.is_multicast:
            raise ValueError("Invalid WireGuard address")
        allowed = {ipaddress.ip_network(p.strip(), strict=False) for p in peer["AllowedIPs"].split(",")}
        if allowed != {ipaddress.ip_network("0.0.0.0/0")}:
            raise ValueError("This backup supports IPv4 full-tunnel AllowedIPs = 0.0.0.0/0 only")
        endpoint, port_text = peer["Endpoint"].rsplit(":", 1)
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", endpoint):
            raise ValueError("Use an IPv4 address or DNS hostname as Endpoint")
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError("Invalid WireGuard endpoint port")
        keys = [interface["PrivateKey"].strip(), peer["PublicKey"].strip()]
        for key in keys:
            raw = base64.b64decode(key, validate=True)
            if len(key) != 44 or len(raw) != 32 or not any(raw):
                raise ValueError("Invalid WireGuard key")
    except (KeyError, ValueError) as exc:
        raise ValueError(f"Invalid/unsupported WireGuard configuration: {exc}") from exc
    return dict(address=str(address.ip), private_key=keys[0], public_key=keys[1], endpoint=endpoint, port=port)


def validate_config(config):
    if not isinstance(config, dict):
        raise ValueError("Configuration must be an object")
    for key in ("ssh_host", "ssh_user", "wake_private_key"):
        if not isinstance(config.get(key), str) or not config[key]:
            raise ValueError(f"Missing {key}")
    if len(config["wake_private_key"].encode()) > 8192:
        raise ValueError("Wake key exceeds device limit")
    for key in ("host_fingerprint", "terminal_fingerprint"):
        pin = config.get(key, "")
        if key == "terminal_fingerprint" and not pin:
            continue
        if not isinstance(pin, str) or not pin.startswith("SHA256:") or len(pin) != 50:
            raise ValueError(f"Invalid {key}")
        try:
            raw = base64.b64decode(pin[7:] + "=", validate=True)
        except ValueError as exc:
            raise ValueError(f"Invalid {key}") from exc
        if len(raw) != 32:
            raise ValueError(f"Invalid {key}")
    for key in ("wifi_ssid", "home_wifi_ssid", "hotspot_wifi_ssid"):
        value = config.get(key, "")
        if not isinstance(value, str) or len(value.encode()) > 32:
            raise ValueError(f"Invalid {key}")
    for key in ("wifi_password", "home_wifi_password", "hotspot_wifi_password"):
        value = config.get(key, "")
        if not isinstance(value, str) or len(value.encode()) > 63:
            raise ValueError(f"Invalid {key}")
    names = [config.get(k, "") for k in ("wifi_ssid", "home_wifi_ssid", "hotspot_wifi_ssid")]
    names = [n for n in names if n]
    if len(set(names)) != len(names):
        raise ValueError("Wi-Fi profile names must differ")
    for key in ("ssh_port", "terminal_port"):
        value = config.get(key, 22)
        if type(value) is not int or not 1 <= value <= 65535:
            raise ValueError(f"Invalid {key}")
    bridge_key = config.get("watchdog_bridge_key")
    if bridge_key is not None:
        if not isinstance(bridge_key, str) or len(bridge_key) != 64 or any(c not in "0123456789abcdef" for c in bridge_key) or int(bridge_key, 16) == 0:
            raise ValueError("Invalid watchdog bridge key")
        bridge_port = config.get("watchdog_bridge_port", 2222)
        if type(bridge_port) is not int or not 1 <= bridge_port <= 65535:
            raise ValueError("Invalid watchdog bridge port")
    if config.get("watchdog_bridge_enabled") and not bridge_key:
        raise ValueError("Selected watchdog bridge has no key")


def seal(config, passphrase):
    validate_config(config)
    if not 12 <= len(passphrase) <= 128 or not passphrase.isascii() or any(ord(c) < 32 or ord(c) > 126 for c in passphrase):
        raise ValueError("Use 12–128 printable ASCII characters for the device keyboard")
    plain = json.dumps(config, ensure_ascii=True, separators=(",", ":")).encode()
    if len(plain) > MAX_PLAINTEXT:
        raise ValueError("Configuration exceeds device vault limit")
    salt, nonce = os.urandom(16), os.urandom(12)
    header = HEADER.pack(MAGIC, salt, nonce, ITERATIONS, len(plain))
    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, ITERATIONS, 32)
    return header + AESGCM(key).encrypt(nonce, plain, header)


def unseal(blob, passphrase):
    if len(blob) < HEADER.size + 16 or len(blob) > HEADER.size + MAX_PLAINTEXT_READ + 16:
        raise ValueError("Invalid vault size")
    magic, salt, nonce, rounds, size = HEADER.unpack_from(blob)
    if magic != MAGIC or rounds != ITERATIONS or not 0 < size <= MAX_PLAINTEXT_READ or len(blob) != HEADER.size + size + 16:
        raise ValueError("Invalid vault header")
    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, rounds, 32)
    plain = AESGCM(key).decrypt(nonce, blob[HEADER.size:], blob[:HEADER.size])
    config = json.loads(plain)
    validate_config(config)
    return config


def write_private(path, data):
    """Atomically write a private file; do not clobber an existing backup."""
    path = Path(path)
    fd, temp = tempfile.mkstemp(prefix=".cardputer-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        # Hard-link gives exclusive creation, including symlink protection.
        os.link(temp, path)
    finally:
        os.unlink(temp)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path, help="Existing wake.json")
    parser.add_argument("--key", type=Path, required=True, help="Dedicated wake_key.pem")
    parser.add_argument("--output", type=Path, default=Path("wake.vault"))
    parser.add_argument("--wireguard", type=Path, help="Optional supported single-peer IPv4 .conf")
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    config["wake_private_key"] = args.key.read_text()
    if args.wireguard:
        try:
            config["backup_wg"] = parse_wireguard(args.wireguard.read_text())
        except (ValueError, OSError) as exc:
            parser.error(str(exc))
    passphrase = getpass.getpass("New unlock passphrase (12+ characters): ")
    if getpass.getpass("Repeat passphrase: ") != passphrase:
        parser.error("Passphrases differ")
    try:
        blob = seal(config, passphrase)
        if unseal(blob, passphrase) != config:
            raise ValueError("Vault verification failed")
        write_private(args.output, blob)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(f"Encrypted file saved to {args.output}. Copy only this file as wake.vault to the SD card.")
    print("Original input files were retained; keep them private or remove them yourself.")


if __name__ == "__main__":
    main()
