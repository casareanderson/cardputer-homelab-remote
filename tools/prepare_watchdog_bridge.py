#!/usr/bin/env python3
"""Prepare a shared watchdog/Cardputer key without printing it or rotating an existing key."""
import argparse
import json
import os
from pathlib import Path
import secrets
import tempfile


def valid_key(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value) and int(value, 16) != 0


def prepare(config_path, watchdog_dir, host=None, away_host=None):
    if not isinstance(host, str) or not host.strip():
        raise ValueError("An explicit watchdog host is required")
    config_path, watchdog_dir = Path(config_path), Path(watchdog_dir)
    config = json.loads(config_path.read_text())
    key_file = watchdog_dir / "bridge-key.yaml"
    existing = config.get("watchdog_bridge_key")
    if key_file.exists():
        key = json.loads(key_file.read_text())  # A quoted scalar is both YAML and JSON.
        if not valid_key(key) or (existing and existing != key):
            raise ValueError("Existing bridge keys differ or are invalid; refusing to rotate")
    else:
        if existing and not valid_key(existing):
            raise ValueError("Invalid existing bridge key")
        key = existing or secrets.token_hex(32)
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(key) + "\n")
    config.update(watchdog_bridge_key=key, watchdog_bridge_host=host,
                  watchdog_bridge_away_host=away_host or host, watchdog_bridge_port=2222)
    config.setdefault("watchdog_bridge_enabled", False)
    fd, temp = tempfile.mkstemp(prefix=".watchdog-config-", dir=config_path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(config, f, indent=2)
            f.write("\n")
            f.flush(); os.fsync(f.fileno())
        os.replace(temp, config_path)
    finally:
        if os.path.exists(temp): os.unlink(temp)
    return key_file


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("--watchdog-dir", type=Path, required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--away-host", help="Existing VPN route address or public forwarded endpoint")
    args = parser.parse_args()
    try:
        prepare(args.config, args.watchdog_dir, args.host, args.away_host)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print("Private bridge key and Cardputer configuration prepared. No key was printed.")
    print("Keep bridge-key.yaml private. Seal the updated Cardputer config, or import it during first-boot setup.")


if __name__ == "__main__": main()
