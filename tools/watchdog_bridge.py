#!/usr/bin/env python3
"""Authenticated watchdog diagnostic client / OpenSSH ProxyCommand transport."""
import argparse
import hashlib
import hmac
import json
import selectors
import socket
import sys
from pathlib import Path

COMMANDS = {"wake": "WAKE_G4", "status": "STATUS_G4", "proxy": "SSH_G4"}
RESULTS = {"WAKE_G4": {"WAKE_SENT", "ALREADY_AWAKE", "RATE_LIMITED", "GATEWAY_DOWN", "WAKE_FAILED"},
           "STATUS_G4": {"UP", "DOWN"}, "SSH_G4": {"SSH_READY", "OFFLINE", "BUSY"}}


def signature(key, nonce, command, response=""):
    suffix = response + "\nresponse" if response else "request"
    message = f"WDCP1\n{nonce}\n{command}\n{suffix}".encode("ascii")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def read_line(connection):
    line = bytearray()
    while len(line) < 128:
        c = connection.recv(1)
        if not c:
            raise ValueError("Bridge closed the connection")
        if c == b"\n": return line.decode("ascii")
        if not 32 <= c[0] <= 126: raise ValueError("Invalid bridge frame")
        line.extend(c)
    raise ValueError("Oversized bridge frame")


def authenticate(connection, key, command):
    if command not in RESULTS or len(key) != 32 or not any(key):
        raise ValueError("Invalid command/key")
    connection.settimeout(7)
    line = read_line(connection)
    if not line.startswith("WDCP1 ") or len(line) != 70:
        raise ValueError("Invalid bridge challenge")
    nonce = line[6:]
    if any(c not in "0123456789abcdef" for c in nonce):
        raise ValueError("Invalid bridge challenge")
    mac = signature(key, nonce, command)
    connection.sendall(f"{command} {mac}\n".encode("ascii"))
    line = read_line(connection)
    fields = line.split(" ")
    if len(fields) != 2 or fields[0] not in RESULTS[command] or not hmac.compare_digest(
            signature(key, nonce, command, fields[0]), fields[1]):
        raise ValueError("Invalid bridge response authentication")
    return fields[0]


def proxy(connection):
    connection.settimeout(None)
    selector = selectors.DefaultSelector()
    selector.register(connection, selectors.EVENT_READ, "server")
    selector.register(sys.stdin.buffer, selectors.EVENT_READ, "input")
    while True:
        for key, _ in selector.select():
            if key.data == "server":
                data = connection.recv(4096)
                if not data: return
                sys.stdout.buffer.write(data); sys.stdout.buffer.flush()
            else:
                data = sys.stdin.buffer.read1(4096)
                if not data:
                    selector.unregister(sys.stdin.buffer)
                    connection.shutdown(socket.SHUT_WR)
                else: connection.sendall(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=COMMANDS)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--host", help="Override the configured home bridge host")
    args = parser.parse_args()
    try:
        config = json.loads(args.config.read_text())
        key = bytes.fromhex(config["watchdog_bridge_key"])
        host = args.host or config["watchdog_bridge_host"]
        port = config.get("watchdog_bridge_port", 2222)
        with socket.create_connection((host, port), timeout=3) as connection:
            status = authenticate(connection, key, COMMANDS[args.action])
            if args.action == "proxy":
                if status != "SSH_READY": raise ValueError(f"Watchdog: {status}")
                proxy(connection)
            else: print(status)
    except (ValueError, OSError, KeyError) as exc:
        # Never write diagnostics onto the SSH byte stream.
        print(f"Watchdog bridge: {exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__": main()
