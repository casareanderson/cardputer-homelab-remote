#!/usr/bin/python3
"""Optional host-side wake monitor with a restricted manual SSH mode."""
import os
import socket
import sys
import time

HOST = os.environ.get("WAKE_TARGET_HOST", "192.0.2.20")
TARGET_MAC = os.environ.get("WAKE_TARGET_MAC", "02:00:00:00:00:20")
BROADCAST = os.environ.get("WAKE_BROADCAST", "192.0.2.255")
GATEWAY = os.environ.get("WAKE_GATEWAY", "192.0.2.1")
# Optional: the file written by kuma_status.py, for LabLink's Monitors screen.
MONITORS_FILE = os.environ.get("WAKE_MONITORS_FILE", "")


def reachable(ip, ports):
    for port in ports:
        try:
            with socket.create_connection((ip, port), timeout=2):
                return True
        except OSError:
            pass
    return False


def magic_packet(mac):
    address = bytes.fromhex(mac.replace(":", ""))
    if len(address) != 6:
        raise ValueError("Ethernet MAC must contain six bytes")
    return b"\xff" * 6 + address * 16


def send_wake():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(3)
        sock.sendto(magic_packet(TARGET_MAC), (BROADCAST, 9))


def main(args=None):
    args = sys.argv[1:] if args is None else args
    if args not in ([], ["--manual"]):
        print("Usage: wake_helper.py [--manual]", file=sys.stderr)
        return 1
    manual = args == ["--manual"]
    command = os.environ.get("SSH_ORIGINAL_COMMAND")
    if manual and command == "monitors":
        if not MONITORS_FILE:
            code, text = 1, "KUMA_NOT_SET_UP"
        else:
            import kuma_status
            code, text = kuma_status.reply(MONITORS_FILE)
        print(text, file=sys.stderr if code else sys.stdout)
        return code
    if manual and command != "wake-homelab":
        print("Only wake-homelab is permitted", file=sys.stderr)
        return 1
    # Automatic timer keeps the original three checks, twenty seconds apart.
    # Manual SSH mode checks once, completing inside the handheld's timeout.
    for attempt in range(1 if manual else 3):
        if reachable(HOST, (8006, 22)):
            print("ALREADY_AWAKE" if manual else "Target reachable; no wake needed")
            return 0
        if not manual and attempt < 2:
            time.sleep(20)
    if not reachable(GATEWAY, (80, 443)):
        print("Gateway unreachable; skipping wake because network may be down", file=sys.stderr)
        return 1 if manual else 0
    try:
        send_wake()
    except (OSError, ValueError) as error:
        print(f"Wake failed: {error}", file=sys.stderr)
        return 1
    print("WAKE_SENT" if manual else "Target unreachable after three checks; sent magic packet")
    return 0


if __name__ == "__main__":
    sys.exit(main())
