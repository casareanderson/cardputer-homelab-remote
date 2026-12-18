#!/bin/sh
# Install root-owned as /usr/local/bin/cardputer-wake-command.
# It accepts only "wake-homelab" and, if WAKE_MONITORS_FILE is set, "monitors".
# /etc/cardputer-wake.env and the Python script must also be root-owned.
set -eu
set -a
. /etc/cardputer-wake.env
set +a
exec /usr/bin/python3 /usr/local/lib/cardputer/wake_helper.py --manual
