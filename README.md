<p align="center">
  <img src="docs/lablink-logo.png" alt="LabLink logo" width="160">
</p>

# LabLink

A pocket wake/wait/SSH terminal for the M5Stack Cardputer ADV, with an
independent wired ESP32-P4 watchdog and a retained host-helper backup route.
This repository was called Cardputer Homelab Remote; the firmware is now
**LabLink**.

Unlock the encrypted vault with a PIN at startup, connect through home Wi-Fi, a
travel router or a hotspot, and wake a fixed server before opening SSH. The
first boot shows a one-time recovery code as a QR code; scan it with your phone
and keep it in a password manager. The bridge authenticates requests; SSH
remains encrypted from the handheld to the server and checks the server's
host key.

What changed in each release is in [CHANGELOG.md](CHANGELOG.md).

## Status

**Tested on a Cardputer ADV** (LabLink 2026.12.09): PIN unlock and recovery QR,
Wi-Fi join, wake through the helper, key-based SSH to the server, and the
experimental away VPN over a phone hotspot. The jump route has not been tested
on hardware yet. Details are in [VALIDATION.md](VALIDATION.md).
LabLink 2026.12.10 changes the look (a black-and-white UI in the style of the
logo) and corrects which image to install from M5Launcher; see
[CHANGELOG.md](CHANGELOG.md).

This project is released under the MIT license. Firmware binaries are available from
the [Releases](https://github.com/casareanderson/cardputer-homelab-remote/releases)
page with SHA-256 checksums and relinking materials (for LGPL compliance).

The watchdog was deployed and exercised on one private installation. The code
is parameterised for any compatible LAN topology. Example addresses in
`examples/` use TEST-NET (192.0.2.x / RFC 5737) documentation ranges and must
be replaced before real use.

## Build and test

Use Python 3.13, PlatformIO 6.2.0+ and the framework versions in `platformio.ini`.

```sh
python -m pip install -r requirements-build.lock
python -m unittest discover -s tools -p 'test_*.py'
pio run -e cardputer_wake
pio run -e cardputer_wake_wg   # optional: experimental away VPN build
```

`cardputer_wake` is the release image. `cardputer_wake_wg` adds the
experimental away VPN (WireGuard) and is not part of the release assets.

Uploads use `upload_speed = 115200` and `--no-stub`: faster settings dropped
the Cardputer ADV's built-in USB link.

### Reproducible builds

Firmware binaries are available from releases; they are built against pinned
PlatformIO/ESP-IDF toolchains. To reproduce them locally you must use the same
toolchain versions listed under "Baseline evidence" in [VALIDATION.md](VALIDATION.md)
and install `requirements-build.lock` first. The packaging script (`tools/package_release.py`)
verifies SHA-256 checksums and produces release assets.

Native tests require a C++ compiler and mbedTLS development headers:

```sh
g++ -std=c++14 -g -fsanitize=address,undefined tools/test_terminal.cpp -o /tmp/test-terminal
/tmp/test-terminal
g++ -std=c++14 -g -fsanitize=address,undefined tools/test_bridge_protocol.cpp -lmbedcrypto -o /tmp/test-bridge
/tmp/test-bridge
```

See [SETUP.md](SETUP.md) for first-boot PIN setup, keys, both network routes,
the jump route, the away VPN and updates. See [SECURITY.md](SECURITY.md) for the
security boundary and its limits. Upstream dependency obligations are tracked
in [THIRD_PARTY.md](THIRD_PARTY.md).

The current vault format requires helper SSH credentials as a provisioned backup
even when the watchdog is selected. The watchdog wake/relay path works without
the helper being online; helper-free provisioning is not implemented here.

## Install with M5Launcher

**Use `cardputer-app-preserves-vault.bin`.** Copy it to the SD card and install
it from M5Launcher's SD menu. Launcher and your saved settings (the vault) stay
as they are.

`cardputer-factory-clears-vault.bin` is **not** for Launcher. It is the full
image for a USB flash at offset `0x0`: it replaces everything on the device,
Launcher included, and erases the saved vault. Before using it, press `K` to
write an encrypted backup (`wake.vault`) to the SD card and make sure you have
the recovery code; on the next boot LabLink restores from the card.

## Controls

The main screen is an icon carousel: Wake, Wake+SSH, SSH, Settings, Lock.
`,` and `/` move, ENTER selects.

Shortcuts: `W` wake; `A` wake then SSH; `S` SSH (was `T`); `H` Wi-Fi scan;
`R` screen rotation; `L` lock; `K` encrypted SD backup.

Wi-Fi is under Settings, together with SSH route, Connections, Display,
Security and About. Most config fields can be edited on the device. The
terminal supports colours, cursor control, an alternate screen, scrollback,
Fn arrows and font switching. There is no automatic plaintext credential
unlock and no eFuse programming.

WDCP1 retains the historical `WAKE_G4`, `STATUS_G4` and `SSH_G4` wire IDs for
interoperability. They refer to the single destination configured by the owner;
clients cannot supply an arbitrary relay address.

## Away VPN (experimental)

The separate `cardputer_wake_wg` build adds direct WireGuard to a home router.
It starts automatically on Wi-Fi that is neither a home network nor the travel
router (for example a phone hotspot). See
[SETUP.md](SETUP.md#away-vpn-experimental) and [CHANGELOG.md](CHANGELOG.md).
A travel router with a working home VPN route can still carry the standard
build's traffic.
