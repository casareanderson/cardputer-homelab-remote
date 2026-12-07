# Cardputer Homelab Remote

A pocket wake/wait/SSH terminal for the M5Stack Cardputer ADV, with an
independent wired ESP32-P4 watchdog and a retained host-helper backup route.

Unlock the passphrase vault at startup, connect through home Wi-Fi, a travel
router or a hotspot, and wake a fixed server before opening SSH. The bridge
authenticates requests; SSH remains encrypted from the handheld to the server
and checks the server fingerprint.

## Status

This project is released under the MIT license. Firmware binaries are available from
the [Releases](https://github.com/casareanderson/cardputer-homelab-remote/releases)
page with SHA-256 checksums and relinking materials (for LGPL compliance).

Validation evidence — build reproducibility, native tests, packaging and live P4
protocol checks — is tracked in [VALIDATION.md](VALIDATION.md). The watchdog was
deployed and exercised on one private installation. Physical Cardputer testing
and the away-route test remain outstanding; the code is parameterised for any
compatible LAN topology. Example addresses in `examples/` use TEST-NET
(192.0.2.x / RFC 5737) documentation ranges and must be replaced before real use.

## Build and test

Use Python 3.13, PlatformIO 6.2.0+ and the framework versions in `platformio.ini`.

```sh
python -m pip install -r requirements-build.lock
python -m unittest discover -s tools -p 'test_*.py'
pio run -e cardputer_wake
```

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

See [SETUP.md](SETUP.md) for encrypted provisioning, both network routes and
updates. See [SECURITY.md](SECURITY.md) for the security boundary and recovery.
Upstream dependency obligations are tracked in [THIRD_PARTY.md](THIRD_PARTY.md).

The current vault format requires helper SSH credentials as a provisioned backup
even when the watchdog is selected. The watchdog wake/relay path works without
the helper being online; helper-free provisioning is not implemented here.

## Keys

`W` wake; `A` wake/wait/SSH; `T` SSH; `V` bridge/helper selection; `R` screen
rotation; `K` encrypted SD backup; `L` lock/restart. The terminal supports colours,
cursor control, an alternate screen, scrollback, Fn arrows and font switching.
There is no automatic plaintext credential unlock and no eFuse programming.

WDCP1 retains the historical `WAKE_G4`, `STATUS_G4` and `SSH_G4` wire IDs for
interoperability. They refer to the single destination configured by the owner;
clients cannot supply an arbitrary relay address.

Optional direct WireGuard code remains source-only in `backup_route.h` and the
vault tool. It is not enabled in this build or claimed tested. A travel router
with a working home VPN route can carry the standard build's traffic.
