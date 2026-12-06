# Release validation

Sanitised candidate prepared and built on 6 December 2026. This record does not
clear the release gates or claim a physical-device test.

## Candidate evidence

- Python 3.13.5, PlatformIO 6.2.0, cryptography 51.0.1.
- **30 Python tests passed**, including refusing an omitted/blank bridge address
  before creating or modifying private configuration/key files.
- `cardputer_wake` built with Espressif32 6.7.0, Arduino-ESP32 2.0.16,
  Xtensa/RISC-V GCC 8.4.0+2021r2-patch5 and the pinned library versions.
- Static RAM: **68,848 bytes**. Application: **1,369,541 bytes**, 43.5% of its
  3,145,728-byte application partition.
- Application SHA256: `ae7030b86851b46ec6860cd005287d6113133e1d3c598277dd9e13ba21a5a0ef`.
- Recompiling the application translation unit and relinking after the source
  commit produced the identical application SHA256. This verifies that rebuild;
  it is not a claim of a second clean-room/toolchain installation test.
- Watchdog/bridge sources and the configurable sample header compiled together
  against the cached **ESP-IDF 5.5.5 P4 SDK**. This is a
  translation-unit compile check, not a full ESPHome build or deployable firmware.
- Packaging read PlatformIO's actual flash map, rejected overlapping components,
  verified the merged factory image's application bytes and erased NVS range,
  and generated `SHA256SUMS`. Application offset `0x10000`;
  factory offset `0x0`. Factory writes overwrite the vault.
- Source/core prefix maps remove local build paths from generated debug objects.
- A verbose-only SCons output failure was observed with the current tool bundle;
  the normal build succeeded. CI uses the verified normal build path.

## Baseline evidence

The unchanged terminal/parser and bridge-protocol headers passed native
ASan/UBSan tests on the private baseline on 6 December, including 100,000 hostile
terminal bytes. Those headers' source hashes are recorded with the internal
handoff. CI must run the public candidate's native tests as well.

## Outstanding release gates

- Independent review of this public candidate, including its parameterisation
  and packaging changes; corrected security assessment; licence audit.
- Full ESPHome build, safe live watchdog deployment, authenticated status/SSH,
  monitor regression and a feasible away route: retain actual evidence or honest
  limitations. The compile-check program must never be flashed as watchdog firmware.
- Cardputer physical testing requires an attached device. Do not reboot the user's
  server merely to manufacture a wake test.
- Add the application licence and complete third-party notices/relinking review.
- Verify the public repository, successful CI, tag, asset checksums and blog link.
