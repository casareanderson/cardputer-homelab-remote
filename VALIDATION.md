# Release validation

Sanitised candidate published as public release v1.0.0-rc1 on 6 December 2026.

**Public repo:** https://github.com/casareanderson/cardputer-homelab-remote  
**Release:** https://github.com/casareanderson/cardputer-homelab-remote/releases/tag/v1.0.0-rc1

This record combines the release-candidate build and review evidence with
private P4 deployment checks performed on 6 December 2026. That record did not
claim a physical Cardputer test or a complete away-route test; the LabLink
2026.12.09 and 2026.12.10.1 entries below add the Cardputer ADV hardware tests.

## LabLink 2026.12.10.1 (10 December 2026)

Hardware evidence for the passkey gate in [CHANGELOG.md](CHANGELOG.md), tested
by the owner on a **Cardputer ADV** against a private gate on the home network,
and confirmed in the servers' SSH logs:

- **Phone approval:** the device showed the QR code and 4 words, the owner
  approved with a passkey on an Android phone, and the device received its
  certificates.
- **Certificate login for wake and SSH:** both servers logged the login as an
  `ED25519-CERT` with the gate's key ID (`lablink:<device>:<request>`), not a
  stored key: SSH to the terminal server (terminal CA) and the wake account on
  the helper (wake CA).
- **Phone required** was switched on after that first certificate login, and
  the wake that followed used the certificate.
- **Remove old keys** deleted the stored SSH keys from the vault.
- **Open Launcher** returned to M5Launcher through the deep-sleep wake.
- Installing from Launcher as **`LabLink.bin`** (the app listed as "LabLink").
- **Agent Chat** (10 December): the device opened the tools menu over SSH and
  chatted with Ollama on another machine. The server logged the login as an
  `ED25519-CERT` with the gate's key ID. This test used a firmware build of the
  same code made on the owner's computer, not the release asset itself.

**Not yet tested on hardware:** the jump route.

Release build for this entry (10 December 2026, same virtualenv and toolchain as
2026.12.10: Python 3.13.5, PlatformIO 6.2.0, Espressif32 6.7.0, Arduino-ESP32
2.0.16):

- **31 Python tests passed**; native terminal and bridge-protocol ASan/UBSan
  tests passed (mbedTLS 3.6 headers); `shellcheck examples/agent-chat.sh`
  (0.10.0) clean.
- `cardputer_wake`: static RAM **72,632 bytes** (22.2%); application
  **1,587,229 bytes**, 50.5% of the 3,145,728-byte application partition.
  Application SHA256:
  `9602c9f5cb672bf69fda21abf19ec47ea235b579f578bb86f0b648e22adc78af`
  (`LabLink.bin` is the same file).
- `cardputer_wake_wg` (experimental, not a release asset): static RAM
  **73,800 bytes** (22.5%); application **1,611,281 bytes** (51.2%).
- `tools/verify_licences.py` verified 23 notice files, now including the
  BIP-39 English word list (MIT). `tools/package_release.py` checked the flash
  map and wrote `SHA256SUMS`.

## LabLink 2026.12.09 (9 December 2026)

Hardware evidence for the firmware in [CHANGELOG.md](CHANGELOG.md), tested by
the owner on a **Cardputer ADV**:

- PIN unlock and the recovery QR code (shown once, scanned with a phone).
- Wi-Fi join in 1-4 s with the new picker.
- Wake through the helper: the helper answered `ALREADY_AWAKE` for a running
  server.
- Key-based SSH to the server (Ed25519, OpenSSH format), with the server's host
  key pinned.
- On 10 December, the experimental away VPN (`cardputer_wake_wg`) over a phone
  hotspot: the tunnel came up and SSH reached the server, which correctly
  refused the login under its `AllowUsers` rule until the device's VPN address
  was added.

**Not yet tested on hardware:** the jump route through the helper.

Release build for this entry (10 December 2026, fresh clone, fresh virtualenv
from `requirements-build.lock`, Python 3.13.5, PlatformIO 6.2.0, Espressif32
6.7.0, Arduino-ESP32 2.0.16, M5Cardputer 1.2.0 from Git):

- **31 Python tests passed** (`python -m unittest discover -s tools -p 'test_*.py'`).
- Native terminal ASan/UBSan test passed. The bridge-protocol native test
  needs mbedTLS headers and is run by CI.
- `cardputer_wake`: static RAM **71,088 bytes** (21.7%); application
  **1,460,285 bytes**, 46.4% of the 3,145,728-byte application partition.
  Application SHA256:
  `64eedc44bb95ead45276120e3869780012d819040cadd44770769b5dd8b95d01`.
- `cardputer_wake_wg` (experimental, not a release asset): static RAM
  **72,256 bytes** (22.1%); application **1,484,261 bytes** (47.2%).
- `tools/verify_licences.py` verified 22 notice files, including M5Cardputer
  1.2.0 and WireGuard-ESP32 0.1.5. `tools/package_release.py` checked the flash
  map (application `0x10000`, factory `0x0`, NVS `0x9000`/`0x5000` erased in the
  factory image) and wrote `SHA256SUMS`.

The sections below are the earlier v1.0.0-rc1 record.

## Candidate evidence

- Python 3.13.5, PlatformIO 6.2.0, cryptography 51.0.1.
- **30 Python tests passed**, including refusing an omitted/blank bridge address
  before creating or modifying private configuration/key files.
- `cardputer_wake` built with Espressif32 6.7.0, Arduino-ESP32 2.0.16,
  Xtensa/RISC-V GCC 8.4.0+2021r2-patch5 and the pinned library versions.
- Static RAM: **68,848 bytes**. Application: **1,369,565 bytes**, 43.5% of its
  3,145,728-byte application partition.
- Application SHA256: `4f449541f179bdfb448a58c67617cbfce3b79f0c848f9ba0b81398269d1276a0`.
- Recompiling the application translation unit and relinking after the source
  commit (including the 272c1b8 vault-ceiling fixes) produced the identical
  application SHA256 from a full clean rebuild (verified 6 December 2026). This
  verifies that rebuild; it is not a claim of a second clean-room/toolchain
  installation test.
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
handoff. Public CI later passed Python tests, licence verification, native
ASan/UBSan tests, and all three firmware jobs on main (run
https://github.com/casareanderson/cardputer-homelab-remote/actions/runs/47665440347).

## Private watchdog deployment evidence

On 6 December 2026, the owner-authorised P4 OTA and non-disruptive LAN test
passed on one private installation. The OTA upload exited successfully;
authenticated status and safe wake responses were accepted; wrong-key and
replayed requests were rejected; the valid protocol remained usable afterward;
the relayed SSH connection matched the pinned server key and reached the test
shell; watchdog monitoring cycles advanced while all targets remained up and
no alerts were queued. The private evidence record's SHA-256 is
`2860fcab2a3c754fc222eda92b7683fa063ea6a381a9207f58a00020049e184b`.
Device identifiers, addresses and credentials are intentionally omitted.

## Remaining hardware tests

- At v1.0.0-rc1 the physical Cardputer UI, wake loop, startup vault and
  button-to-SSH workflow were untested; LabLink 2026.12.09 has since been
  tested on a Cardputer ADV (see above). Do not reboot a server merely to
  manufacture a wake test.
- The away VPN (`cardputer_wake_wg`) was tested over a phone hotspot on
  10 December 2026 as a separate build. It is in the normal build from
  2026.12.17, which has not been tested on hardware yet. The jump route has
  not been tested on hardware.
- Vault power-loss recovery and all live-network failure paths were not tested.
- Licence audit: **addressed in this candidate.** `LICENSE` (MIT) covers the
  owner's code; `licenses/` and `THIRD_PARTY.md` carry the verbatim notices and
  full-file SHA-256 map for every redistributed component (M5Cardputer incl.
  bundled Adafruit_TCA8418, M5Unified, M5GFX incl. GFXFF/IPA/efont fonts,
  IRremote, ArduinoJson, LibSSH-ESP32 LGPL + BSD parts, Arduino-ESP32 core LGPL
  + BLE Apache + libb64, ESP-IDF/mbedTLS Apache, toolchain GPL-3.0 + GCC runtime
  exception and newlib). `tools/verify_licences.py` re-verifies the map
  byte-for-byte and blocks packaging on drift; the relink archive now includes
  the Arduino core/`variants` source and the application source in addition to
  object files and library sources.
- Independent code, corrected security, network-exposure and licence reviews
  completed before publication; no critical/high release blocker remained.
- The public repository, CI, prerelease tag, all published asset checksums and
  evidence-based blog link have been verified.
