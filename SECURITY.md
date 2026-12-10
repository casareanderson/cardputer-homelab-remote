# Security boundary

The handheld vault (LabLink 2026.12.09) encrypts the configuration and keys with
a random 256-bit data key (AES-256-GCM, fresh nonce on every write). The data
key is stored twice, each copy wrapped with AES-GCM: once under a key derived
from an 8-12 digit PIN (PBKDF2-SHA256) and once under a key derived from a
random 160-bit recovery code that is shown once as a QR code. Neither the PIN
nor the recovery code is stored or hard-coded. After 10 wrong PINs the PIN slot
is erased and only the recovery code opens the vault; the attempt counter is
written before each try, so cutting power does not reset it.

## Honest limit: physical access

Flash encryption and secure boot are **not** enabled on the Cardputer. They are
left off so LabLink stays installable from M5Launcher, and no eFuses are burnt.
This means someone who has the device can read the flash and try every PIN
offline; the 10-try limit only applies on the device itself. An 8-12 digit PIN
does not survive that.

So treat every key stored on the device as revocable:

- Use dedicated keys for LabLink only, and remove them from `authorized_keys`
  (and rotate the bridge shared key) if the device is lost.
- Restrict each key with `from=` to the addresses the device connects from,
  and with `restrict`/`command=`/`permitopen=` as shown in SETUP.md.
- Log in to the server as a non-root account, never as root.

## Watchdog bridge and testing

WDCP1 uses per-boot/per-request challenges, HMAC-SHA256, distinct request and
response MAC domains, bounded authentication input/deadlines, a fixed server
destination, one SSH relay and a manual wake cooldown. The accept loop yields
100 ms between connections. These bounds are not a firewall or a guarantee
against denial of service. Keep management/OTA on a trusted network.

The watchdog shared key is part of its private ESPHome firmware. Physical flash
access can expose it and optional monitoring tokens; plain NVS provisioning
would not solve that. No irreversible eFuse changes are made. Never publish a
credential-bearing production binary. The handheld checks the end server's SSH
host key even when the bridge carries the connection.

The monitor and bridge run in separate tasks. Independent code review and
native sanitizer tests covered resource ownership, half-close handling,
cancellation, replay behaviour and bounded parser/protocol input. A private LAN
deployment also passed authenticated status/wake, invalid-key and replay tests,
SSH relay host-key verification, and monitor-cycle read-back. This does not test
vault power-loss recovery or every live-network failure path. The Cardputer UI,
PIN vault, wake and SSH were tested on a Cardputer ADV, and the experimental
away VPN over a phone hotspot (see VALIDATION.md); the jump route is not yet
tested on hardware. No public Internet exposure or CGNAT traversal is implied by
a successful test.
