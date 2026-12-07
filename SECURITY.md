# Security boundary

The handheld vault uses AES-256-GCM, a random salt/nonce and PBKDF2-SHA256 with
120,000 iterations. The unlock passphrase is not stored or hard-coded. Use a
strong passphrase: an extracted vault permits offline guessing, which device
lockout cannot prevent. Cardputer flash encryption/secure boot is not configured.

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
vault power-loss recovery, every live-network failure path, or the physical
Cardputer UI. Away routing remains unverified. No public Internet exposure or
CGNAT traversal is implied by a successful LAN test.
