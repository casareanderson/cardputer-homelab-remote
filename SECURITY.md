# Security boundary

The handheld vault (LabLink 2026.12.09) encrypts the configuration and keys with
a random 256-bit data key (AES-256-GCM, fresh nonce on every write). The data
key is stored twice, each copy wrapped with AES-GCM: once under a key derived
from an 8-12 digit PIN (PBKDF2-SHA256) and once under a key derived from a
160-bit recovery code that is shown once as a QR code. Neither the PIN
nor the recovery code is stored or hard-coded. After 10 wrong PINs the PIN slot
is erased and only the recovery code opens the vault; the attempt counter is
written before each try, so cutting power does not reset it.

With the passkey gate, the recovery code can instead be derived from the gate's
WebAuthn PRF output (the first 20 of its 32 bytes), so a wiped device can be
restored through the gate without the code being typed. The secret stays
160 bits and is still only reproducible by the phone's passkey.

## Passkey gate (optional, LabLink 2026.12.10.1)

With a gate configured (`docs/PASSKEY-GATE.md`), SSH access no longer depends on
keys stored on the device:

- **RAM-only key and certificates.** After the PIN, LabLink makes a fresh
  Ed25519 key pair in RAM and asks the gate for OpenSSH certificates. The key,
  the certificates and the one-time poll secret are never written to flash or
  SD; a lock or "Passkey access" (ending it early) wipes them.
  Certificates expire on their own after 1, 8 or 24 hours, and the gate's
  revocation list stops them sooner.
- **Phone approval with a 4-word check.** Every certificate needs the owner's
  passkey on the phone. The device computes four BIP-39 words from its own key
  (SHA-256 of the key blob) and refuses to continue if the gate's words differ,
  so a swapped key or a different gate can't be approved by mistake.
- **TLS to the gate** is checked against ISRG Root X1 (X2 as a spare) and the
  gate's host name. The leaf certificate is not pinned, so renewals keep
  working; an optional fixed IPv4 address avoids DNS over the VPN without
  skipping the host-name check. An expired certificate is refused; until the clock
  is set, or if it is set back, the build date is used instead.
- **Away VPN routing:** only traffic to addresses outside the current Wi-Fi goes
  through the tunnel, so LabLink won't start it on a network that uses the same
  addresses as home.
- **Auto-lock** also covers SSH sessions: 30 minutes without a key press, unless
  auto-lock is off.
- **Phone required** (Settings > Security): after the PIN, only Wi-Fi settings
  are reachable until the phone approves, and stored keys are never used. If the
  gate can't be reached, access stays blocked.
- **Files on the SD card** (SSH keys, VPN profile, `gate.json`) are imported only
  after a Y on the device. With Phone required on, the phone must have approved
  first, or the vault must have been opened with the recovery code.
- **Locking** overwrites keys and free memory before restarting. Small remnants
  in memory still in use at that moment can't be ruled out.
- **Remove old keys** (Settings > Security) deletes the permanent SSH keys from
  the vault. Both settings unlock only after one certificate login has worked.
- **Limit:** the Wi-Fi passwords and the VPN key must be readable before the
  phone can be asked, so they stay protected by the PIN only, with the physical
  access limit below. Restrict what the device's VPN peer can reach on your
  router to the gate and SSH.
- **The gate's CA keys** sign every certificate. They belong on the gate only,
  with an encrypted offline backup. If the gate is down, the device can't log
  in: keep another way into your servers.

## Honest limit: physical access

Flash encryption and secure boot are **not** enabled on the Cardputer. They are
left off so LabLink stays installable from M5Launcher, and no eFuses are burnt.
This means someone who has the device can read the flash and try every PIN
offline; the 10-try limit only applies on the device itself. An 8-12 digit PIN
does not survive that.

Use a random 12-digit PIN. When you move from a shorter one, use **Change PIN**
first and **New recovery code** second, in that order. Flash can keep traces of
replaced data, such as the old PIN's key slot, until it is reused: the new code
changes the encryption key, so the old slot no longer opens the current vault.
Deleted SSH keys can linger the same way, so also take their public keys out of
`authorized_keys` on your servers.

So treat every key stored on the device as revocable (with the passkey gate
and "Remove old keys", there are no SSH keys on the device to steal):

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
PIN vault, wake and SSH were tested on a Cardputer ADV, and the
away VPN (as a separate test build) over a phone hotspot (see VALIDATION.md); the jump route is not yet
tested on hardware. No public Internet exposure or CGNAT traversal is implied by
a successful test.
