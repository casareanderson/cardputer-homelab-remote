# Passkey gate: phone-approved SSH for LabLink

LabLink can work without permanent SSH keys. A small service on your home
network (the *gate*) signs short-lived OpenSSH certificates, and you approve
each one on your phone with a passkey. A lost Cardputer stops working when its
certificates end (at most 24 hours), or at once when it is switched off.

A ready-made gate is [LabLink Gate](https://github.com/casareanderson/lablink-gate-public)
(setup in its `docs/DEPLOY.md`, the device API in its `docs/GATE-API.md`). Any
service that provides the API below works too.

## How it works
1. After the PIN, the Cardputer makes a fresh Ed25519 key pair in RAM.
2. It sends the public key to the gate (`POST /v1/requests`) and gets back a
   request ID, a one-time poll secret, an approval link and **4 words**.
3. It works out the 4 words from its own key and stops if they differ from
   the gate's. The words are the first 44 bits of SHA-256 over the key blob,
   as four BIP-39 English words.
4. It shows the approval link as a QR code and the words in large text.
5. You scan the QR, sign in, check the words match, and approve with your
   passkey. You choose 1, 8 or 24 hours.
6. The Cardputer polls the gate and receives two certificates: `terminal`
   (shell and port forwarding) and `wake` (a forced wake command only). Both
   are limited to the source addresses you set on the gate.
7. Wake and SSH log in with key + certificate. Lock or reboot wipes both.

## Restore with your passkey

The gate can also reproduce the vault's recovery secret from your passkey, so a
wiped Cardputer can be restored without typing the recovery code. This uses the
WebAuthn PRF extension: the gate makes one WebAuthn call of its own (register a
passkey at its `/setup`), and the passkey's PRF output is the recovery secret.

- The device derives the 32-character recovery code from the first 20 bytes of
  the 32-byte PRF output, so the code you type and the passkey restore path open
  the same vault.
- **Enrol**: Settings → Security → **Passkey recovery** asks for your PIN, then
  the gate's PRF; the recovery code it shows is derived from your passkey.
- **Restore**: on a wiped device with `wake.vault` on the SD card, put
  `gate.json` on the card too, join a network, and press **Fn+P** on the
  recovery-code screen. The gate runs the PRF ceremony on your phone, and the
  returned secret opens the backup.

Keep the gate reachable when you restore: a wiped device has no gate address or
Wi-Fi of its own, so it needs `/gate.json` and a joined network on the card
first. The typed recovery code still works everywhere.

## What you need
- A gate service on your LAN (HTTPS with a public CA certificate, for example
  Let's Encrypt by DNS-01, not exposed to the internet). The API LabLink uses
  is `POST /v1/requests` and `GET /v1/requests/<id>`; the reply formats are in
  the gate's own documentation.
- Your SSH servers trusting the gate's CA keys (`TrustedUserCAKeys`,
  `AuthorizedPrincipalsFile`, `RevokedKeys`).
- A passkey on your phone, and ideally a second one (a hardware security key)
  as a backup.

## Setting up the Cardputer
1. Copy `examples/gate.example.json` to the SD card as `/gate.json` and fill in
   your gate's host name, port, optional fixed IPv4 `address`, and a
   `device_id` (letters, digits, `_` and `-`, up to 32).
2. Unlock LabLink with your PIN. It seals `gate.json` into the encrypted vault
   and deletes it from the card ("Passkey gate imported").
3. Approve the request on your phone. Settings → Security → **Passkey access**
   shows the time left; selecting it ends access early or asks again.
4. Log in once (wake or SSH). Then you can turn on **Phone required** and use
   **Remove old keys**.

## Security notes
- The PIN still protects the vault. The Wi-Fi passwords and the VPN key must
  be readable before the phone can be asked, so they stay PIN-protected; limit
  what the Cardputer's VPN peer can reach on your router (only the gate and
  SSH).
- The gate CA key signs every certificate: keep it on the gate only, with an
  encrypted offline backup.
- Revoke a lost device on the gate; servers that fetch the gate's KRL refuse
  its certificates.
- If the gate is down, the Cardputer can't log in. Keep another way into your
  servers.
