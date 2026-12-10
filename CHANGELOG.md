# Changelog

## LabLink 2026.12.09

The Cardputer firmware is now called **LabLink** and has been tested on a
Cardputer ADV: PIN unlock, Wi-Fi join, wake through the helper, and key-based
SSH to the server.

### Unlock: PIN and recovery code instead of a passphrase
- An 8-12 digit PIN unlocks a random 256-bit data key (AES-256-GCM).
- A 160-bit recovery code is shown once as a QR code. Scan it with your phone
  and store it in a password manager. It opens the vault if the PIN is lost.
- 10 wrong PINs erase the PIN slot; the recovery code still works.
- Change the PIN, issue a new recovery code and set auto-lock (5/10/30 min)
  from Settings > Security. **K** writes an encrypted backup to SD.
- Existing passphrase vaults are converted on first unlock.
- Limit: without flash encryption, someone who copies the flash can try every
  PIN offline. Treat the stored keys as replaceable and revoke them if the
  device is lost (see SECURITY.md).

### Menu
- Icon carousel: Wake, Wake+SSH, SSH, Settings, Lock. `,` / `/` move, ENTER
  selects. Shortcuts: **W** wake, **A** wake then SSH, **S** SSH (was **T**),
  **H** Wi-Fi scan, **R** rotate, **L** lock, **K** backup.
- Settings: Wi-Fi, SSH route, Connections, Display, Security, About. Most
  config fields can be edited on the device.
- `server_name` and `helper_name` set the names shown on screen.

### Wi-Fi
- New picker: non-blocking scan, joins a specific access point, skips access
  points that reject the password, remembers the working one (1-4 s joins).
- Settings > Wi-Fi lists saved networks; each has its own page: Connect now
  (or Turn off), Auto-join on/off, Password, Forget.
- Scan & join works like a phone: ENTER joins the exact access point in the
  list straight away (no second scan, so a phone hotspot that stops
  advertising can still be joined). New networks ask "Home network? Y/N":
  No means away, so the away VPN can start.
- Failed joins say why on screen ("wrong password?", "not found"). The
  password is shown while typing.
- Fixed: after unlocking, the radio could be left stopped, so scans failed;
  a background scan could hang forever (now abandoned after 15 s).

### SSH
- Key login to the server (`terminal_private_key`), with a password fallback.
- Jump route: if the server can't be reached directly, LabLink can SSH to the
  helper as a restricted `jump_user` and open a forwarded channel to the
  server. The server's host key is still checked, so the helper only relays
  encrypted traffic. `terminal_route`: `auto`, `direct` or `jump`.
- Keys must be **Ed25519 in OpenSSH format**: this libssh build can't read PEM
  `EC PRIVATE KEY` files.

### Build and flash
- Upload uses `upload_speed = 115200` and `--no-stub`; faster settings dropped
  the Cardputer ADV's built-in USB link.
- For M5Launcher, install the merged image (`*-launcher.bin`, offset 0x0)
  from SD. Make an SD backup (**K**) and keep the recovery code first: a full
  flash may erase the vault.

### Away VPN (experimental: `cardputer_wake_wg`)
- Direct WireGuard to a home router, started automatically on non-home
  Wi-Fi (for example a phone hotspot). Tested on hardware: the tunnel comes
  up and SSH reaches the server through it. The status line shows whether
  the server has answered ("Away VPN connected").
- Import the profile once from SD as `/backup_wg.json` (`address`,
  `private_key`, `public_key`, `endpoint`, `port`); it is sealed into the
  vault and deleted from the card.
- Servers see the device's VPN address, so allow it in sshd `AllowUsers`
  and key `from=` lists.
- The boot loop seen in an earlier build did not recur; it stays a separate
  build until more testing is done.
