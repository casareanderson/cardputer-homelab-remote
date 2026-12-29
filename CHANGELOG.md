# Changelog

## Unreleased

- **Restore a wiped device with your phone's passkey.** With the passkey gate,
  Settings → Security → **Passkey recovery** derives the recovery code from the
  gate's WebAuthn PRF output (the first 20 of its 32 bytes). On a wiped device
  with `wake.vault` and `gate.json` on the SD card, **Fn+P** on the
  recovery-code screen asks the gate for the PRF secret and opens the backup, so
  the recovery code never has to be typed. The device must be online and able to
  reach the gate; the typed recovery code still works everywhere.

## LabLink 2026.12.18.3

The fix is not tested on a Cardputer yet.

- **Wake, SSH and Monitors cope better with weak Wi-Fi.** LabLink now keeps the
  Wi-Fi radio awake while it talks to your machines and tries a failed connection
  once more. If the signal is the problem, it says "Weak Wi-Fi" instead of
  "check route". An open SSH session uses a little more battery.

## LabLink 2026.12.18.2

- **Wake** on the main screen is now **Machines**, since it also reboots machines
  and shows their updates. `W` still wakes your server.
- New **Monitors** screen (`M`): what Uptime Kuma says is up or down, and the
  recent alerts. It refreshes every minute while open and beeps when something
  new goes down. Open a check to reboot or wake the box it runs on, if your
  helper allows that box. Optional; see [SETUP.md](SETUP.md#uptime-kuma-monitors).

## LabLink 2026.12.18

The security fixes are not tested on a Cardputer yet.

### Security
A code review found these. Update if you use **Phone required**.
- **Phone required could be bypassed** by someone with the device and its PIN: a
  `gate.json` on the SD card replaced the real gate. SD files now need a Y on the
  device and, with Phone required on, a phone approval first (or an unlock with
  the recovery code). Certificates must also be issued for this device's key.
- The phone lock can't stop someone with the PIN from installing other firmware
  and reading stored keys: use **Remove old keys** as well.
- Wi-Fi menu shortcuts no longer wake the server or open the SSH login while the
  phone lock is on, and an unreachable gate no longer counts as a yes.
- Turning Phone required off needs a certificate login first, like turning it on.
- **New recovery code** now changes the encryption key as well, after asking for
  the PIN, and replaces the SD card's backup. Nothing changes until you have typed
  back the end of the new code. Backups made earlier still open with
  the old code: delete them.
- Locking now wipes keys and free memory before it restarts.
- Keys you type, Wi-Fi passwords included, are no longer echoed over USB.
- Auto-lock now works during SSH too, after 30 minutes without a key press.
- The gate's certificate end date is checked.
- After **Change PIN**, LabLink tells you to make a **New recovery code**. Traces
  of the old PIN's key slot can stay in flash, and only a new code changes the
  encryption key they would open.
- The away VPN won't start on a Wi-Fi that uses the same addresses as home, where
  traffic could go to the wrong machine. LabLink tells you to use another network.

### Passkey gate on weak Wi-Fi
- Wi-Fi power saving is off while LabLink talks to the gate.
- If the first connection drops or times out before the approval request is
  sent, LabLink tries once more.
- A timeout now says "Weak Wi-Fi: move closer, try again" or "Gate timed out;
  try again". "Gate TLS check failed" is kept for real TLS and certificate
  errors, which are never retried. The certificate is still checked every time.

### Wi-Fi menu
- The network you're on comes first, with signal bars, then **Join a network**
  and your other saved networks marked Home, Travel or Hotspot.
- Log, details, Reconnect and Home only moved to **Advanced**.
- The scan list shows signal bars and "saved" or "joined" instead of dBm and `*`.
- Saving a new away network now warns when it would replace the saved hotspot.

## LabLink 2026.12.17

### Away VPN in the normal release
- The WireGuard away VPN is now part of `LabLink.bin`, so **Settings → Update**
  installs it and later updates keep it. The separate `cardputer_wake_wg` build
  is gone.
- It does nothing until a VPN profile (`/backup_wg.json`) is imported from the
  SD card. See [SETUP.md](SETUP.md#away-vpn).
- The VPN library's random generator is seeded before its first use.
- On a phone hotspot with no VPN profile, the Log screen says to set up the
  Away VPN.
- Not tested on a Cardputer yet. An earlier separate build connected over a
  phone hotspot on 10 December.

### Log
- **Log** is now only under **Settings → Wi-Fi**. It is gone from the main
  Settings list, and the `G` shortcut is gone from the "Phone approval needed"
  screen, where it didn't fit: press `W` for Wi-Fi, then open Log.

### Installing
- **On 2026.12.11.5 or later:** Settings → Update.
- **On 2026.12.11.4 or earlier:** install `LabLink.bin` from the SD card with
  Launcher.

## LabLink 2026.12.14.1

### Log screen
- **Settings → Log** (also **Wi-Fi → Log**, and **G** on the "Phone approval
  needed" screen) shows what the device has been doing, without a laptop.
  The top lines show the network type (home, travel router or hotspot), the
  Away VPN state (or that this build has none), and the gate address; under
  them are the last 40 log lines (Wi-Fi, VPN, gate, updates, SSH) with the
  time since boot. `;` older, `.` newer, `C` clears.
- On a phone hotspot with the standard build it says so plainly: the hotspot
  has no route home, so use the travel router (or the Away VPN build).
- The log lives in RAM only and clears on restart. Keystrokes are never
  written to it.

### Installing
- **On 2026.12.11.5 or later:** Settings → Update.
- **On 2026.12.11.4 or earlier:** install `LabLink.bin` from the SD card with
  Launcher.

## LabLink 2026.12.14

### Wi-Fi
- **Settings → Wi-Fi → + Add travel router** scans for nearby networks and
  lets you pick the router from the list (with "type network name" still at
  the bottom), like "+ Add phone hotspot". It used to go straight to typing
  the name, and "Scan & join" could only save a network as Home or as the
  phone hotspot, never as the travel router.

### Installing
- **On 2026.12.11.5:** Settings → Update.
- **On 2026.12.11.4 or earlier:** install `LabLink.bin` from the SD card with
  Launcher (their on-device updater can save a short file).

## LabLink 2026.12.11.5

### Updates on a weak signal
- **Settings → Update** no longer gives up on the first dropped connection.
  Tested on a Cardputer at −83 to −86 dBm: the signal dropped out for
  seconds at a time, and the check failed with "read Timeout" or
  "connection refused" although GitHub was fine.
- The check from GitHub tries 4 times, waiting for Wi-Fi to reconnect and
  backing off (2, 4, 8 s) between tries.
- A download waits up to 20 s of silence (was 10 s) and keeps trying while
  tries make progress; 5 empty tries in a row (was 3), each after Wi-Fi is
  back, end the job.
- A download that stops keeps its part file on the SD card, tied to the
  signed release by tag and hash. Selecting the update again carries on
  from there instead of starting from 0 KB.
- The finished file is hashed as it reads back from the SD card, so a
  resumed download, or one where an SD write failed part way, is still
  checked in full before it is kept.
- When the signal is the likely cause, messages say so ("weak Wi-Fi
  -85 dBm, move closer" or "Wi-Fi dropped").

### Downloads that are saved whole
- On 2026.12.11.2 to .4, a download could be saved a few bytes short (up to
  127) while reporting success. Shutting down the HTTPS client closed a file
  descriptor it did not own: the update file, still open. Its last buffered
  bytes were then lost on close without an error. The hash was checked on
  the bytes as they arrived, so the short file passed and Launcher installed
  an app that would not start.
- The update file is now written in 4 KB blocks and opened only while a
  block is written, never across the network code; the last block is
  written after the HTTPS client is gone. Every write, fsync and close is
  checked.
- The size on the card, not the byte count, decides what to ask for next.

### Installing
- **On 2026.12.11.4 or earlier:** install `LabLink.bin` from the SD card with
  Launcher once. Don't use Settings → Update on these versions: it can save a
  short file. From 2026.12.11.5 on, Settings → Update is safe.

## LabLink 2026.12.11.4

### Updates from a home copy
- **Settings → Update** checks a home copy of the latest release first: a
  small mirror next to the passkey gate keeps the signed files and serves them
  at `https://<gate>/updates/` (see `tools/update-mirror`). At home the
  1.6 MB download comes over the LAN instead of from GitHub.
- The home copy is only a faster source, not a trusted one: the same
  signature, version and SHA-256 checks apply, and the mirror checks them
  too before it publishes a release. It holds no keys.
- GitHub stays the fallback. It is used when the home copy is unreachable,
  when it has nothing newer (it syncs every 30 minutes), and when a download
  from it fails: the download carries on from GitHub at the same byte.
- The update messages say which source was used ("home copy" or "GitHub").
- Devices without a passkey gate set up use GitHub as before.

## LabLink 2026.12.11.3

### Updates that finish
- **Settings → Update** finishes the 1.6 MB download. Wi-Fi power saving
  (the Arduino default) dropped incoming packets on long transfers: GitHub
  kept resending the same packet with growing gaps until the download
  stalled. The radio now stays awake while an update check or download runs,
  then power saving comes back on.
- A download that still drops resumes from where it stopped (HTTP Range), for
  as long as each attempt gets somewhere (3 empty attempts in a row end it).
  One SHA-256 runs over the whole file, so nothing installs unless size and
  hash match the signed manifest.
- Reads the download in blocks rather than one byte at a time.
- If it still fails, the message says how far it got and whether the
  connection closed or stalled.
### Machines → Updates
- **Refresh** no longer says "Status unreadable": the reply parser read one
  field too many, so any one-word machine name (Infisical, Docker, Hermes...)
  failed the whole list, and two-word names lost their first word.

### Installing
- **Installing this release:** devices on 2026.12.11.2 or earlier have the old
  downloader, so copy `LabLink.bin` to the SD card and install it from
  Launcher once. Updates after this one download on the device.

## LabLink 2026.12.11.2

### Signed updates
- **Settings → Update** checks the latest GitHub release, verifies its
  `lablink-update.json` against the ECDSA P-256 key built into the firmware
  (`src/wake/update_key.h`), and accepts only a newer version. It then
  downloads `LabLink.bin` to the SD card, checking size and SHA-256 against the
  signed manifest; the old file moves to `/bkp`. Install it from Launcher.
- LabLink never writes its own flash: under Launcher the next update slot is
  Launcher itself.
- `tools/sign_update.sh` makes the signing key (`--init`, passphrase-protected,
  kept off GitHub and CI) and signs a release. Forks: run `--init` and use
  your own key; an empty `update_key.h` switches updates off.

### Machines and updates
- The **Wake** tile opens **Machines**: every machine the wake helper may wake
  and every Proxmox guest it may reboot (Y to confirm; ENTER alone never
  reboots). **W** still wakes the default machine in one press.
- **Updates** shows, per host and guest, pending and security updates,
  whether a reboot is needed and the days since the last update.
- Both need a wake helper that understands `list`, `status`, `wake <name>`
  and `reboot <name>` besides `wake-homelab`. The device sends only names;
  addresses, guest IDs and tokens stay on the helper host. Lists live in RAM
  only.

## LabLink 2026.12.10.1

### Passkey gate (optional)
- **Phone-approved SSH.** With a LabLink Gate on your home network, the
  Cardputer no longer needs permanent SSH keys. After the PIN it makes a fresh
  Ed25519 key in RAM, shows a QR code and **4 words**, and you approve on your
  phone with a passkey. The gate returns OpenSSH certificates for that key
  (terminal and wake), valid for 1, 8 or 24 hours. A reboot or lock wipes them.
  See `docs/PASSKEY-GATE.md` and `examples/gate.example.json`.
- **4-word check.** The device computes the words from its own key (SHA-256,
  BIP-39 word list) and refuses to continue if the gate's words differ.
- **TLS** is checked against ISRG Root X1/X2 and the gate's host name; the leaf
  certificate is not pinned, so renewals keep working. An optional fixed IPv4
  `address` avoids needing DNS over the VPN.
- **Phone required** (Settings → Security): after the PIN, only Wi-Fi settings
  are reachable until the phone approves, and stored keys are never used.
- **Remove old keys** (Settings → Security): deletes the permanent SSH keys from
  the vault. Both settings unlock only after one login with a certificate has
  worked, so you can't lock yourself out by turning them on too early.
- Logins try the certificate first, then a stored key while your servers still
  accept it, so you can switch over one server at a time.

### Agent Chat
- **Agent Chat** on the main menu (`C`) opens SSH to a dedicated account whose
  only command is a menu of the AI command-line tools installed there: Ollama
  (with a model list), Claude Code, OpenCode, Gemini CLI, Codex CLI, Grok CLI,
  GitHub Copilot CLI, Aider and others. No AI code or API key is on the
  device. Server setup and the menu script: `docs/AGENT-CHAT.md`,
  `examples/agent-chat.sh`. New setting: Connections → Agent user.
- `AGENT_CHAT_ONLY` in the account's `.agent-chat.env` lists only the tools you
  name (for example `AGENT_CHAT_ONLY="ollama"`), even if others are installed.

### Launcher
- **Open Launcher** (Settings → Display). M5Launcher's boot loader opens
  Launcher only after a real power-on or a wake from deep sleep, so this item
  sleeps for a moment and wakes into Launcher. Press Enter during the countdown.
  Without it: unplug USB, switch off and on, press Enter. (With USB connected,
  switching off is not a power-on.)
- Launcher names each app after its file, and installing from SD always adds a
  new app. Install the app image as `LabLink.bin`, then delete the old entry.
  Settings and the vault are kept: they live outside the app.

### Tools
- `tools/check_recovery_code.py`: check which recovery code opens an SD backup
  (`wake.vault`) on a computer. The code is read at a hidden prompt and never
  printed or stored; only "opens" / "does not open" is shown.

## LabLink 2026.12.10

A cleaner look, in the style of the LabLink logo.

- **Black and white.** White on black, grey for hints and secondary text.
  Colour now carries meaning only: green when something worked (saved,
  connected, reachable), red when it didn't (failed, invalid, offline).
- **Bold monospace** for titles, menu rows, the carousel and PIN entry, like
  the logo's wordmark; the small built-in font for detail.
- **Inverted selection.** The chosen row is a white bar with black text, on
  every list. Confirmations ("ENTER=yes") show as an inverted footer.
- **Header** shows the Wi-Fi name with a green/red dot and a small padlock
  when storage is encrypted.
- **Boot logo** redrawn in black and white.
- **Wi-Fi network list now scrolls**; long lists used to run off the screen.
- **Packaging fix.** Earlier notes called the full image the Launcher image;
  installing it over Launcher replaced Launcher and could wipe settings.
  Install from Launcher with `cardputer-app-preserves-vault.bin`.
- **Away VPN status** in the footer: "Away VPN connected" once the WireGuard
  handshake completes, "Away VPN up; waiting for server" until then.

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
- **Two images.** `cardputer-app-preserves-vault.bin` is the app only: install it from
  M5Launcher, which keeps Launcher and your settings. `cardputer-factory-clears-vault.bin`
  is the full image for a USB flash at offset 0x0; it replaces everything on the
  device, Launcher included, and can erase saved settings. Make an encrypted
  SD backup (**K**) and keep your recovery code before using it.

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
