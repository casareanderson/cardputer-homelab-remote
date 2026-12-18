<p align="center">
  <img src="docs/lablink-logo.png" alt="LabLink logo" width="160">
</p>

<h1 align="center">LabLink</h1>

<p align="center">
  <b>A pocket remote for your homelab.</b><br>
  Wake your server and open SSH from an M5Stack Cardputer ADV, at home or away,
  with logins your phone has to approve.
</p>

---

LabLink turns a Cardputer ADV into a small, encrypted homelab remote. It wakes a
server that sleeps to save power, waits until the server is up, and drops you
into a real SSH terminal. It works on your home Wi-Fi, a travel router or a
phone hotspot, and it is built so that a lost device gives the finder as little
as possible.

What changed in each release is in [CHANGELOG.md](CHANGELOG.md).

## Features

- **Wake, wait, SSH.** Wake-on-LAN through a restricted helper (or an optional
  ESP32-P4 watchdog), a "server is reachable" check, then a full SSH terminal
  with colours, scrollback and an alternate screen.
- **Encrypted vault.** All settings and keys are sealed with AES-256-GCM.
  Unlock with an 8-12 digit PIN; a one-time recovery code (shown as a QR code)
  opens it if the PIN is lost.
- **Phone-approved logins (optional).** With the passkey gate, the Cardputer
  holds no permanent SSH keys. You approve each session on your phone with a
  passkey, and it gets SSH certificates that end after at most 24 hours.
  See [Passkey gate](#passkey-gate-phone-approved-logins).
- **Host keys pinned.** Every SSH connection checks the server's SHA-256 host
  key fingerprint before logging in.
- **Home, travel router and hotspot.** Saved Wi-Fi profiles, a Wi-Fi scanner,
  a jump route through a helper, and a WireGuard VPN that starts by itself away
  from home once you add a profile.
- **Encrypted SD backups.** `K` writes `wake.vault` to the SD card; a wiped or
  replacement device restores from it with the recovery code.
- **Agent Chat.** One button opens the AI tools on your server (Ollama,
  Claude Code, OpenCode, Gemini, Codex, Grok and more) in the terminal, with
  no AI code or API keys on the device. See [Agent Chat](#agent-chat).
- **Plays well with M5Launcher.** Install it next to other firmware and return
  to Launcher from the settings.

## How the security fits together

| If someone has... | They get |
|---|---|
| The Cardputer, locked | Nothing usable: the vault needs the PIN, and 10 wrong PINs erase the PIN slot |
| The Cardputer and your PIN, passkey gate with **Phone required** | No SSH or wake without your phone and its passkey. They can see the saved Wi-Fi and VPN settings, so limit what the device's VPN peer can reach |
| The Cardputer and your PIN, no gate | The dedicated, restricted keys in the vault. Remove them from your servers if the device is lost |
| The SD card backup | Nothing without the recovery code |
| A copy of the flash chip | An offline PIN-guessing attempt. Flash encryption is off so M5Launcher keeps working; see [SECURITY.md](SECURITY.md) |

The full boundary and its limits are in [SECURITY.md](SECURITY.md).

## What you need

- An **M5Stack Cardputer ADV** and a FAT32 microSD card.
- A server to wake and log in to, with **SSH** and **Wake-on-LAN** enabled.
- A small always-on machine on the same network (a Raspberry Pi, NAS or
  similar) to run the wake helper, and optionally the passkey gate.
- For away-from-home use: a VPN home for **both** the Cardputer and your phone
  (WireGuard on your home router, a travel router with a VPN home, or an
  overlay such as NetBird). See [Away from home](#away-from-home).
- Optional: [M5Launcher](https://github.com/bmorcelli/Launcher), to keep
  LabLink alongside other firmware.

## Quick start

1. **Get the firmware** from the
   [Releases](https://github.com/casareanderson/cardputer-homelab-remote/releases)
   page and check it against `SHA256SUMS`.
2. **Set up your server and helper**: the wake helper, a dedicated restricted
   SSH key and your host fingerprints. Follow [SETUP.md](SETUP.md).
3. **Prepare the SD card**: copy `examples/wake.example.json` to `wake.json`,
   fill in your own values, and put it on the card with `wake_key.pem` (and
   optionally `terminal_key.pem`).
4. **Install** (see [Installing](#installing)).
5. **First start**:
   - LabLink shows a **recovery code** as a QR code. Scan it into your
     password manager **before anything else**, then type its last 4
     characters.
   - Choose an **8-12 digit PIN** and repeat it.
   - LabLink seals everything into the vault and deletes the plain files
     from the card.
6. **Press `K`** to write an encrypted backup to the SD card. Keep a copy on
   your computer, and check it with `tools/check_recovery_code.py` (see
   [Backups and recovery](#backups-and-recovery)).

## Installing

**With M5Launcher (recommended).**
1. Download **`LabLink.bin`** from the release and copy it to the SD card.
   Launcher names each app after its file. (`LabLink.bin` is byte-identical to
   `cardputer-app-preserves-vault.bin`; both are in `SHA256SUMS`.)
2. In Launcher, choose **SD**, then `LabLink.bin`, then install.
3. To update later, install the new `LabLink.bin` the same way, then delete the
   old LabLink entry in Launcher. Your settings and vault are kept: they live
   outside the app.

**Updating from 2026.12.11.2, .3 or .4: use the SD card, not Settings → Update.**
On these versions the on-device download can fail ("Download failed: read
Timeout" on a weak signal) or, worse, save a `LabLink.bin` that is a few bytes
short, which Launcher then installs as an app that won't start (your vault is
not affected). Install the new `LabLink.bin` from the SD card once, as above.
The fixed downloader comes in 2026.12.11.5.

**Getting back to Launcher.** Use **Settings → Display → Open Launcher**, then
press **Enter** during Launcher's countdown. Without it: unplug USB, switch off
and on, and press **Enter**. Launcher only opens after a real power-on or a
wake from deep sleep, and with USB connected, switching off is not a power-on.

**Never install `cardputer-factory-clears-vault.bin` from Launcher.** It is the
full image for a USB flash at offset `0x0`: it replaces everything, Launcher
included, and erases the vault. Before using it, press `K` for a backup and make
sure you have the recovery code.

## Using it

The main screen is an icon carousel: **Wake**, **Wake+SSH**, **SSH**,
**Agent Chat**, **Settings**, **Lock**. `,` and `/` move, **Enter** selects.

| Key | Action |
|---|---|
| `W` | Wake the server |
| `A` | Wake, then SSH |
| `S` | SSH |
| `C` | Agent Chat |
| `H` | Wi-Fi scan |
| `K` | Encrypted SD backup |
| `L` | Lock (restart; PIN needed) |
| `R` | Rotate the screen |

Settings holds Wi-Fi, SSH route, Connections, Display and Security. Most fields
can be edited on the device.

## Passkey gate: phone-approved logins

The passkey gate removes the permanent SSH keys from the Cardputer.

1. After the PIN, LabLink makes a fresh key that exists only in memory and asks
   your gate for access.
2. It shows a **QR code** and **4 words**. Scan the QR with your phone, check
   the words match, and approve with your **passkey**.
3. The gate returns SSH certificates for that key, valid for 1, 8 or 24 hours
   and limited to your own networks. Wake and SSH use them.
4. A lock or reboot wipes the key and certificates; a lost device is revoked on
   the gate.

LabLink checks the 4 words against its own key and refuses to continue if they
differ, and it checks the gate's TLS certificate and host name.

When a certificate login has worked once, two settings appear under
**Settings → Security**:
- **Phone required**: nothing but Wi-Fi settings is reachable until your phone
  approves, and stored keys are never used.
- **Remove old keys**: deletes the permanent SSH keys from the vault.

The gate itself is a separate service you run on your home network:
[LabLink Gate](https://github.com/casareanderson/lablink-gate-public) (Python,
MIT, runs in Docker behind Caddy). It is not part of this repository.
[docs/PASSKEY-GATE.md](docs/PASSKEY-GATE.md) describes what it must provide,
how to set up the Cardputer and what your servers need.

## Agent Chat

**Agent Chat** (or `C`) logs in to a dedicated account on your server whose
only command is a menu of the AI tools installed there:

```
AGENT CHAT
 1  Ollama (local)
 2  Claude Code
 3  OpenCode
 4  Grok CLI
 q  quit
```

Pick one and chat in the terminal. Each tool signs in the first time, usually
with a link and a code you open on your phone. No AI code or API key is on the
Cardputer, and the account can't open a shell. Keep it unprivileged: agents
such as Claude Code can run commands as that account. To show only some tools,
set `AGENT_CHAT_ONLY` (for example `"ollama"`). Setup:
[docs/AGENT-CHAT.md](docs/AGENT-CHAT.md).

## Away from home

Nothing in LabLink is published to the internet. Away from home, every device
that takes part comes in over a VPN, and the passkey gate keeps a LAN-only name.

| Device | How it gets home | What it may reach |
|---|---|---|
| Cardputer | Its own tunnel: the **Away VPN** (WireGuard), a travel router with a VPN home, or the **jump route** | The gate (port 8443), the wake helper and SSH |
| Phone that approves | Its own VPN app (WireGuard or an overlay such as NetBird) | The gate only (port 8443) |

- **The phone needs its own VPN.** It opens the approval page from the QR code,
  and the gate answers only on your network. Phones don't pass their VPN on to
  hotspot clients, so the Cardputer still needs its own tunnel, even on your
  phone's hotspot.
- **The gate's name stays private.** Resolve it to its LAN address only at home
  and over the VPN (a resolver rewrite, or the overlay's DNS for that one name).
  Don't add a public DNS record, and don't forward the gate's port.
- **Turn off Android Private DNS** (or any smart-DNS app that sets it) while
  approving away from home. It overrides the VPN's DNS and the gate's name won't
  resolve.
- **Keep the sign-in page reachable.** If the gate sends you to a sign-in portal
  on another name, the phone must reach that too, over the VPN or publicly.
- **The only open router ports** are the VPN's own: the WireGuard port, or the
  overlay's management and relay ports.

Setup, with a checklist: [SETUP.md](SETUP.md#away-from-home).

## Backups and recovery

- **`K`** writes `wake.vault` (and keeps the previous one as `wake.vault.bak`)
  to the SD card. It is encrypted, and only the **recovery code** opens it.
- **Restore**: on a blank or wiped Cardputer, put `wake.vault` on the card and
  start LabLink; it asks for the recovery code, then a new PIN.
- **Check a backup on your computer** before you need it. The code is read at a
  hidden prompt and never printed or stored:
  ```sh
  python -m pip install cryptography
  python tools/check_recovery_code.py /path/to/wake.vault
  ```
- **New recovery code** (Settings → Security): older backups stop opening, so
  press `K` straight after.
- **Lost both the PIN and the recovery code?** The vault can't be opened; there
  is no back door. Set the device up again from your files.

## Troubleshooting

| Problem | Fix |
|---|---|
| Can't get back to Launcher | Settings → Display → Open Launcher, or unplug USB, power off and on, press Enter |
| Asks for a recovery code after installing | The vault was erased (usually the factory image). Restore from `wake.vault` with the recovery code |
| "Use 8-12 digits" | PINs are digits only, 8 to 12 long |
| "Host key mismatch" | The server's host key changed. Check it through a trusted channel before updating the fingerprint |
| "Words differ: not trusted" | The gate's reply didn't match the device's key. Don't approve; check you're talking to your own gate |
| "Gate unreachable" or "Gate TLS check failed" | Check the gate's address, port and certificate; away from home, check the VPN allows the gate |
| "First wake or SSH with the pass" | Phone required and Remove old keys unlock after one successful certificate login |
| "Away VPN not ready yet" | Wait for the clock sync and tunnel; `L` restarts to retry |
| Phone can't open the approval page away from home | Turn the phone's VPN on and Android Private DNS off; see [SETUP.md](SETUP.md#away-from-home) |
| "Agent Chat needs a key or passkey" | Approve a pass on your phone first (or keep a terminal key in the vault) |
| Agent Chat login refused | Check the server lets the account in: its principal or key, and `AllowUsers` if your sshd uses it. See [docs/AGENT-CHAT.md](docs/AGENT-CHAT.md) |
| Settings → Update fails, or the updated app won't start | Known problem on 2026.12.11.2 to .4. Install `LabLink.bin` from the SD card with Launcher (see [Installing](#installing)) |
| Launcher lists the app under another name | Launcher names apps after the file: install `LabLink.bin` and delete the old entry |

## Build from source

Use Python 3.13, PlatformIO 6.2.0+ and the versions pinned in `platformio.ini`.

```sh
python -m pip install -r requirements-build.lock
python -m unittest discover -s tools -p 'test_*.py'
pio run -e cardputer_wake        # release image
```

Uploads use `upload_speed = 115200` and `--no-stub`; faster settings drop the
Cardputer ADV's built-in USB link.

Native tests need a C++ compiler and the mbedTLS headers:

```sh
g++ -std=c++14 -g -fsanitize=address,undefined tools/test_terminal.cpp -o /tmp/test-terminal && /tmp/test-terminal
g++ -std=c++14 -g -fsanitize=address,undefined tools/test_bridge_protocol.cpp -lmbedcrypto -o /tmp/test-bridge && /tmp/test-bridge
```

Release binaries are built from a clean checkout with the pinned toolchain (CI
runs the same build on every push) and published with SHA-256 checksums and
relinking materials (for LGPL compliance). The versions used for each release
are in [VALIDATION.md](VALIDATION.md).

## Project status

Tested on a Cardputer ADV: PIN unlock and recovery, Wi-Fi, wake through the
helper, key-based SSH, the away VPN over a phone hotspot, M5Launcher install
and Open Launcher, the passkey gate (approval, certificate logins, Phone
required, Remove old keys) and Agent Chat with Ollama. The jump route has not
been tested on hardware.
Test evidence is in [VALIDATION.md](VALIDATION.md).

The optional ESP32-P4 watchdog was deployed on one private installation; its
code is parameterised for other networks. Example addresses use documentation
ranges (192.0.2.x, RFC 5737) and must be replaced.

## Documentation

| | |
|---|---|
| [SETUP.md](SETUP.md) | Helper, keys, first boot, routes, away from home, updates |
| [docs/PASSKEY-GATE.md](docs/PASSKEY-GATE.md) | Phone-approved logins with the passkey gate |
| [docs/AGENT-CHAT.md](docs/AGENT-CHAT.md) | AI command-line tools from the Cardputer |
| [SECURITY.md](SECURITY.md) | Security boundary and its limits |
| [VALIDATION.md](VALIDATION.md) | What was tested, and how |
| [CHANGELOG.md](CHANGELOG.md) | Changes in each release |
| [THIRD_PARTY.md](THIRD_PARTY.md) | Third-party licences and relinking materials |

## Licence

MIT, see [LICENSE](LICENSE). Third-party components keep their own licences;
see [THIRD_PARTY.md](THIRD_PARTY.md). This project was called Cardputer Homelab
Remote; the firmware is now **LabLink**.
