# Setup and recovery

## Configure your routes

Use a numeric home SSH address and a trusted SHA256 host-key fingerprint. At
home, use the LAN addresses in your private config. Away, your router/hotspot
must provide an existing route to the configured endpoint: for example a VPN on
your travel router. WireGuard needs a reachable endpoint or an outbound overlay;
it does not bypass CGNAT by itself. No public router rule is configured here.

The retained backup helper is `tools/wake_helper.py`. This vault format requires
a helper host, username, trusted pin and dedicated SSH key at provisioning time,
including when the watchdog is the primary route. Configure a real backup helper
rather than inventing a host pin. At runtime the watchdog does not need that
helper to be online.

Install the helper script and `examples/helper-command.sh` in root-owned paths
matching the wrapper. Copy `examples/helper.env.example` to
`/etc/cardputer-wake.env`, replace its documentation addresses/MAC and make it
root-owned and readable by the dedicated helper account. Give that account a
valid shell but disable password/keyboard-interactive SSH login. Restrict its
dedicated public key in `authorized_keys` with:

```
restrict,command="/usr/local/bin/cardputer-wake-command" ssh-ed25519 YOUR-DEDICATED-PUBLIC-KEY
```

The root-owned wrapper sets fixed target values and invokes `--manual`. It
accepts only `SSH_ORIGINAL_COMMAND=wake-homelab`; forwarding and PTY are disabled
by `restrict`. The separate interactive server SSH login still checks the actual
server pin. Do not give the handheld an unrestricted administrator SSH key.

## Prepare the watchdog

Copy `watchdog/site_config.example.h` to private `watchdog/site_config.h` and
set your fixed destination, router, broadcast address, monitoring targets,
wake indexes and MACs. There must be one MAC per index. Automatic monitoring
can wake a stopped target after three failed checks; configure indexes with
that behaviour in mind. Copy `secrets.yaml.example` to `secrets.yaml`, choose a
unique OTA password, and set optional monitoring URLs only if you use them.

The ESPHome YAML retains the Waveshare P4 production-silicon and IP101 pin
configuration. It disables the admin web server. Build and verify the exact
ESPHome/ESP-IDF versions recorded in `VALIDATION.md` before deploying to hardware.
Do not flash an SDK compile-check application as watchdog firmware.

## Keys

Use **Ed25519 keys in OpenSSH format**. This libssh build can't read PEM
`EC PRIVATE KEY` files, and earlier instructions here that made RSA PEM keys
(`-m PEM`) are replaced. Make each dedicated key with:

```sh
ssh-keygen -t ed25519 -N '' -C lablink-wake -f wake_key.pem          # helper (wake) key
ssh-keygen -t ed25519 -N '' -C lablink-terminal -f terminal_key.pem  # server SSH key (optional)
```

The file names are just names: the content is OpenSSH format. Install each
`.pub` key with the restrictions in this file. Without `terminal_key.pem` the
SSH screen falls back to a password.

## Provision the handheld (first boot)

Copy `examples/wake.example.json` to private `wake.json`. Replace every address,
SSID, password, username and pin. Obtain host fingerprints through a trusted
channel.

```sh
python tools/prepare_watchdog_bridge.py wake.json --watchdog-dir watchdog --host YOUR-LAN-BRIDGE --away-host YOUR-ROUTED-BRIDGE
```

That command creates a random shared key privately and refuses a mismatch
with an existing key. Then copy `wake.json`, `wake_key.pem` and (optionally)
`terminal_key.pem` to a FAT32 SD card and start the Cardputer:

1. LabLink reads the files and creates the encrypted vault.
2. It shows a **recovery code as a QR code** once. Scan it with your phone and
   keep it in a password manager. It opens the vault if the PIN is lost. To
   confirm you have it, type the code's **last 4 characters** and press Enter;
   LabLink continues only if they match.
3. Choose a **PIN of 8-12 digits** and type it again. The PIN is needed at
   every boot.
4. The plaintext `wake.json` and key files are deleted from the card once the
   vault is saved. Check the card yourself afterwards.

Keys can also be added later: with the vault unlocked, put `/wake_key.pem` or
`/terminal_key.pem` on the SD card. LabLink imports the key into the vault and
deletes the file from the card.

10 wrong PINs erase the PIN slot; the recovery code still works. Change the
PIN, issue a new recovery code and set auto-lock (5/10/30 min) from
Settings > Security. `K` writes an encrypted backup (`wake.vault`) to the SD
card. If you lose both the PIN and the recovery code, the only way back is to
wipe and provision again.

Existing passphrase vaults keep working: a `wake.vault` made with
`tools/seal_config.py` is imported once with its passphrase and converted to a
PIN vault (new recovery code, new PIN).

### Optional config fields

| Field | Values | Default | Meaning |
|---|---|---|---|
| `server_name` | text | `Server` | Name shown on screen for the machine you wake and SSH into. |
| `helper_name` | text | `Helper` | Name shown on screen for the always-on helper. |
| `terminal_route` | `auto`, `direct`, `jump` | `auto` | How SSH reaches the server: `direct`, through the helper (`jump`), or direct first with the jump as fallback (`auto`). See [Jump route](#jump-route). |
| `jump_user` | user name | `cardputer-jump` | Restricted account on the helper used for the jump route. |
| `away_vpn` | `auto`, `off` | `auto` | Start the away VPN on non-home Wi-Fi, once a VPN profile is in the vault. See [Away VPN](#away-vpn). |

Most fields can also be edited on the device under Settings.

## Passkey gate (optional)

Instead of permanent SSH keys, LabLink can ask a small service on your home
network (the gate) for short-lived OpenSSH certificates, approved on your phone
with a passkey for 1, 8 or 24 hours. Put your gate's details in `/gate.json`
(from `examples/gate.example.json`); LabLink seals it into the vault at the next
unlock. Once one certificate login has worked, Settings > Security offers
**Phone required** and **Remove old keys**. Full setup, server changes and
security notes: [docs/PASSKEY-GATE.md](docs/PASSKEY-GATE.md).

## Controls

The main screen is an icon carousel: Wake, Wake+SSH, SSH, Settings, Lock.
`,` and `/` move, ENTER selects. Shortcuts: `W` wake, `A` wake then SSH,
`S` SSH (was `T`), `H` Wi-Fi scan, `R` rotate, `L` lock, `K` SD backup.
Wi-Fi is under Settings.

## Wi-Fi

Settings > Wi-Fi shows the network you're on with its signal, then **Join a
network**, your other saved networks and **Advanced** (log, details, reconnect,
add a hotspot or travel router, Home only). Each saved network has its own page:

- **Connect now** (or **Turn off** while connected);
- **Auto-join** on/off;
- **Password** to change it;
- **Forget**.

**Join a network** (or `H`) works like a phone. ENTER joins the exact access point in the
list straight away, without a second scan, so a phone hotspot that stops
advertising can still be joined. A new network asks **"Home network? Y/N"**.
No means away, so the away VPN can start on it. There is one away slot: if it
is already used, the screen names the network that would be replaced. Failed joins say why on screen
("wrong password?", "not found"). The password is shown while you type it.

The picker scans without blocking, joins a specific access point, skips access
points that reject the password and remembers the one that worked, so joins
usually take 1-4 s.

## Jump route

If the server can't be reached directly, LabLink can SSH to the helper as a
restricted `jump_user` and open a forwarded channel to the server. The server's
own host key is still checked through the tunnel, so the helper only relays
encrypted traffic. The jump login uses the terminal key (`terminal_key.pem`)
and checks the helper's pinned host key (`host_fingerprint`, Ed25519).

On the helper, create the account (for example `cardputer-jump`) with login by
key only, and restrict its key line in `authorized_keys` to forwarding to the
server's SSH port:

```
restrict,port-forwarding,permitopen="192.0.2.20:22",command="/bin/false" ssh-ed25519 YOUR-TERMINAL-PUBLIC-KEY
```

Use your server's numeric address and SSH port (`terminal_host` and
`terminal_port`) in `permitopen`. Set `terminal_route` to `jump` to always use
it, or leave `auto`. The jump route has not been tested on hardware yet.

## Away VPN

LabLink can open a WireGuard tunnel straight to your home router. It is part of
the normal release from 2026.12.17 and does nothing until you import a profile.
It is new and lightly tested: keep another way into your servers.

- It starts automatically on Wi-Fi that is neither a home network nor the
  travel router (for example a phone hotspot), unless `away_vpn` is `off`.
  The status line shows "Away VPN connected" once the server has answered.
- Import the profile once: with the vault unlocked, put `/backup_wg.json` on
  the SD card. LabLink seals it into the vault and deletes it from the card.

  ```json
  {
    "address": "192.0.2.50",
    "private_key": "BASE64-DEVICE-PRIVATE-KEY",
    "public_key": "BASE64-ROUTER-PUBLIC-KEY",
    "endpoint": "vpn.example.net",
    "port": 51820
  }
  ```

- Servers see the device's VPN address (`address` above), so allow it in sshd
  `AllowUsers` (for example `AllowUsers youruser@192.0.2.50`) and in the key's
  `from=` list.
- WireGuard needs a reachable endpoint; it does not bypass CGNAT by itself.
- While the tunnel is up, all LabLink traffic goes through it. If your router
  gives the device no Internet access, Settings > Update works away from home
  only with an update copy on your gate.
- On the router, limit the device to the hosts and ports it needs (the gate and
  SSH).
- Your phone needs its own VPN to approve logins away from home; see
  [Away from home](#away-from-home).

## Away from home

The gate, the helper and your servers stay on your home network. Away from
home, the Cardputer and the phone that approves each come in over their own VPN.

**Cardputer**
- Use the [Away VPN](#away-vpn) or a travel router with a VPN home. Phones don't
  share their VPN with hotspot clients.
- On a hotspot, answer **N** to "Home network?", or the Away VPN never starts.
- The tunnel is tried once per boot. If it fails or the Wi-Fi drops, `L`
  (lock and restart) retries it. Settings > Wi-Fi > Log shows the `vpn:` steps.
- On the router or overlay, allow the device's VPN address only to the gate
  (8443), the helper and SSH. Add it to the gate's `GATE_SOURCE_ADDRESSES` and
  to sshd `AllowUsers` / `from=`.

**Phone**
- Give it its own VPN peer: a separate WireGuard client, or an overlay peer
  (NetBird, Tailscale and similar). Don't share the Cardputer's profile.
- Put it in its own group or firewall rule that reaches only the gate's LAN
  address on 8443, plus the route to it.
- Resolve only the gate's name to its LAN address for the phone (overlay DNS
  for that one name, or the VPN's DNS pointing at your home resolver). Leave
  other names, such as a public sign-in portal, on public DNS.
- Turn off Android Private DNS while you approve away from home.
- The gate's Caddy (`GATE_ALLOWED_CLIENTS`) must allow the address the phone
  arrives from: its VPN address, or the router's if the route is masqueraded.

**Router**
- Open only the VPN's ports (for example UDP 51820 for WireGuard, or the
  overlay's management and relay ports). Never forward the gate's port, and
  don't publish its name in public DNS.
- A VPN endpoint needs a public address; WireGuard does not get through CGNAT
  on its own.

**Check it, with Wi-Fi off on the phone (mobile data only)**
1. Phone VPN on: `https://<gate-host>:8443` opens the sign-in page.
2. Phone VPN off: the same address doesn't resolve or connect.
3. Cardputer on your hotspot, then `L` and the PIN: "Away VPN connected".
4. Scan the QR, check the 4 words, approve: wake and SSH work.

| Phone browser says | Fix |
|---|---|
| Name not resolved | Private DNS is on, or the VPN doesn't serve the gate's name |
| Timed out | The phone's VPN group or route doesn't reach the gate |
| 403 | `GATE_ALLOWED_CLIENTS` doesn't include the phone's address |

## Firmware updates

Release assets have deliberately different names:

- `LabLink.bin`: **the file to install from M5Launcher.** The same bytes as
  `cardputer-app-preserves-vault.bin`, named so Launcher lists it as "LabLink".
- `cardputer-app-preserves-vault.bin`: application only, for a USB flash. Over
  USB it is written at `0x10000`. It preserves NVS (the vault) when updating a
  device with this build's existing partition map.
- `cardputer-factory-clears-vault.bin`: merged bootloader, partitions, boot metadata
  and application, for a **USB flash** at `0x0`. It replaces everything on the
  device, M5Launcher included. **This particular merged image clears the
  credential vault.** Packaging verifies that its NVS range (`0x9000`–`0xdfff`)
  contains erased bytes. Afterwards LabLink restores from an SD backup
  (`wake.vault`, made with `K`) using the recovery code, or you provision again.

Upload settings for the Cardputer ADV are already in `platformio.ini`:
`upload_speed = 115200` and `--no-stub`. Faster settings dropped the ADV's
built-in USB link.

### Install with M5Launcher

Put `LabLink.bin` on the SD card and install it from M5Launcher's SD menu.
Launcher and the saved vault stay as they are. Installing from SD always adds a
new entry: delete the old LabLink entry afterwards.

Don't install `cardputer-factory-clears-vault.bin` from Launcher: it is the full
image for a USB flash at `0x0`, replaces Launcher and erases the saved vault. If
you do flash it over USB, first press `K` for an encrypted SD backup and keep the
recovery code. On the next boot LabLink finds `wake.vault` on the card and
restores from it: enter the recovery code, then choose a new PIN.

The NVS partition holds the encrypted vault blob (24-byte CPVAULT2 header + plaintext
payload + 16-byte GCM tag; legacy CPVAULT1 passphrase vaults use a 44-byte header)
next to the wrapped PIN and recovery-code key slots. ESP-IDF commits an NVS update by writing the new value
before recycling the old one, so each commit writes roughly two blobs simultaneously —
the reliable ceiling is therefore **below half the partition**. With a 20 KiB NVS
partition (`0x9000/0x5000`) we enforce:

- **Write ceiling — `maxPlaintext = 7 168` B.** Total blob 7 208 bytes (= 24+7 168+16).
  New or updated configurations must stay below this limit. Saving a larger blob
  fails-closed with "Storage write failed" / "Internal storage full/write failed".
- **Read/legacy ceiling — `maxPlaintextLegacy = 12 288` B.** Total blob 12 348 bytes
  (= 44+12 288+16). The whole blob fits inside the 20 KiB NVS partition as a single
  write, so vaults sealed under the previous limit are still readable.

NVS shares storage with other namespaces, so available room shrinks further as keys
are added. The current owner config payload (980 bytes) fits comfortably within both
ceilings. Legacy CPVAULT1 blobs with plaintext in (7 168, 12 288] remain decryptable
but must be trimmed below 7 168 B before any on-device re-save; exceeding the write
ceiling on save is fail-closed — no data loss occurs because the original blob stays
intact until the new write succeeds. If a device already has an oversized vault that
you need to recover, export it via the companion tool (`seal_config.py unseal`), reduce
the JSON payload, then re-seal at ≤ 7 168 B.

Check `SHA256SUMS` before flashing and verify the device is the supported
ESP32-S3 board. Inspect `flash-map.json`; never guess offsets from a filename.
With esptool's `write_flash` command, select **one** image/offset pair from that
map. Do not use erase-flash for an app-only update. Keep an encrypted vault backup
and a known-good image. See your esptool version's help for port/boot-mode options.

`cardputer.elf`, `build.log` and `cardputer-link-materials.tar.gz` are for debugging
and rebuilding/relinking, not additional images to flash. The source archive
includes library sources, object/archive files and pinned build inputs; the
licence audit must approve the final contents before publication.

The public release must never include your provisioned watchdog binary: its
user-specific keys and webhook credentials are embedded in the private build.
If a device is lost, revoke its SSH key and rotate the bridge shared key on both
ends. A forgotten PIN is replaced using the recovery code. If both the PIN and
the recovery code are lost, the vault has to be wiped and provisioned again;
there is no recovery backdoor.
