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
restrict,command="/usr/local/bin/cardputer-wake-command" ssh-rsa YOUR-DEDICATED-PUBLIC-KEY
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

## Provision the handheld

Copy `examples/wake.example.json` to private `wake.json`. Replace every address,
SSID, password, username and pin. Obtain host fingerprints through a trusted
channel. The helper private key is supplied to the sealing tool, not committed.

```sh
python tools/prepare_watchdog_bridge.py wake.json --watchdog-dir watchdog --host YOUR-LAN-BRIDGE --away-host YOUR-ROUTED-BRIDGE
ssh-keygen -t rsa -b 3072 -m PEM -N '' -f wake_key.pem
python tools/seal_config.py wake.json --key wake_key.pem --output wake.vault
```

The first command creates a random shared key privately and refuses a mismatch
with an existing key. Install the generated `.pub` key on the helper using the
restrictions above. The PEM file is a temporary plaintext dedicated key; the
sealing command encrypts it with the Wi-Fi/route configuration using a strong
passphrase read interactively. Put only the encrypted vault on
a FAT32 SD card for first setup. Remove plaintext provisioning files and keys
after successful import; verify the SD contents yourself. Back up the encrypted
vault with `K` and store the passphrase separately.

## Firmware updates

Release assets have deliberately different names:

- `cardputer-app-preserves-vault.bin`: application only, written at `0x10000`.
  It preserves NVS when updating a device with this build's existing partition map.
- `cardputer-factory-clears-vault.bin`: merged bootloader, partitions, boot metadata
  and application, written at `0x0`. **This particular merged image clears the
  credential vault.** Packaging verifies that its NVS range (`0x9000`–`0xdfff`)
  contains erased bytes. You must provision again afterwards.

The NVS partition holds the encrypted vault blob (44-byte CPVAULT1 header + plaintext
payload + 16-byte GCM tag). ESP-IDF commits an NVS update by writing the new value
before recycling the old one, so each commit writes roughly two blobs simultaneously —
the reliable ceiling is therefore **below half the partition**. With a 20 KiB NVS
partition (`0x9000/0x5000`) we enforce:

- **Write ceiling — `maxPlaintext = 7 168` B.** Total blob 7 228 bytes (= 44+7 168+16).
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
ends. A forgotten vault passphrase requires wiping and reprovisioning; there is
no recovery backdoor.
