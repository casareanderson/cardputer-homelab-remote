// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

#include <M5Cardputer.h>
#include <WiFi.h>
#include <WiFiMulti.h>
#include <memory>
#include <atomic>
#include <SD.h>
#include <SPI.h>
#include <cstring>
#include <ArduinoJson.h>
#include <libssh_esp32.h>
#include <libssh/libssh.h>
#include <mbedtls/base64.h>
#include <freertos/queue.h>
#include "terminal_screen.h"
#include "credential_vault.h"
#include "backup_route.h"
#include "watchdog_client.h"

// Legacy SD import remains available until the user creates an internal vault.
static CredentialVault vault;
static JsonDocument configDoc;
enum class VaultMode { Off, Unlock, NewPassphrase, ConfirmPassphrase };
static VaultMode vaultMode = VaultMode::Off;
static String vaultInput, vaultNewPassphrase;
static uint32_t unlockAfter = 0;
static unsigned int unlockFailures = 0;
static bool sdAvailable = false;
static std::vector<uint8_t> importVault;
static String ssid, password, host, user, fingerprint, privateKey;
static String homeSsid, homePassword, homeHost, activeHost;
static String terminalHost = "", terminalAwayHost, terminalUser, terminalPin;
static String terminalPassword, terminalActiveHost;
static unsigned int terminalPort = 22;
static uint8_t terminalFontSize = 1;
static std::atomic<unsigned int> terminalDimensions{40u << 16 | 13u};
enum class TerminalMode { Off, Username, Password, Running, Closed };
static TerminalMode terminalMode = TerminalMode::Off;
static TerminalScreen terminalScreen;
static String terminalInput;
static QueueHandle_t terminalTx = nullptr, terminalRx = nullptr;
static std::atomic<bool> terminalStop{false}, terminalConnected{false};
struct TerminalOutput { char text[96]; uint8_t length; bool done; };
static std::unique_ptr<WiFiMulti> networks;
static bool editingHome = false;
static uint8_t rotation = 1;
static unsigned int port = 22;
RTC_NOINIT_ATTR static uint32_t backupRequested;
RTC_NOINIT_ATTR static uint32_t backupMagic;
static BackupRoute backupRoute;
static String hotspotSsid, hotspotPassword;
static bool editingHotspot = false;
static WatchdogClient watchdogClient;
static bool watchdogSelected = false;
static std::atomic<bool> watchdogProbeBusy{false};
static String watchdogActiveHost;

static bool atHome() {
    return WiFi.status() == WL_CONNECTED && !homeSsid.isEmpty() && WiFi.SSID() == homeSsid;
}

static void configureNetworks() {
    networks.reset(new WiFiMulti());
    if (!homeSsid.isEmpty()) networks->addAP(homeSsid.c_str(), homePassword.c_str());
    if (!ssid.isEmpty()) networks->addAP(ssid.c_str(), password.c_str());
    if (!hotspotSsid.isEmpty()) networks->addAP(hotspotSsid.c_str(), hotspotPassword.c_str());
}
static QueueHandle_t results;
static bool ready = false, busy = false, confirming = false;
static bool connectAfterWake = false, waitingForSsh = false;
static uint32_t waitStarted = 0, lastProbe = 0;
static uint32_t confirmAt = 0;
static String status = "Starting";
enum class WifiEdit { None, Ssid, Password };
static WifiEdit wifiEdit = WifiEdit::None;
static String wifiInput, nextSsid;
struct Result { char message[96]; bool accepted; bool probe; };

static uint16_t terminalColor(uint8_t value) {
    static const uint16_t ansi[] = {0x0000, 0x8000, 0x0400, 0x8400, 0x0010, 0x8010, 0x0410, 0xC618,
        0x4208, 0xF800, 0x07E0, 0xFFE0, 0x001F, 0xF81F, 0x07FF, 0xFFFF};
    if (value < 16) return ansi[value];
    unsigned int r, g, b;
    if (value >= 232) r = g = b = 8 + (value - 232) * 10;
    else {
        value -= 16;
        auto level = [](unsigned int v) { return v ? 55 + 40 * v : 0; };
        r = level(value / 36); g = level(value / 6 % 6); b = level(value % 6);
    }
    return (r >> 3) << 11 | (g >> 2) << 5 | b >> 3;
}

static void draw() {
    auto &d = M5Cardputer.Display;
    d.fillScreen(BLACK);
    d.setCursor(0, 0);
    d.setFont(&fonts::Font0);
    if (vaultMode != VaultMode::Off) {
        d.setTextSize(1); d.setTextColor(WHITE);
        d.println(vaultMode == VaultMode::Unlock ? "Unlock Cardputer" : "Encrypt internal storage");
        d.println(vaultMode == VaultMode::ConfirmPassphrase ? "Repeat passphrase:" :
            vaultMode == VaultMode::NewPassphrase ? "New passphrase (12+ characters):" : "Passphrase:");
        String masked;
        for (size_t i = 0; i < vaultInput.length(); ++i) masked += '*';
        d.println(masked); d.println(status);
        d.println(vaultMode == VaultMode::Unlock ? "ENTER: unlock" : "ENTER: next  Fn+Q: cancel");
        return;
    }
    if (terminalMode != TerminalMode::Off) {
        d.setTextSize(1);
        d.setTextColor(WHITE);
        if (terminalMode == TerminalMode::Username || terminalMode == TerminalMode::Password) {
            d.println("SSH: " + terminalActiveHost);
            d.println(terminalMode == TerminalMode::Username ? "Username:" : "Password (not saved):");
            String shown;
            if (terminalMode == TerminalMode::Password) {
                for (size_t i = 0; i < terminalInput.length(); ++i) shown += '*';
            } else shown = terminalInput;
            d.println(shown);
            d.println("ENTER: next   Fn+Q: cancel");
        } else {
            d.setTextSize(terminalFontSize);
            for (int r = 0; r < terminalScreen.rows; ++r) {
                for (int c = 0; c < terminalScreen.columns; ++c) {
                    const auto &cell = terminalScreen.view(r, c);
                    uint8_t foreground = cell.fg, background = cell.bg;
                    if ((cell.flags & 1) && foreground < 8) foreground += 8;
                    if (cell.flags & 2) std::swap(foreground, background);
                    if (!terminalScreen.reviewOffset && terminalScreen.cursorVisible &&
                        r == terminalScreen.row && c == terminalScreen.column) std::swap(foreground, background);
                    d.setCursor(c * 6 * terminalFontSize, r * 8 * terminalFontSize);
                    d.setTextColor(terminalColor(foreground), terminalColor(background));
                    d.write(cell.ch);
                }
            }
            d.setTextSize(1); d.setTextColor(WHITE, BLACK); d.setCursor(0, 112);
            if (terminalScreen.reviewOffset) d.println("History: Fn+U/D scroll; ENTER: live");
            else d.println(terminalMode == TerminalMode::Closed ? "SSH closed. ENTER: home" : "Fn: Q close F font U/D history R rotate");
        }
        return;
    }
    d.setTextSize(2);
    d.setTextColor(GREEN);
    d.println("Wake homelab");
    d.setTextSize(1);
    d.setTextColor(WHITE);
    if (wifiEdit != WifiEdit::None) {
        d.println();
        d.println(wifiEdit == WifiEdit::Ssid ? (editingHome ? "Home Wi-Fi name:" : editingHotspot ? "Hotspot Wi-Fi name:" : "Travel Wi-Fi name:") : "Wi-Fi password:");
        String shown = wifiInput;
        if (wifiEdit == WifiEdit::Password) {
            shown = "";
            for (size_t i = 0; i < wifiInput.length(); ++i) shown += '*';
        }
        d.println(shown);
        d.println("ENTER: next/save   DEL: erase");
        return;
    }
    d.println();
    d.println(WiFi.status() == WL_CONNECTED ? (atHome() ? "Network: home Wi-Fi" :
        WiFi.SSID() == hotspotSsid ? "Network: hotspot Wi-Fi" : "Network: travel Wi-Fi") : "Wi-Fi: searching saved networks");
    d.println(atHome() && !homeHost.isEmpty() ? homeHost : host);
    d.println(status);
    if (ready && !busy) d.println(confirming ? "ENTER: confirm   Other: cancel" : "W: wake homelab");
    if (ready && !busy && !confirming) d.println("A: wake, wait, then SSH");
    if (ready && !busy) d.println("S: travel  H: home  N: hotspot Wi-Fi");
    if (ready && !busy) d.println("T: SSH into " + terminalHost);
    d.println(vault.unlocked ? "R: rotate  L: lock/restart" : "R: rotate screen");
    if (!vault.unlocked && ready && !busy) d.println("E: encrypt storage");
    if (vault.unlocked && ready && !busy) d.println("K: encrypted SD backup");
    if (ready && !busy) d.println(watchdogSelected ? "V: watchdog bridge selected" : "V: select watchdog bridge");
    if (BackupRoute::compiled() && ready && !busy) d.println(backupRequested ? "B: normal route/retry backup (reboot)" : "B: use backup VPN (reboot)");
    d.println("Wake accepted does not mean booted.");
}

static bool loadConfig() {
    if (!vault.unlocked) {
        SPI.begin(40, 39, 14, 12);
        sdAvailable = SD.begin(12, SPI, 25000000);
        if (!sdAvailable) { status = "Insert configured microSD; reboot"; return false; }
        File file = SD.open("/wake.json");
        if (!file || file.size() > 4096) { status = "Missing or oversized wake.json"; return false; }
        auto err = deserializeJson(configDoc, file);
        file.close();
        if (err) { status = "Invalid wake.json"; return false; }
    }
    JsonDocument &doc = configDoc;
    watchdogClient.load(doc);
    watchdogSelected = doc["watchdog_bridge_enabled"] | false;
    if (watchdogSelected && !watchdogClient.configured) { status = "Invalid watchdog bridge configuration"; return false; }
    ssid = doc["wifi_ssid"] | "";
    password = doc["wifi_password"] | "";
    homeSsid = doc["home_wifi_ssid"] | "";
    homePassword = doc["home_wifi_password"] | "";
    hotspotSsid = doc["hotspot_wifi_ssid"] | "";
    hotspotPassword = doc["hotspot_wifi_password"] | "";
    backupRoute.load(doc["backup_wg"].as<JsonVariantConst>());
    homeHost = doc["home_ssh_host"] | "";
    terminalHost = doc["terminal_host"] | "";
    terminalAwayHost = doc["terminal_away_host"] | terminalHost;
    terminalUser = doc["terminal_user"] | "";
    terminalPin = doc["terminal_fingerprint"] | "";
    int configuredTerminalPort = doc["terminal_port"] | 22;
    if (terminalHost.isEmpty() || terminalAwayHost.isEmpty() ||
        configuredTerminalPort < 1 || configuredTerminalPort > 65535) {
        status = "Check terminal host / port"; return false;
    }
    terminalPort = configuredTerminalPort;
    host = doc["ssh_host"] | "";
    user = doc["ssh_user"] | "";
    fingerprint = doc["host_fingerprint"] | "";
    int configuredPort = doc["ssh_port"] | 22;
    if (homeSsid.length() > 32 || homePassword.length() > 63 ||
        hotspotSsid.length() > 32 || hotspotPassword.length() > 63 ||
        (!hotspotSsid.isEmpty() && (hotspotSsid == ssid || hotspotSsid == homeSsid)) ||
        (!homeSsid.isEmpty() && homeSsid == ssid) ||
        ssid.length() > 32 || password.length() > 63 || host.isEmpty() || user.isEmpty() || configuredPort < 1 || configuredPort > 65535 ||
        !fingerprint.startsWith("SHA256:") || fingerprint.length() != 50) {
        status = "Check Wi-Fi / SSH / SHA256 pin"; return false;
    }
    port = configuredPort;
    if (vault.unlocked) privateKey = doc["wake_private_key"] | "";
    else {
        File key = SD.open("/wake_key.pem");
        if (!key || key.size() > 8192 || key.size() == 0) { status = "Missing or oversized wake_key.pem"; return false; }
        privateKey = key.readString(); key.close();
        doc["wake_private_key"] = privateKey;
    }
    if (privateKey.isEmpty() || privateKey.length() > 8192) { status = "Invalid wake key"; return false; }
    return true;
}

// Keep non-Wi-Fi settings and key material unchanged during keyboard setup.
static bool saveWifi() {
    if (vault.unlocked) {
        const char *nameKey = editingHome ? "home_wifi_ssid" : editingHotspot ? "hotspot_wifi_ssid" : "wifi_ssid";
        const char *passwordKey = editingHome ? "home_wifi_password" : editingHotspot ? "hotspot_wifi_password" : "wifi_password";
        if ((!editingHome && nextSsid == homeSsid) || (!editingHotspot && nextSsid == hotspotSsid) ||
            ((editingHome || editingHotspot) && nextSsid == ssid)) return false;
        String oldName = configDoc[nameKey] | "", oldPassword = configDoc[passwordKey] | "";
        configDoc[nameKey] = nextSsid; configDoc[passwordKey] = wifiInput;
        if (!vault.save(configDoc)) {
            configDoc[nameKey] = oldName; configDoc[passwordKey] = oldPassword;
            return false;
        }
        if (editingHome) { homeSsid = nextSsid; homePassword = wifiInput; }
        else if (editingHotspot) { hotspotSsid = nextSsid; hotspotPassword = wifiInput; }
        else { ssid = nextSsid; password = wifiInput; }
        configureNetworks(); return true;
    }

    File file = SD.open("/wake.json");
    JsonDocument doc;
    if (!file || deserializeJson(doc, file)) return false;
    file.close();
    if ((!editingHome && nextSsid == homeSsid) || (!editingHotspot && nextSsid == hotspotSsid) ||
        ((editingHome || editingHotspot) && nextSsid == ssid)) return false;
    doc[editingHome ? "home_wifi_ssid" : editingHotspot ? "hotspot_wifi_ssid" : "wifi_ssid"] = nextSsid;
    doc[editingHome ? "home_wifi_password" : editingHotspot ? "hotspot_wifi_password" : "wifi_password"] = wifiInput;
    SD.remove("/wake.json.tmp");
    File output = SD.open("/wake.json.tmp", FILE_WRITE);
    if (!output) return false;
    size_t expected = measureJson(doc);
    size_t written = serializeJson(doc, output);
    output.flush();
    output.close();
    if (written != expected) { SD.remove("/wake.json.tmp"); return false; }
    // Preserve the prior configuration until its replacement is safely written.
    SD.remove("/wake.json.bak");
    if (!SD.rename("/wake.json", "/wake.json.bak")) return false;
    if (!SD.rename("/wake.json.tmp", "/wake.json")) {
        SD.rename("/wake.json.bak", "/wake.json");
        return false;
    }
    if (editingHome) { homeSsid = nextSsid; homePassword = wifiInput; }
    else if (editingHotspot) { hotspotSsid = nextSsid; hotspotPassword = wifiInput; }
    else { ssid = nextSsid; password = wifiInput; }
    configDoc[editingHome ? "home_wifi_ssid" : editingHotspot ? "hotspot_wifi_ssid" : "wifi_ssid"] = nextSsid;
    configDoc[editingHome ? "home_wifi_password" : editingHotspot ? "hotspot_wifi_password" : "wifi_password"] = wifiInput;
    configureNetworks();
    return true;
}

// Pin the SSH server's SHA256 host-key fingerprint before sending credentials.
static bool pinned(ssh_session session, const String &expected) {
    ssh_key key = nullptr;
    unsigned char *hash = nullptr;
    size_t hashLength = 0, encodedLength = 0;
    unsigned char encoded[64] = {};
    bool match = false;
    if (ssh_get_server_publickey(session, &key) == SSH_OK &&
        ssh_get_publickey_hash(key, SSH_PUBLICKEY_HASH_SHA256, &hash, &hashLength) == SSH_OK &&
        mbedtls_base64_encode(encoded, sizeof(encoded), &encodedLength, hash, hashLength) == 0) {
        while (encodedLength && encoded[encodedLength - 1] == '=') --encodedLength;
        encoded[encodedLength] = 0;
        match = expected == String("SHA256:") + reinterpret_cast<char *>(encoded);
    }
    if (hash) ssh_clean_pubkey_hash(&hash);
    if (key) ssh_key_free(key);
    return match;
}

static void clearPassword(String &value) {
    for (size_t i = 0; i < value.length(); ++i) value.setCharAt(i, 0);
    value = "";
}

static void startNetwork() {
    static bool sshStarted = false;
    if (!sshStarted) { libssh_begin(); sshStarted = true; }
    WiFi.persistent(false);
    WiFi.mode(WIFI_STA);
    bool erased = !vault.unlocked || WiFi.eraseAP();
    WiFi.mode(WIFI_STA);
    WiFi.setAutoReconnect(true);
    configureNetworks();
    status = erased ? "S: travel setup; H: home setup" : "Old Wi-Fi erase failed; check device";
}

static bool backupVaultToSd() {
    std::vector<uint8_t> blob;
    if (!vault.exportEncrypted(blob)) return false;
    if (!sdAvailable) {
        SPI.begin(40, 39, 14, 12);
        sdAvailable = SD.begin(12, SPI, 25000000);
    }
    if (!sdAvailable) return false;
    SD.remove("/wake.vault.tmp");
    File file = SD.open("/wake.vault.tmp", FILE_WRITE);
    if (!file) return false;
    size_t written = file.write(blob.data(), blob.size());
    file.flush(); file.close();
    if (written != blob.size()) { SD.remove("/wake.vault.tmp"); return false; }
    file = SD.open("/wake.vault.tmp");
    std::vector<uint8_t> check(blob.size());
    bool verified = file && file.size() == blob.size() &&
        file.read(check.data(), check.size()) == check.size() && check == blob;
    file.close();
    if (!verified) { SD.remove("/wake.vault.tmp"); return false; }
    if (SD.exists("/wake.vault")) {
        SD.remove("/wake.vault.bak");
        if (!SD.rename("/wake.vault", "/wake.vault.bak")) return false;
    }
    if (!SD.rename("/wake.vault.tmp", "/wake.vault")) {
        if (SD.exists("/wake.vault.bak")) SD.rename("/wake.vault.bak", "/wake.vault");
        return false;
    }
    return true;
}

static void vaultKeys(const Keyboard_Class::KeysState &keys) {
    if (static_cast<int32_t>(millis() - unlockAfter) < 0) return;
    for (char c : keys.word) {
        if (keys.fn && (c == 'q' || c == 'Q') && vaultMode != VaultMode::Unlock) {
            clearPassword(vaultInput); clearPassword(vaultNewPassphrase);
            vaultMode = VaultMode::Off; startNetwork(); status = "Legacy SD mode; E encrypts storage"; return;
        }
    }
    for (char c : keys.word) if (c >= 32 && c <= 126 && vaultInput.length() < 128) vaultInput += c;
    if (keys.del && !vaultInput.isEmpty()) vaultInput.remove(vaultInput.length() - 1);
    if (!keys.enter) return;
    if (vaultMode == VaultMode::NewPassphrase) {
        if (vaultInput.length() < 12) { status = "Use at least 12 characters"; return; }
        vaultNewPassphrase = vaultInput; clearPassword(vaultInput);
        vaultMode = VaultMode::ConfirmPassphrase; status = "ENTER encrypts; SD originals removed";
    } else if (vaultMode == VaultMode::ConfirmPassphrase) {
        if (vaultInput != vaultNewPassphrase) {
            clearPassword(vaultInput); clearPassword(vaultNewPassphrase);
            vaultMode = VaultMode::NewPassphrase; status = "Passphrases differ; try again"; return;
        }
        status = "Encrypting and verifying..."; draw();
        // Enable the RF entropy source before generating the vault's random
        // salt/nonce. No credentials are submitted by enabling station mode.
        WiFi.persistent(false); WiFi.mode(WIFI_STA);
        bool created = vault.create(vaultInput, configDoc);
        JsonDocument check;
        bool verified = created && vault.unlock(vaultInput, check) &&
            check["wake_private_key"].as<String>() == privateKey &&
            measureJson(check) == measureJson(configDoc);
        clearPassword(vaultInput); clearPassword(vaultNewPassphrase);
        if (!verified) {
            // If a vault was committed, require its passphrase on next boot;
            // keep SD recovery files intact on any failed verification.
            vaultMode = VaultMode::Off;
            ready = false;
            status = "Vault not verified; SD files retained"; return;
        }
        bool removed = true;
        for (const char *path : {"/wake.json", "/wake.json.bak", "/wake.json.tmp", "/wake_key.pem"}) {
            if (SD.exists(path) && !SD.remove(path)) removed = false;
        }
        // Clear credentials saved by older firmware's Wi-Fi driver. New
        // connections use RAM-only storage through persistent(false).
        startNetwork();
        vaultMode = VaultMode::Off;
        if (!removed) status = "Vault saved; remove plaintext SD files";
        else if (!status.startsWith("Old Wi-Fi")) status = "Vault saved; unlock required next boot";
    } else if (vaultMode == VaultMode::Unlock) {
        status = "Unlocking..."; draw();
        bool ok = importVault.empty() ? vault.unlock(vaultInput, configDoc) :
            vault.unlockImported(vaultInput, importVault, configDoc);
        clearPassword(vaultInput);
        if (!ok) {
            ++unlockFailures;
            unlockAfter = millis() + (unlockFailures < 6 ? unlockFailures * 1000 : 30000);
            status = "Unlock failed; wait, then retry"; return;
        }
        unlockFailures = 0;
        ready = loadConfig();
        if (ready && !importVault.empty() && !vault.commitImported(importVault)) {
            ready = false; status = "Internal storage full/write failed";
        }
        if (ready) { importVault.clear(); vaultMode = VaultMode::Off; startNetwork(); }
        else { configDoc.clear(); vault.lock(); }
    }
}

static void terminalOutput(const char *data, size_t length) {
    while (length && !terminalStop.load()) {
        TerminalOutput output = {};
        size_t n = length < sizeof(output.text) - 1 ? length : sizeof(output.text) - 1;
        memcpy(output.text, data, n);
        output.length = n;
        // Avoid dropping output under load; the UI drains this bounded queue.
        if (xQueueSend(terminalRx, &output, pdMS_TO_TICKS(50)) == pdTRUE) {
            data += n;
            length -= n;
        }
    }
}

static void terminalTask(void *) {
    ssh_session session = ssh_new();
    ssh_channel channel = nullptr;
    const char *message = "SSH failed";
    bool connected = false;
    int bridgeFd = -1;
    String bridgeMessage;
    do {
        if (!session) { message = "Not enough memory for SSH"; break; }
        long timeout = 10;
        if (ssh_options_set(session, SSH_OPTIONS_HOST, terminalActiveHost.c_str()) != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_USER, terminalUser.c_str()) != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_HOSTKEYS, "ssh-ed25519") != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_PORT, &terminalPort) != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout) != SSH_OK) break;
        if (terminalStop.load()) break;
        if (watchdogSelected) {
            auto tunnel = watchdogClient.request(watchdogActiveHost, "SSH_G4", true);
            bridgeFd = tunnel.fd;
            if (bridgeFd < 0) { bridgeMessage = "Watchdog: " + tunnel.status; message = bridgeMessage.c_str(); break; }
            if (ssh_options_set(session, SSH_OPTIONS_FD, &bridgeFd) != SSH_OK) break;
        }
        if (ssh_connect(session) != SSH_OK) { message = "Connection failed; check VPN/LAN route"; break; }
        connected = true;
        if (!pinned(session, terminalPin)) { message = "Host key mismatch; login blocked"; break; }
        if (terminalStop.load()) break;
        if (ssh_userauth_password(session, nullptr, terminalPassword.c_str()) != SSH_AUTH_SUCCESS) {
            message = "SSH login rejected"; break;
        }
        clearPassword(terminalPassword);
        if (terminalStop.load()) break;
        channel = ssh_channel_new(session);
        unsigned int dimensions = terminalDimensions.load();
        if (!channel || ssh_channel_open_session(channel) != SSH_OK ||
            ssh_channel_request_pty_size(channel, "xterm-256color", dimensions >> 16, dimensions & 0xffff) != SSH_OK ||
            ssh_channel_request_shell(channel) != SSH_OK) {
            message = "Server refused interactive shell"; break;
        }
        ssh_set_blocking(session, 0);
        terminalConnected.store(true);
        message = "Session ended";
        char pending[64];
        size_t used = 0, sent = 0;
        uint32_t writeProgress = millis();
        while (!terminalStop.load() && WiFi.status() == WL_CONNECTED && ssh_is_connected(session)) {
            unsigned int requested = terminalDimensions.load();
            if (requested != dimensions) {
                int rc = ssh_channel_change_pty_size(channel, requested >> 16, requested & 0xffff);
                if (rc == SSH_ERROR) { message = "Terminal resize failed"; break; }
                if (rc == SSH_OK) dimensions = requested;
            }
            char buffer[96];
            bool received = false, failed = false;
            for (int stream = 0; stream < 2; ++stream) {
                int n = ssh_channel_read_nonblocking(channel, buffer, sizeof(buffer), stream);
                if (n == SSH_ERROR) failed = true;
                if (n > 0) { received = true; terminalOutput(buffer, n); }
            }
            if (failed) { message = "SSH connection interrupted"; break; }
            if (!received && ssh_channel_is_eof(channel)) break;
            if (sent == used) {
                sent = used = 0;
                while (used < sizeof(pending) && xQueueReceive(terminalTx, &pending[used], 0) == pdTRUE) ++used;
                writeProgress = millis();
            }
            if (sent < used) {
                int n = ssh_channel_write(channel, pending + sent, used - sent);
                if (n == SSH_ERROR) { message = "SSH send failed"; break; }
                if (n > 0) { sent += n; writeProgress = millis(); }
                if (millis() - writeProgress > 10000) { message = "SSH send timed out"; break; }
            }
            vTaskDelay(pdMS_TO_TICKS(10));
        }
        if (terminalStop.load()) message = "Disconnected";
        else if (WiFi.status() != WL_CONNECTED) message = "Wi-Fi disconnected";
    } while (false);
    terminalConnected.store(false);
    clearPassword(terminalPassword);
    if (channel) ssh_channel_free(channel);
    if (connected) ssh_disconnect(session);
    if (session) ssh_free(session);
    // libssh 0.10+ leaves caller-provided SSH_OPTIONS_FD sockets to the caller.
    if (bridgeFd >= 0) ::close(bridgeFd);
    TerminalOutput output = {};
    snprintf(output.text, sizeof(output.text), "\r\n[%s]\r\n", terminalStop.load() ? "Disconnected" : message);
    output.length = strlen(output.text);
    output.done = true;
    xQueueSend(terminalRx, &output, portMAX_DELAY);
    vTaskDelete(nullptr);
}

static void startTerminal() {
    if (!terminalTx) terminalTx = xQueueCreate(256, sizeof(char));
    if (!terminalRx) terminalRx = xQueueCreate(16, sizeof(TerminalOutput));
    if (!terminalTx || !terminalRx) {
        clearPassword(terminalPassword);
        terminalMode = TerminalMode::Off;
        status = "Not enough memory for terminal";
        return;
    }
    xQueueReset(terminalTx);
    xQueueReset(terminalRx);
    terminalStop.store(false);
    terminalConnected.store(false);
    terminalScreen.clear();
    terminalScreen.append("Connecting to ");
    terminalScreen.append(terminalActiveHost.c_str());
    terminalScreen.append("...\r\n");
    terminalMode = TerminalMode::Running;
    if (xTaskCreate(terminalTask, "terminal-ssh", 24576, nullptr, 1, nullptr) != pdPASS) {
        clearPassword(terminalPassword);
        terminalMode = TerminalMode::Off;
        status = "Not enough memory for SSH task";
    }
}

static void terminalKeys(const Keyboard_Class::KeysState &keys) {
    for (char c : keys.word) {
        if (keys.fn && (c == 'r' || c == 'R')) {
            rotation = rotation == 1 ? 3 : 1;
            M5Cardputer.Display.setRotation(rotation);
            return;
        }
        if (keys.fn && (c == 'q' || c == 'Q')) {
            if (terminalMode == TerminalMode::Running) terminalStop.store(true);
            else { clearPassword(terminalInput); terminalMode = TerminalMode::Off; }
            return;
        }
        if (keys.fn && (terminalMode == TerminalMode::Running || terminalMode == TerminalMode::Closed)) {
            if (c == 'f' || c == 'F') {
                terminalFontSize = terminalFontSize == 1 ? 2 : 1;
                terminalScreen.resize(40 / terminalFontSize, 13 / terminalFontSize);
                terminalDimensions.store(unsigned(terminalScreen.columns) << 16 | unsigned(terminalScreen.rows));
                return;
            }
            if (c == 'u' || c == 'U') { terminalScreen.review(5); return; }
            if (c == 'd' || c == 'D') { terminalScreen.review(-5); return; }
        }
    }
    if (terminalScreen.reviewOffset &&
        (terminalMode == TerminalMode::Running || terminalMode == TerminalMode::Closed)) {
        if (keys.enter) terminalScreen.reviewOffset = 0;
        return;
    }
    if (terminalMode == TerminalMode::Closed) {
        if (keys.enter) terminalMode = TerminalMode::Off;
        return;
    }
    if (terminalMode == TerminalMode::Username || terminalMode == TerminalMode::Password) {
        size_t limit = terminalMode == TerminalMode::Username ? 64 : 128;
        for (char c : keys.word) {
            if (c >= 32 && c <= 126 && terminalInput.length() < limit) terminalInput += c;
        }
        if (keys.del && !terminalInput.isEmpty()) terminalInput.remove(terminalInput.length() - 1);
        if (keys.enter && !terminalInput.isEmpty()) {
            if (terminalMode == TerminalMode::Username) {
                terminalUser = terminalInput;
                terminalInput = "";
                terminalMode = TerminalMode::Password;
            } else {
                terminalPassword = terminalInput;
                clearPassword(terminalInput);
                startTerminal();
            }
        }
        return;
    }
    if (!terminalConnected.load() || terminalStop.load()) return;
    // Enqueue each keyboard event atomically: do not send truncated key chords.
    char input[64];
    size_t n = 0;
    if (keys.fn) {
        for (uint8_t hid : keys.hid_keys) {
            char direction = hid == 0x33 ? 'A' : hid == 0x37 ? 'B' : hid == 0x38 ? 'C' : hid == 0x36 ? 'D' : 0;
            if (direction && n + 3 <= sizeof(input)) {
                input[n++] = 27;
                input[n++] = terminalScreen.applicationCursor ? 'O' : '[';
                input[n++] = direction;
            } else if ((hid == 0x35 || hid == 0x2f) && n < sizeof(input)) input[n++] = 27;
        }
        if (uxQueueSpacesAvailable(terminalTx) >= n)
            for (size_t i = 0; i < n; ++i) xQueueSend(terminalTx, &input[i], 0);
        return;
    }
    if (keys.ctrl) {
        // Use physical HID codes: this keyboard library shifts the printable
        // characters whenever Ctrl is held (e.g. '[' becomes '{').
        for (uint8_t hid : keys.hid_keys) {
            int code = hid >= 4 && hid <= 0x1d ? hid - 3 :
                hid == 0x2f ? 27 : hid == 0x31 ? 28 : hid == 0x30 ? 29 :
                hid == 0x23 ? 30 : hid == 0x2d ? 31 : (hid == 0x2c || hid == 0x1f) ? 0 : -1;
            if (code >= 0 && n < sizeof(input)) input[n++] = code;
        }
        if (uxQueueSpacesAvailable(terminalTx) >= n)
            for (size_t i = 0; i < n; ++i) xQueueSend(terminalTx, &input[i], 0);
        return;
    }
    if (keys.alt) input[n++] = 27;
    for (char c : keys.word) {
        if (n >= sizeof(input) - 3) break;
        input[n++] = c;
    }
    if (keys.enter) input[n++] = '\r';
    if (keys.del) input[n++] = 127;
    if (keys.tab) input[n++] = '\t';
    if (uxQueueSpacesAvailable(terminalTx) >= n) {
        for (size_t i = 0; i < n; ++i) xQueueSend(terminalTx, &input[i], 0);
    }
}

static void wakeTask(void *) {
    Result result = {};
    if (watchdogSelected) {
        auto reply = watchdogClient.request(watchdogActiveHost, "WAKE_G4");
        result.accepted = reply.verified && (reply.status == "WAKE_SENT" || reply.status == "ALREADY_AWAKE");
        String text = reply.status == "WAKE_SENT" && reply.verified ? "Wake packet sent by watchdog" :
            reply.status == "ALREADY_AWAKE" && reply.verified ? "Target is already reachable" : "Watchdog: " + reply.status;
        snprintf(result.message, sizeof(result.message), "%s", text.c_str());
        xQueueSend(results, &result, portMAX_DELAY); vTaskDelete(nullptr); return;
    }
    const char *message = "SSH failed";
    ssh_session session = ssh_new();
    ssh_key key = nullptr;
    ssh_channel channel = nullptr;
    bool connected = false;
    do {
        if (!session) { message = "Not enough memory for SSH"; break; }
        long timeout = 10;
        if (ssh_options_set(session, SSH_OPTIONS_HOST, activeHost.c_str()) != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_USER, user.c_str()) != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_HOSTKEYS, "ssh-ed25519") != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_PORT, &port) != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout) != SSH_OK) break;
        if (ssh_connect(session) != SSH_OK) { message = "SSH connection failed; check route"; break; }
        connected = true;
        if (!pinned(session, fingerprint)) { message = "Host key mismatch; wake blocked"; break; }
        if (ssh_pki_import_privkey_base64(privateKey.c_str(), nullptr, nullptr, nullptr, &key) != SSH_OK) {
            message = "Cannot load dedicated private key"; break;
        }
        if (ssh_userauth_publickey(session, nullptr, key) != SSH_AUTH_SUCCESS) {
            message = "SSH key rejected"; break;
        }
        channel = ssh_channel_new(session);
        if (!channel || ssh_channel_open_session(channel) != SSH_OK ||
            ssh_channel_request_exec(channel, "wake-homelab") != SSH_OK) {
            message = "Helper refused wake command"; break;
        }
        ssh_channel_send_eof(channel);
        // Drain both streams. Bound command execution and never interpret missing
        // exit status or a dropped connection as a successful wake.
        uint32_t started = millis();
        char buffer[128];
        char response[128] = {};
        size_t used = 0;
        bool readFailed = false, overflow = false;
        while (millis() - started < 15000) {
            bool received = false;
            for (int stream = 0; stream < 2; ++stream) {
                int n = ssh_channel_read_nonblocking(channel, buffer, sizeof(buffer), stream);
                if (n == SSH_ERROR) readFailed = true;
                if (n > 0) received = true;
                if (stream == 0 && n > 0) {
                    if (used + n >= sizeof(response)) overflow = true;
                    else { memcpy(response + used, buffer, n); used += n; }
                }
            }
            // Drain buffered output even when EOF has already arrived.
            if (readFailed || (!received && ssh_channel_is_eof(channel))) break;
            vTaskDelay(pdMS_TO_TICKS(20));
        }
        String reply(response);
        reply.trim();
        uint32_t exitCode = UINT32_MAX;
        char *exitSignal = nullptr;
        int exitState = SSH_ERROR;
        if (!readFailed && ssh_channel_is_eof(channel)) {
            // Exit-state retrieval must not extend the command deadline.
            ssh_set_blocking(session, 0);
            do {
                exitState = ssh_channel_get_exit_state(channel, &exitCode, &exitSignal, nullptr);
                if (exitState != SSH_AGAIN) break;
                vTaskDelay(pdMS_TO_TICKS(20));
            } while (millis() - started < 15000);
        }
        bool successfulExit = exitState == SSH_OK && exitCode == 0 && exitSignal == nullptr;
        if (exitSignal) ssh_string_free_char(exitSignal);
        if (readFailed) message = "SSH interrupted; wake unconfirmed";
        else if (!ssh_channel_is_eof(channel)) message = "Helper timed out; wake unconfirmed";
        else if (!successfulExit) message = "Helper failed; wake unconfirmed";
        else if (!overflow && reply == "WAKE_SENT") { message = "Wake packet sent by Helper"; result.accepted = true; }
        else if (!overflow && reply == "ALREADY_AWAKE") { message = "Target is already reachable"; result.accepted = true; }
        else message = "Unexpected reply; wake unconfirmed";
    } while (false);
    if (channel) ssh_channel_free(channel);
    if (key) ssh_key_free(key);
    if (connected) ssh_disconnect(session);
    if (session) ssh_free(session);
    snprintf(result.message, sizeof(result.message), "%s", message);
    xQueueSend(results, &result, portMAX_DELAY);
    vTaskDelete(nullptr);
}

static void watchdogProbeTask(void *) {
    auto reply = watchdogClient.request(watchdogActiveHost, "STATUS_G4");
    Result result = {}; result.probe = true; result.accepted = reply.verified && reply.status == "UP";
    snprintf(result.message, sizeof(result.message), "%s", reply.status.c_str());
    xQueueSend(results, &result, portMAX_DELAY); vTaskDelete(nullptr);
}

void setup() {
    M5Cardputer.begin(true);
    if (esp_reset_reason() != ESP_RST_SW || backupMagic != 0x43505747 || backupRequested > 1 ||
        !BackupRoute::compiled()) backupRequested = 0;
    backupMagic = 0x43505747;
    M5Cardputer.Display.setRotation(1);
    results = xQueueCreate(1, sizeof(Result));
    if (!results) { status = "Not enough memory"; draw(); return; }
    if (vault.exists()) {
        vaultMode = VaultMode::Unlock; status = "Encrypted credentials stay locked"; draw(); return;
    }
    SPI.begin(40, 39, 14, 12);
    sdAvailable = SD.begin(12, SPI, 25000000);
    if (sdAvailable && SD.exists("/wake.vault")) {
        File file = SD.open("/wake.vault");
        if (!file || file.size() < CredentialVault::headerSize + CredentialVault::tagSize ||
            file.size() > CredentialVault::headerSize + CredentialVault::maxPlaintext + CredentialVault::tagSize) {
            status = "Invalid wake.vault size"; draw(); return;
        }
        importVault.resize(file.size());
        if (file.read(importVault.data(), importVault.size()) != importVault.size()) {
            importVault.clear(); status = "Cannot read wake.vault"; draw(); return;
        }
        file.close();
        vaultMode = VaultMode::Unlock; status = "Unlock to import encrypted SD backup"; draw(); return;
    }
    ready = loadConfig();
    if (ready) { vaultMode = VaultMode::NewPassphrase; status = "Create vault; SD originals removed on save"; }
    draw();
}

void loop() {
    M5Cardputer.update();
    if (vaultMode != VaultMode::Off) {
        if (M5Cardputer.Keyboard.isChange() && M5Cardputer.Keyboard.isPressed()) {
            vaultKeys(M5Cardputer.Keyboard.keysState()); draw();
        }
        delay(20); return;
    }
    if (terminalMode != TerminalMode::Off) {
        TerminalOutput output;
        bool changed = false;
        // Bound work per frame so heavy output cannot starve the keyboard.
        for (int i = 0; i < 16 && terminalRx && xQueueReceive(terminalRx, &output, 0) == pdTRUE; ++i) {
            for (size_t j = 0; j < output.length; ++j) terminalScreen.put(output.text[j]);
            if (output.done) terminalMode = TerminalMode::Closed;
            changed = true;
        }
        if (terminalScreen.replyLength && terminalConnected.load() &&
            uxQueueSpacesAvailable(terminalTx) >= terminalScreen.replyLength) {
            for (size_t i = 0; i < terminalScreen.replyLength; ++i) xQueueSend(terminalTx, &terminalScreen.reply[i], 0);
            terminalScreen.replyLength = 0;
        }
        if (M5Cardputer.Keyboard.isChange() && M5Cardputer.Keyboard.isPressed()) {
            terminalKeys(M5Cardputer.Keyboard.keysState());
            changed = true;
        }
        if (changed) draw();
        delay(20);
        return;
    }
    Result result;
    if (results && xQueueReceive(results, &result, 0) == pdTRUE) {
        if (result.probe) {
            watchdogProbeBusy.store(false);
            if (waitingForSsh && result.accepted) {
                waitingForSsh = busy = false;
                terminalInput = terminalUser; terminalMode = TerminalMode::Username;
                draw(); return;
            }
        } else {
        busy = false; status = result.message;
        if (connectAfterWake && result.accepted) {
            waitingForSsh = busy = true;
            waitStarted = millis(); lastProbe = millis() - 3000;
            status = "Waiting for SSH; Fn+Q cancels";
        }
        connectAfterWake = false; draw();
        }
    }
    static uint32_t lastAttempt = 0;
    if (ready && !busy && !confirming && wifiEdit == WifiEdit::None &&
        WiFi.status() != WL_CONNECTED && millis() - lastAttempt >= 10000) {
        networks->run(3000);
        lastAttempt = millis();
    }
    static bool wasConnected = false;
    bool connected = WiFi.status() == WL_CONNECTED;
    if (waitingForSsh) {
        if (M5Cardputer.Keyboard.isChange() && M5Cardputer.Keyboard.isPressed()) {
            const auto &keys = M5Cardputer.Keyboard.keysState();
            for (char c : keys.word) if (keys.fn && (c == 'q' || c == 'Q')) {
                waitingForSsh = busy = false; status = "SSH wait cancelled"; draw(); return;
            }
        }
        if (!connected || millis() - waitStarted >= 180000) {
            waitingForSsh = busy = false; status = "SSH not ready; check server then T"; draw();
        } else if (millis() - lastProbe >= 3000) {
            lastProbe = millis();
            if (watchdogSelected) {
                bool expected = false;
                if (watchdogProbeBusy.compare_exchange_strong(expected, true) &&
                    xTaskCreate(watchdogProbeTask, "watchdog-probe", 8192, nullptr, 1, nullptr) != pdPASS)
                    watchdogProbeBusy.store(false);
                delay(20); return;
            }
            WiFiClient probe;
            bool reachable = probe.connect(terminalActiveHost.c_str(), terminalPort, 300);
            probe.stop();
            if (reachable) {
                waitingForSsh = busy = false;
                terminalInput = terminalUser; terminalMode = TerminalMode::Username; draw();
            }
        }
        delay(20); return;
    }
    backupRoute.tick(backupRequested, connected, atHome());
    static BackupRoute::State previousRouteState = BackupRoute::Idle;
    if (backupRoute.state.load() != previousRouteState) {
        previousRouteState = backupRoute.state.load(); status = backupRoute.message(); draw();
    }
    if (connected != wasConnected) { wasConnected = connected; draw(); }
    if (confirming && millis() - confirmAt > 10000) { confirming = connectAfterWake = false; draw(); }
    if (ready && !busy && M5Cardputer.Keyboard.isChange() && M5Cardputer.Keyboard.isPressed()) {
        auto &keys = M5Cardputer.Keyboard.keysState();
        if (wifiEdit != WifiEdit::None) {
            size_t limit = wifiEdit == WifiEdit::Ssid ? 32 : 63;
            for (char c : keys.word) {
                // Note: v/V bridge-selection belongs in the main-menu branch below;
                // handling it here would corrupt SSID/password input by swallowing
                // 'v'/'V' characters instead of appending them.
                if (c >= 32 && c <= 126 && wifiInput.length() < limit) wifiInput += c;
            }
            if (keys.del && !wifiInput.isEmpty()) wifiInput.remove(wifiInput.length() - 1);
            if (keys.enter) {
                if (wifiEdit == WifiEdit::Ssid && !wifiInput.isEmpty()) {
                    nextSsid = wifiInput;
                    wifiInput = editingHome ? homePassword : editingHotspot ? hotspotPassword : password;
                    wifiEdit = WifiEdit::Password;
                } else if (wifiEdit == WifiEdit::Password) {
                    if ((!editingHome && nextSsid == homeSsid) || (!editingHotspot && nextSsid == hotspotSsid) ||
                        ((editingHome || editingHotspot) && nextSsid == ssid)) {
                        status = "Saved Wi-Fi names must differ";
                    } else if (saveWifi()) {
                        WiFi.disconnect();
                        // The network selector reconnects to either saved profile.
                        status = "Wi-Fi saved; connecting...";
                    } else status = "Storage write failed; Wi-Fi not saved";
                    wifiInput = "";
                    wifiEdit = WifiEdit::None;
                }
            }
        } else if (confirming) {
            confirming = false;
            if (keys.enter && connected) {
                if (!backupRoute.usable(backupRequested, atHome())) {
                    status = "Backup not ready; check VPN setup"; draw(); return;
                }
                activeHost = (atHome() || backupRequested) && !homeHost.isEmpty() ? homeHost : host;
                status = "Connecting securely...";
                busy = true;
                if (xTaskCreate(wakeTask, "wake-ssh", 24576, nullptr, 1, nullptr) != pdPASS) {
                    busy = connectAfterWake = false; status = "Not enough memory for SSH task";
                }
            } else connectAfterWake = false;
        } else {
            for (char c : keys.word) {
                if ((c == 'l' || c == 'L') && vault.unlocked) {
                    status = "Locking; restart requires passphrase"; draw(); delay(100); ESP.restart();
                }
                if ((c == 'k' || c == 'K') && vault.unlocked) {
                    status = backupVaultToSd() ? "Encrypted SD backup saved" : "Backup failed; check SD card"; break;
                }
                if ((c == 'b' || c == 'B') && BackupRoute::compiled()) {
                    if (!vault.unlocked) status = "Encrypt storage before direct VPN";
                    else if (!backupRoute.configured) status = "Import backup_wg configuration first";
                    else {
                        auto routeState = backupRoute.state.load();
                        if (routeState != BackupRoute::Failed && routeState != BackupRoute::Lost) backupRequested = !backupRequested;
                        status = "Restarting; unlock vault again"; draw(); delay(100); ESP.restart();
                    }
                    break;
                }
                if ((c == 'e' || c == 'E') && !vault.unlocked) {
                    vaultMode = VaultMode::NewPassphrase;
                    status = "Encrypt Wi-Fi, config and wake key";
                    clearPassword(vaultInput); clearPassword(vaultNewPassphrase); break;
                }
                if (c == 'r' || c == 'R') {
                    rotation = rotation == 1 ? 3 : 1;
                    M5Cardputer.Display.setRotation(rotation);
                    break;
                }
                if (c == 's' || c == 'S' || c == 'h' || c == 'H' || c == 'n' || c == 'N') {
                    editingHome = c == 'h' || c == 'H';
                    editingHotspot = c == 'n' || c == 'N';
                    wifiEdit = WifiEdit::Ssid;
                    wifiInput = editingHome ? homeSsid : editingHotspot ? hotspotSsid : ssid;
                    break;
                }
                if (c == 't' || c == 'T') {
                    if (!connected) status = "Wi-Fi offline";
                    else if (!backupRoute.usable(backupRequested, atHome())) status = "Backup not ready; check VPN setup";
                    else if (!terminalPin.startsWith("SHA256:") || terminalPin.length() != 50) {
                        status = "Set trusted terminal_fingerprint first";
                    } else {
                        watchdogActiveHost = atHome() || backupRequested ? watchdogClient.homeHost : watchdogClient.awayHost;
                        terminalActiveHost = atHome() || backupRequested || watchdogSelected ? terminalHost : terminalAwayHost;
                        terminalInput = terminalUser;
                        terminalMode = TerminalMode::Username;
                    }
                    break;
                }
                if (!confirming && (c == 'v' || c == 'V') && !watchdogProbeBusy.load()) {
                    if (!vault.unlocked) status = "Encrypt storage before bridge setup";
                    else if (!watchdogClient.configured) status = "Provision watchdog bridge key first";
                    else {
                        configDoc["watchdog_bridge_enabled"] = !watchdogSelected;
                        if (vault.save(configDoc)) {
                            watchdogSelected = !watchdogSelected;
                            status = watchdogSelected ? "Watchdog wake/SSH bridge selected" : "Helper wake/direct SSH selected";
                        } else { configDoc["watchdog_bridge_enabled"] = watchdogSelected; status = "Route save failed"; }
                    }
                    break;
                }
                if (c != 'w' && c != 'W' && c != 'a' && c != 'A') continue;
                if (!connected) status = "Wi-Fi offline; check wake.json";
                else if (!backupRoute.usable(backupRequested, atHome())) status = "Backup not ready; check VPN setup";
                else if ((c == 'a' || c == 'A') && (!terminalPin.startsWith("SHA256:") || terminalPin.length() != 50))
                    status = "Set trusted terminal_fingerprint first";
                else {
                    connectAfterWake = c == 'a' || c == 'A';
                    watchdogActiveHost = atHome() || backupRequested ? watchdogClient.homeHost : watchdogClient.awayHost;
                    terminalActiveHost = atHome() || backupRequested || watchdogSelected ? terminalHost : terminalAwayHost;
                    confirming = true; confirmAt = millis();
                }
            }
        }
        draw();
    }
    delay(20);
}
