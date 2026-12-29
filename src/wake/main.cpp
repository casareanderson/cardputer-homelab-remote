// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

#include <M5Cardputer.h>
#include <WiFi.h>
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
#include <esp_heap_caps.h>
#include "monitors.h"
#include "device_log.h"
#include "terminal_screen.h"
#include "credential_vault.h"
#include "wifi_picker.h"
#include <functional>
#include <lwip/sockets.h>
#include "backup_route.h"
#include "watchdog_client.h"
#include "gate.h"
#include "updater.h"
#include <esp_sleep.h>
#include <esp_partition.h>

// Legacy SD import remains available until the user creates an internal vault.
static CredentialVault vault;
static JsonDocument configDoc;
// Unlock: PIN.  Recovery: recovery code.  Legacy: v1 passphrase (internal).
// Import: wake.vault from SD (v1 passphrase or v2 recovery code).
// ShowRecovery -> NewPin -> ConfirmPin create or convert a vault.
enum class VaultMode { Off, Unlock, Recovery, Legacy, Import, ShowRecovery, NewPin, ConfirmPin, CheckPin };
static VaultMode vaultMode = VaultMode::Off;
static String vaultInput, vaultNewPin, recoveryCode;
static bool vaultFromSdPlaintext = false;   // remove wake.json/key from SD once sealed
// In-session changes from Settings > Security (vault already unlocked).
static bool changingPin = false, rotatingRecovery = false, rotatingViaPasskey = false;
static uint32_t lastActivity = 0;
static bool recoveryProved = false;   // the recovery code was entered this session
static bool sdImportWaiting = false;  // SD files found while the phone lock is on
static uint32_t unlockAfter = 0;
static unsigned int unlockFailures = 0;
static bool sdAvailable = false;
static std::vector<uint8_t> importVault;
static String ssid, password, host, user, fingerprint, privateKey;
// Wi-Fi SSID max is 32 bytes per IEEE 802.11.
static constexpr size_t CARDPUTER_HOME_SSID_MAX = 33; // 32-byte SSID plus NUL
static constexpr size_t MAX_PASS_LEN = 64;            // 63-byte password plus NUL
struct HomeEntry { char ssid[CARDPUTER_HOME_SSID_MAX] = {}, password[MAX_PASS_LEN] = {}; };
static constexpr int MAX_HOME_ENTRIES = 8;
static HomeEntry homeEntries[MAX_HOME_ENTRIES];
static int homeCount = 0;
static bool legacyHome = true;   // set false once migrated to new format
static String homeHost, activeHost;
static String terminalHost, terminalAwayHost, terminalUser, terminalPin;
// Agent Chat: an SSH session to a dedicated account whose forced command is a
// menu of AI command-line tools (see examples/agent-chat.sh).
static String agentUser = "agent-chat";
static String sessionUser;   // the account the running terminal session logs in as
static String terminalPassword, terminalActiveHost;
// Optional dedicated key for the SSH terminal (vault: terminal_private_key).
static String terminalKey;
// SSH route for the terminal: "auto" (direct, else via the helper), "direct", "jump".
static String terminalRoute = "auto", jumpUser = "cardputer-jump";
// Display names: the machine that is woken / SSHed into, and the always-on
// helper that sends the wake packet and relays the jump. Set in the config.
static String serverName = "Server", helperName = "Helper";
static constexpr const char *APP_NAME = "LabLink";
static constexpr const char *APP_VERSION = "2026.12.18.3";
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
static WifiPicker picker;
static bool editingHome = false;
// On this Cardputer ADV, M5GFX rotation 0 is the upright landscape view
// (confirmed on hardware, 8 Dec 2026). R flips to rotation 2 (180 degrees).
static uint8_t rotation = 0;
// R flips the screen; the choice is kept in NVS so it survives reboots.
static void loadRotation() {
    Preferences p;
    if (p.begin("wake_ui", true)) { uint8_t r = p.getUChar("rot", 0); p.end(); rotation = r == 2 ? 2 : 0; }
}
static void toggleRotation() {
    rotation = rotation == 2 ? 0 : 2;
    M5Cardputer.Display.setRotation(rotation);
    Preferences p;
    if (p.begin("wake_ui", false)) { p.putUChar("rot", rotation); p.end(); }
    Log.printf("display: rotation %d saved (%dx%d)\n", int(rotation),
        int(M5Cardputer.Display.width()), int(M5Cardputer.Display.height()));
}
static unsigned int port = 22;
// WiFi scan state for H menu.
enum class ScanState { None, Scanning, ShowList } scanState = ScanState::None;
static bool scanForHotspot = false;
static bool scanForTravel = false;    // scan list opened from "+ Add travel router"
// (scanForHotspot: scan list opened from "Phone hotspot")
static constexpr int MAX_SCAN = 10;  // rows that fit below the title, plus "type name"
static String scanSsids[MAX_SCAN];   // strongest unique SSIDs (owned copies)
static uint8_t scanBssid[MAX_SCAN][6];
static int32_t scanChannel[MAX_SCAN], scanRssi[MAX_SCAN];
// Picked from the scan, waiting for a password and/or the Home question.
static uint8_t pendingBssid[6];
static int32_t pendingChannel = 0;
static bool joinAfterSave = false, askHomeAfterPassword = false;
static String pendingPassword;
static int netKind(const String &name);
static int scanCount = 0, selectedIndex = -1;
RTC_NOINIT_ATTR static uint32_t backupRequested;
// Away VPN: bring WireGuard up automatically on networks that are neither Home
// nor the travel router (which already has NetBird), e.g. a phone hotspot.
static bool awayVpnAuto = true;
RTC_NOINIT_ATTR static uint32_t backupMagic;
static BackupRoute backupRoute;
static String hotspotSsid, hotspotPassword;
static bool editingHotspot = false;
static WatchdogClient watchdogClient;
static bool watchdogSelected = false;
static std::atomic<bool> watchdogProbeBusy{false};
static String watchdogActiveHost;
static bool homeNetworkRequested = false;
static bool atHome();
static bool vpnWanted() {
    if (backupRequested) return true;
    if (!awayVpnAuto || !BackupRoute::compiled() || !backupRoute.configured) return false;
    if (WiFi.status() != WL_CONNECTED || atHome()) return false;
    return ssid.isEmpty() || WiFi.SSID() != ssid;
}
static uint32_t lastAttempt = 0;   // last H-menu scan; 10 s apart unless forced

// This M5Cardputer release reports the backspace key as `backspace`; `del` is
// only set for Fn+backspace. Accept either wherever text is erased.
static bool erasePressed(const Keyboard_Class::KeysState &keys) { return keys.del || keys.backspace; }

// While Fn is held the library leaves keys.word empty, so Fn+letter chords
// (Fn+Q, Fn+R, ...) are read from the physical key positions instead.
static std::vector<char> pressedChars(const Keyboard_Class::KeysState &keys) {
    if (!keys.fn) return keys.word;
    std::vector<char> letters;
    for (const auto &position : M5Cardputer.Keyboard.keyList()) {
        char value = M5Cardputer.Keyboard.getKeyValue(position).value_first;
        if (value >= 'a' && value <= 'z') letters.push_back(value);
    }
    return letters;
}

// Matches any saved Home Wi-Fi by exact SSID (case-sensitive).
static bool atHome() {
    if (WiFi.status() != WL_CONNECTED) return false;
    String currentSsid = WiFi.SSID();
    for (int i = 0; i < homeCount; ++i) {
        if (homeEntries[i].ssid[0] && String(homeEntries[i].ssid) == currentSsid) return true;
    }
    return false;
}

// Return pointer to first active home entry, or nullptr.
static const char *activeHomeSsid() {
    for (int i = 0; i < homeCount; ++i)
        if (homeEntries[i].ssid[0]) return homeEntries[i].ssid;
    return nullptr;
}
static const char *activeHomePassword() {
    for (int i = 0; i < homeCount; ++i)
        if (homeEntries[i].ssid[0]) return homeEntries[i].password;
    return "";
}
static bool isHomeSsid(const String &candidate) {
    for (int i = 0; i < homeCount; ++i)
        if (homeEntries[i].ssid[0] && candidate == homeEntries[i].ssid) return true;
    return false;
}

// Migrate legacy home_wifi_ssid/password into the entries array.
static void migrateLegacyHome(String legacySsid, String legacyPw) {
    if (legacySsid.isEmpty()) return;
    memset(homeEntries[0].ssid, 0, sizeof(homeEntries[0].ssid));
    memset(homeEntries[0].password, 0, sizeof(homeEntries[0].password));
    strncpy(homeEntries[0].ssid, legacySsid.c_str(), sizeof(homeEntries[0].ssid) - 1);
    strncpy(homeEntries[0].password, legacyPw.c_str(), sizeof(homeEntries[0].password) - 1);
    homeCount = 1; legacyHome = true;
}

// Load home_entries[] from JSON (new format).
static void loadHomeEntries(JsonDocument &doc) {
    memset(homeEntries, 0, sizeof(homeEntries));
    homeCount = 0;
    JsonArray arr = doc["home_entries"].as<JsonArray>();
    int idx = 0;
    for (JsonVariant v : arr) {
        if (idx >= MAX_HOME_ENTRIES) break;
        String ss = v["ssid"].as<String>();
        String pw = v["password"].as<String>();
        if (ss.isEmpty()) continue;
        if (ss.length() > 32 || pw.length() > 63) continue;
        memset(homeEntries[idx].ssid, 0, sizeof(homeEntries[idx].ssid));
        memset(homeEntries[idx].password, 0, sizeof(homeEntries[idx].password));
        strncpy(homeEntries[idx].ssid, ss.c_str(), sizeof(homeEntries[idx].ssid) - 1);
        strncpy(homeEntries[idx].password, pw.c_str(), sizeof(homeEntries[idx].password) - 1);
        ++idx;
    }
    homeCount = idx;
    // Also accept a single legacy entry as fallback.
    if (homeCount == 0) {
        migrateLegacyHome(doc["home_wifi_ssid"] | "", doc["home_wifi_password"] | "");
    } else {
        legacyHome = false;
    }
}

// Saved networks switched off (not auto-joined). Names only, kept in NVS.
static std::vector<String> offNets;
static bool offLoaded = false;
static bool netOff(const String &name) {
    if (!offLoaded) {
        offLoaded = true;
        Preferences p;
        if (p.begin("wake_wifi", true)) {
            String all = p.getString("off", "");
            p.end();
            int start = 0;
            while (start < int(all.length())) {
                int end = all.indexOf('\n', start); if (end < 0) end = all.length();
                if (end > start) offNets.push_back(all.substring(start, end));
                start = end + 1;
            }
        }
    }
    for (auto &n : offNets) if (n == name) return true;
    return false;
}
static void setNetOff(const String &name, bool off) {
    netOff(name);
    offNets.erase(std::remove(offNets.begin(), offNets.end(), name), offNets.end());
    if (off) offNets.push_back(name);
    String all; for (auto &n : offNets) { all += n; all += '\n'; }
    Preferences p; if (p.begin("wake_wifi", false)) { p.putString("off", all); p.end(); }
}

static void configureNetworks() {
    picker.clear();
    for (int i = 0; i < homeCount; ++i) if (!netOff(homeEntries[i].ssid)) picker.add(homeEntries[i].ssid, homeEntries[i].password, true);
    if (!netOff(ssid)) picker.add(ssid.c_str(), password.c_str(), false);
    if (!netOff(hotspotSsid)) picker.add(hotspotSsid.c_str(), hotspotPassword.c_str(), false);
#if defined(CARDPUTER_DEBUG_WIFI_SSID) && defined(CARDPUTER_DEBUG_WIFI_PSWD)
    picker.add(CARDPUTER_DEBUG_WIFI_SSID, CARDPUTER_DEBUG_WIFI_PSWD, true);
#endif
}
static QueueHandle_t results;
static bool ready = false, busy = false, confirming = false;
static bool connectAfterWake = false, waitingForSsh = false;
static uint32_t waitStarted = 0, lastProbe = 0;
static uint32_t confirmAt = 0;
static String status = "Starting";
// Passkey gate: config from the vault, approval flow, approved access (RAM only).
static gate::Config gateConfig;
static gate::Flow gateFlow;
static gate::Access gateAccess;
static updater::Updater updates;          // signed updates from GitHub releases
static bool gateAskWhenOnline = false;   // ask once the network is up after unlock
static bool gateSkipped = false;         // owner cancelled: use the stored keys until next unlock
static bool gateRequired = false;        // vault "gate_required": nothing works until the phone approves
static std::atomic<bool> gateCertLoginOk{false};   // a server accepted the passkey certificate this session
static bool gateLocked() { return gateRequired && gateConfig.configured && !gateAccess.active(); }
enum class WifiEdit { None, Ssid, Password, AskHome };
static WifiEdit wifiEdit = WifiEdit::None;
static String wifiInput, nextSsid;
struct Result { char message[96]; bool accepted; bool probe; };

// Jobs for the wake helper (one at a time, guarded by `busy`): wake a
// machine, fetch its allowlist, or reboot a Proxmox VM. The device only sends
// names; MACs, VM IDs and the Proxmox token stay on the helper host.
enum class HelperJob : uint8_t { Wake, List, Reboot, Status, Monitors };
static HelperJob helperJob = HelperJob::Wake;
static String helperTarget, helperLabel;   // empty target: the default machine ("wake-homelab")
static String helperListReply;             // raw "list" output, read after the result arrives
struct Target { String name, label; bool vm; };
static std::vector<Target> targets;        // the helper's allowlist; RAM only, gone at lock
// Update status per host/guest, from "status". Values are digits or "-".
struct BoxStatus { String name, label, pending, security, days; bool rebootable, rebootNeeded; };
static std::vector<BoxStatus> boxes;       // RAM only
static uint32_t boxesAt = 0;               // millis() when fetched
// Uptime Kuma, from "monitors". RAM only.
static std::vector<monitors::Entry> kuma, kumaAlerts;
static std::vector<monitors::Box> kumaBoxes;
static monitors::Entry kumaCheck;          // the check opened on the Check screen
static monitors::Box kumaBox;              // and its box: copies, so a refresh can't swap them
static uint32_t kumaAt = 0, kumaTried = 0; // millis() of the last good answer, and of the last try
static constexpr uint32_t KUMA_REFRESH_MS = 60000;

static bool digitsOrDash(const String &v) {
    if (v == "-") return true;
    if (v.isEmpty() || v.length() > 5) return false;
    for (char c : v) if (c < '0' || c > '9') return false;
    return true;
}

// Parse "STATUS 1" / "U name rebootable pending security reboot days label" / "END".
static bool parseStatus(const String &text, std::vector<BoxStatus> &out) {
    out.clear();
    bool header = false, end = false;
    int start = 0;
    while (start < int(text.length()) && !end) {
        int nl = text.indexOf('\n', start);
        if (nl < 0) nl = text.length();
        String line = text.substring(start, nl); line.trim(); start = nl + 1;
        if (line.isEmpty()) continue;
        if (!header) { if (line != "STATUS 1") return false; header = true; continue; }
        if (line == "END") { end = true; continue; }
        if (!line.startsWith("U ") || out.size() >= 24) return false;
        // Six fields, then the label (which may contain spaces).
        String f[6]; int pos = 2;
        for (int i = 0; i < 6; ++i) {
            int sp = line.indexOf(' ', pos);
            if (sp < 0) { out.clear(); return false; }
            f[i] = line.substring(pos, sp); pos = sp + 1;
        }
        String label = line.substring(pos);
        for (char ch : f[0]) if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-')) { out.clear(); return false; }
        for (char ch : label) if (ch < 32 || ch > 126) { out.clear(); return false; }
        if (f[0].isEmpty() || f[0].length() > 32 || (f[1] != "0" && f[1] != "1") ||
            !digitsOrDash(f[2]) || !digitsOrDash(f[3]) || !digitsOrDash(f[5]) ||
            (f[4] != "0" && f[4] != "1" && f[4] != "-") || label.isEmpty()) { out.clear(); return false; }
        out.push_back({f[0], label.substring(0, 24), f[2], f[3], f[5], f[1] == "1", f[4] == "1"});
    }
    if (!header || !end) out.clear();
    return header && end;
}

// Parse "LIST 1" / "M name label" / "V name label" / "END". All or nothing.
static bool parseTargets(const String &text, std::vector<Target> &out) {
    out.clear();
    bool header = false, end = false;
    int start = 0;
    while (start < int(text.length()) && !end) {
        int nl = text.indexOf('\n', start);
        if (nl < 0) nl = text.length();
        String line = text.substring(start, nl); line.trim(); start = nl + 1;
        if (line.isEmpty()) continue;
        if (!header) { if (line != "LIST 1") return false; header = true; continue; }
        if (line == "END") { end = true; continue; }
        if (line.length() < 3 || (line[0] != 'M' && line[0] != 'V') || line[1] != ' ' || out.size() >= 16) return false;
        int sp = line.indexOf(' ', 2);
        String name = sp < 0 ? line.substring(2) : line.substring(2, sp);
        String label = sp < 0 ? name : line.substring(sp + 1);
        if (name.isEmpty() || name.length() > 32) return false;
        for (char ch : name) if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-')) return false;
        for (char ch : label) if (ch < 32 || ch > 126) return false;
        if (label.length() > 24) label = label.substring(0, 24);
        out.push_back({name, label, line[0] == 'V'});
    }
    if (!header || !end) out.clear();
    return header && end;
}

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

// ---- LabLink look: black and white, bold monospace like the logo -------------
// Colour carries meaning only: green = it worked, red = it didn't. Everything
// else is white on black, secondary text grey, and the selection is inverted.
namespace ui {
constexpr uint16_t BG = 0x0000, INK = 0xFFFF, DIM = 0x8410, LINE = 0x31A6, OK = 0x07E0, BAD = 0xF800;
static void body() { M5Cardputer.Display.setFont(&fonts::Font0); M5Cardputer.Display.setTextSize(1); }
static void bold() { M5Cardputer.Display.setFont(&fonts::FreeMonoBold9pt7b); M5Cardputer.Display.setTextSize(1); }
static void big() { M5Cardputer.Display.setFont(&fonts::FreeMonoBold12pt7b); M5Cardputer.Display.setTextSize(1); }
// Font0 has no bold: draw twice, one pixel apart.
static void strong(int x, int y, const String &s, uint16_t c, uint16_t bg = BG) {
    auto &d = M5Cardputer.Display;
    body(); d.setTextColor(c, bg); d.setCursor(x, y); d.print(s);
    d.setTextColor(c); d.setCursor(x + 1, y); d.print(s);
}
static void text(int x, int y, const String &s, uint16_t c = INK) {
    auto &d = M5Cardputer.Display; d.setTextColor(c, BG); d.setCursor(x, y); d.print(s);
}
// Signal bars, right-aligned to x, 11 px wide and 8 px high.
static void bars(int x, int y, int rssi, uint16_t c) {
    auto &d = M5Cardputer.Display;
    const int full = net::signalBars(rssi);
    for (int i = 0; i < 4; ++i) {
        const int h = i < full ? 2 + i * 2 : 1;
        d.fillRect(x - 11 + i * 3, y + 8 - h, 2, h, c);
    }
}
// Shorten to fit, in the current font.
static String fit(String s, int width) {
    auto &d = M5Cardputer.Display;
    if (d.textWidth(s) <= width) return s;
    while (s.length() > 1 && d.textWidth(s + "~") > width) s.remove(s.length() - 1);
    return s + "~";
}
// Status line colour from the message itself.
static uint16_t tone(const String &s) {
    String m = s; m.toLowerCase();
    static const char *neutral[] = {"unchanged", "kept", "cancel", "not encrypted"};
    static const char *bad[] = {"fail", "invalid", "missing", "cannot", "could not", "not enough", "doesn't", "differ",
        "weak", "erased", "check ", "not ready", "not configured", "not verified", "offline", "oversized", "duplicate", "maximum",
        "wrong", "refused", "denied", "timed out", "no answer", "not found", "not saved", "must ", "error", "tries left"};
    static const char *good[] = {"saved", "changed", "pin set", "connected", "reachable", "awake", "sent", "done",
        "unlocked", "joined", "imported", "forgot "};
    for (auto w : neutral) if (m.indexOf(w) >= 0) return INK;
    if (m.startsWith("no ")) return BAD;
    for (auto w : bad) if (m.indexOf(w) >= 0) return BAD;
    if (m.indexOf("waiting") >= 0) return INK;
    for (auto w : good) if (m.indexOf(w) >= 0) return OK;
    return INK;
}
}  // namespace ui

static void draw();
static bool gateLockScreen();
static void statusFooter(const char *hint);
static void drawHeader(const String &title);
static void drawFooter(const String &text, uint16_t colour);
static void drawMenu();
static void draw() {
    auto &d = M5Cardputer.Display;
    d.fillScreen(ui::BG);
    d.setCursor(0, 0);
    ui::body();
    const int L = 4;   // left margin
    if (vaultMode == VaultMode::Off && gateFlow.busy()) {
        ui::strong(L, 4, "APPROVE ACCESS", ui::INK);
        d.drawFastHLine(0, 15, d.width(), ui::LINE);
        if (gateFlow.state == gate::State::Pending) {
            d.qrcode(gateFlow.url, 2, 19, 98);
            ui::big();
            int y = 22, start = 0;
            for (int i = 0; i < 4; ++i) {
                int sp = gateFlow.words.indexOf(' ', start);
                String w = sp < 0 ? gateFlow.words.substring(start) : gateFlow.words.substring(start, sp);
                ui::text(108, y, w); y += 21; start = sp + 1;
            }
            int left = gateFlow.secondsLeft();
            ui::body();
            ui::text(108, 108, "Check words. " + String(left / 60) + ":" + (left % 60 < 10 ? "0" : "") + String(left % 60), ui::DIM);
            drawFooter(gateFlow.message + "  ` cancel", ui::INK);
        } else {
            ui::bold();
            ui::text(L, 40, gateFlow.message, gateFlow.state == gate::State::Approved ? ui::OK : ui::BAD);
            ui::body();
            if (gateFlow.state == gate::State::Approved) ui::text(L, 66, "Wake and SSH use it until it ends.", ui::DIM);
            else ui::text(L, 66, "Stored keys still work if accepted.", ui::DIM);
            drawFooter("ENTER close   R retry", ui::INK);
        }
        return;
    }
    if (vaultMode == VaultMode::Off && gateLockScreen()) {
        ui::strong(L, 4, "PHONE APPROVAL NEEDED", ui::INK);
        d.drawFastHLine(0, 15, d.width(), ui::LINE);
        ui::bold();
        ui::text(L, 30, "ENTER  ask phone");
        ui::text(L, 52, "W      Wi-Fi");
        ui::text(L, 74, "L      lock");
        ui::body();
        ui::text(L, 100, WiFi.status() == WL_CONNECTED ? "Online: " + WiFi.SSID() : String("Offline: pick Wi-Fi with W"), ui::DIM);
        statusFooter("Approve on your phone to continue");
        return;
    }
    if (vaultMode != VaultMode::Off) {
        if (vaultMode == VaultMode::ShowRecovery) {
            String shown = CredentialVault::formatCode(recoveryCode);
            d.qrcode(shown, 110, 2, 128, 3);
            ui::strong(L, 4, "RECOVERY CODE", ui::INK);
            ui::body();
            for (int i = 0; i < 4; ++i) ui::text(L, 18 + i * 10, shown.substring(i * 10, i * 10 + 9));
            ui::text(L, 62, "Scan or copy into", ui::DIM);
            ui::text(L, 72, "password manager.", ui::DIM);
            ui::text(L, 88, "Type last 4 chars:");
            ui::bold(); ui::text(L, 98, vaultInput + "_");
            ui::body(); ui::text(L, 124, status, ui::tone(status));
            return;
        }
        const bool importV1 = vaultMode == VaultMode::Import && CredentialVault::isV1Blob(importVault);
        ui::bold();
        ui::text(L, 6, vaultMode == VaultMode::Unlock ? "Enter PIN" : vaultMode == VaultMode::CheckPin ? "Current PIN" :
            vaultMode == VaultMode::NewPin ? "New PIN" : vaultMode == VaultMode::ConfirmPin ? "Repeat PIN" :
            vaultMode == VaultMode::Legacy || importV1 ? "Passphrase" : "Recovery code");
        ui::body();
        const char *sub = vaultMode == VaultMode::NewPin ? "8-12 digits; 10+ is much stronger" :
            vaultMode == VaultMode::Import ? "Import wake.vault from SD" :
            vaultMode == VaultMode::Legacy ? "Old vault; converted to PIN next" : "";
        if (*sub) ui::text(L, 28, sub, ui::DIM);
        bool secret = vaultMode != VaultMode::Recovery && !(vaultMode == VaultMode::Import && !importV1);
        String shown;
        for (size_t i = 0; i < vaultInput.length(); ++i) shown += secret ? '*' : vaultInput[i];
        ui::big(); ui::text(L, 46, shown + "_");
        ui::body();
        int y = 84;
        if (!status.isEmpty()) { ui::text(L, y, status, ui::tone(status)); y += 12; }
        if (vaultMode == VaultMode::Unlock) {
            uint8_t fails = vault.failures();
            if (fails) ui::text(L, y, String(int(CredentialVault::maxPinFailures - fails)) + " tries left before PIN is erased", ui::BAD);
            drawFooter("ENTER unlock   Fn+R recovery code", ui::DIM);
        } else if (vaultMode == VaultMode::Import && !importV1) {
            drawFooter("ENTER next   Fn+P passkey", ui::DIM);
        } else drawFooter(vaultFromSdPlaintext || changingPin || (rotatingRecovery && vaultMode == VaultMode::CheckPin) ? "ENTER next   Fn+Q cancel" : "ENTER next", ui::DIM);
        return;
    }
    if (terminalMode != TerminalMode::Off) {
        if (terminalMode == TerminalMode::Username || terminalMode == TerminalMode::Password) {
            drawHeader("SSH " + terminalActiveHost);
            const bool pw = terminalMode == TerminalMode::Password;
            ui::text(L, 24, pw ? "Password (not saved)" : "Username", ui::DIM);
            String shown;
            if (pw) { for (size_t i = 0; i < terminalInput.length(); ++i) shown += '*'; } else shown = terminalInput;
            ui::big(); ui::text(L, 40, shown + "_"); ui::body();
            drawFooter("ENTER next   Fn+Q cancel", ui::DIM);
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
            d.setTextSize(1); d.setTextColor(ui::DIM, ui::BG); d.setCursor(0, 112);
            if (terminalScreen.reviewOffset) d.println("History: Fn+U/D scroll; ENTER: live");
            else d.println(terminalMode == TerminalMode::Closed ? "SSH closed. ENTER: home" : "Fn: Q close F font U/D history R rotate");
        }
        return;
    }
    if (scanState == ScanState::ShowList) {
        drawHeader(scanForHotspot ? "Choose hotspot" : scanForTravel ? "Choose travel router" : "Choose Wi-Fi");
        const int top = 17, rowH = 11, visible = (d.height() - 13 - top) / rowH, rows = scanCount + 1;
        int first = selectedIndex >= visible ? selectedIndex - visible + 1 : 0;
        if (scanCount <= 0) ui::text(L, top + 2 + rowH, "No networks found; H rescans", ui::DIM);
        for (int k = 0; k < visible && first + k < rows && first + k <= MAX_SCAN; ++k) {
            const int i = first + k, y = top + k * rowH;
            const bool chosen = i == selectedIndex, typed = i == scanCount;
            const uint16_t fg = chosen ? ui::BG : typed ? ui::DIM : ui::INK, bg = chosen ? ui::INK : ui::BG;
            if (chosen) d.fillRect(2, y, d.width() - 4, rowH - 1, ui::INK);
            String row = typed ? String("+ Type network name") : scanSsids[i];
            d.setTextColor(fg, bg); d.setCursor(L + 2, y + 1); d.print(ui::fit(row, 160));
            if (!typed) {
                const uint16_t side = chosen ? ui::BG : ui::DIM;
                ui::bars(d.width() - 6, y, scanRssi[i], side);
                String tag = WiFi.status() == WL_CONNECTED && WiFi.SSID() == scanSsids[i] ? "joined" :
                    netKind(scanSsids[i]) >= 0 ? "saved" : "";
                d.setTextColor(side, bg); d.setCursor(d.width() - 22 - d.textWidth(tag), y + 1); d.print(tag);
            }
        }
        drawFooter("; . move  ENTER pick  H rescan  ` back", ui::DIM);
        return;
    }
    if (wifiEdit != WifiEdit::None) {
        drawHeader("Wi-Fi setup");
        if (wifiEdit == WifiEdit::AskHome) {
            ui::text(L, 20, "Is this your home network?", ui::DIM);
            ui::bold(); ui::text(L, 32, nextSsid); ui::body();
            ui::strong(L, 62, "Y", ui::INK); ui::text(L + 14, 62, "home: no VPN needed");
            ui::strong(L, 78, "N", ui::INK); ui::text(L + 14, 78, "away: hotspot, hotel...");
            ui::text(L + 14, 88, "the away VPN can start", ui::DIM);
            // There is one away slot: say so before it is overwritten.
            if (!hotspotSsid.isEmpty() && hotspotSsid != nextSsid)
                ui::text(L + 14, 100, ui::fit("replaces " + hotspotSsid, d.width() - L - 18), ui::BAD);
            drawFooter("Y / N   ` cancel", ui::DIM);
            return;
        }
        const char *kind = editingHome ? "Home" : editingHotspot ? "Phone hotspot" : "Travel router";
        if (wifiEdit == WifiEdit::Ssid) ui::text(L, 22, String("Step 1 of 2: ") + kind + " Wi-Fi name", ui::DIM);
        else {
            ui::text(L, 22, "Step 2 of 2: password for", ui::DIM);
            ui::strong(L, 34, nextSsid, ui::INK);
        }
        // Shown in clear: a typo is the commonest reason a join fails.
        ui::bold(); ui::text(L, 52, wifiInput + "_"); ui::body();
        drawFooter(wifiEdit == WifiEdit::Ssid ? "ENTER next   DEL erase   ` cancel" : "ENTER save   DEL erase   ` cancel", ui::DIM);
        return;
    }
    drawMenu();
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
    hotspotSsid = doc["hotspot_wifi_ssid"] | "";
    hotspotPassword = doc["hotspot_wifi_password"] | "";
    loadHomeEntries(doc);
    backupRoute.load(doc["backup_wg"].as<JsonVariantConst>());
    gateConfig.load(doc["gate"].as<JsonVariantConst>());
    gateRequired = gateConfig.configured && (doc["gate_required"] | false);
    homeHost = doc["home_ssh_host"] | "";
    terminalHost = doc["terminal_host"] | "";
    terminalAwayHost = doc["terminal_away_host"] | terminalHost;
    terminalUser = doc["terminal_user"] | "";
    agentUser = doc["agent_user"] | "agent-chat";
    terminalKey = doc["terminal_private_key"] | "";
    terminalRoute = doc["terminal_route"] | "auto";
    if (terminalRoute != "direct" && terminalRoute != "jump") terminalRoute = "auto";
    serverName = doc["server_name"] | "Server";
    helperName = doc["helper_name"] | "Helper";
    if (serverName.isEmpty()) serverName = "Server";
    if (helperName.isEmpty()) helperName = "Helper";
    jumpUser = doc["jump_user"] | "cardputer-jump";
    awayVpnAuto = String(doc["away_vpn"] | "auto") != "off";
    terminalPin = doc["terminal_fingerprint"] | "";
    int configuredTerminalPort = doc["terminal_port"] | 22;
    if (terminalHost.isEmpty() || terminalAwayHost.isEmpty() ||
        configuredTerminalPort < 1 || configuredTerminalPort > 65535) {
        status = "Check terminal host / port"; return false;
    }
    terminalPort = configuredTerminalPort;
    // Validate Wi-Fi entries: max-length (SSID ≤32, password ≤63), uniqueness across profiles.
    // Travel and hotspot must differ from each other.
    if (ssid.length() > 32 || password.length() > 63 ||
        hotspotSsid.length() > 32 || hotspotPassword.length() > 63) {
        status = "Check Wi-Fi name/password length"; return false;
    }
    for (int i = 0; i < homeCount; ++i) {
        if (String(homeEntries[i].ssid).length() == 0 || String(homeEntries[i].ssid).length() > 32) {
            status = "Check home Wi-Fi SSID (max 32 chars)"; return false;
        }
        if (String(homeEntries[i].password).length() > 63) {
            status = "Check home Wi-Fi password (max 63 chars)"; return false;
        }
        const String entrySsid(homeEntries[i].ssid);
        if ((!ssid.isEmpty() && entrySsid == ssid) || (!hotspotSsid.isEmpty() && entrySsid == hotspotSsid)) {
            status = "Home, travel and hotspot names must differ"; return false;
        }
        for (int j = 0; j < i; ++j) if (entrySsid == String(homeEntries[j].ssid)) {
            status = "Duplicate Home Wi-Fi name"; return false;
        }
    }
    // Cross-profile uniqueness (case-sensitive): travel ≠ hotspot.
    host = doc["ssh_host"] | "";
    user = doc["ssh_user"] | "";
    fingerprint = doc["host_fingerprint"] | "";
    int configuredPort = doc["ssh_port"] | 22;
    if (host.isEmpty() || user.isEmpty() || configuredPort < 1 || configuredPort > 65535 ||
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
    // With the passkey gate the stored keys are optional ("Remove old keys").
    if ((privateKey.isEmpty() && !gateConfig.configured) || privateKey.length() > 8192) { status = "Invalid wake key"; return false; }
    if (!vault.unlocked && terminalKey.isEmpty()) {
        File tkey = SD.open("/terminal_key.pem");
        if (tkey && tkey.size() > 0 && tkey.size() <= 8192) { terminalKey = tkey.readString(); doc["terminal_private_key"] = terminalKey; }
        if (tkey) tkey.close();
    }
    return true;
}

// With the vault unlocked, wake_key.pem / terminal_key.pem placed on the SD
// card are moved into the encrypted vault and the plaintext files deleted.
// Anyone can put files on the card, so nothing is imported without a Y here. With
// Phone required on, the phone (or the recovery code) comes first: otherwise a
// planted gate.json could stand in for the real gate.
static bool sdImportAllowed() {
    std::vector<String> found;
    if (SD.exists("/wake_key.pem")) found.push_back("Wake SSH key");
    if (SD.exists("/terminal_key.pem")) found.push_back("Terminal SSH key");
    auto field = [](const char *path, const char *name) {
        JsonDocument doc; File file = SD.open(path);
        if (file && file.size() > 0 && file.size() <= 1024) deserializeJson(doc, file);
        if (file) file.close();
        String value = doc[name] | "unreadable";
        for (size_t i = 0; i < value.length(); ++i) if (value[i] < 32 || value[i] > 126) value.setCharAt(i, '?');
        return value;
    };
    if (SD.exists("/backup_wg.json")) found.push_back("VPN to " + field("/backup_wg.json", "endpoint"));
    if (SD.exists("/gate.json")) found.push_back("Gate at " + field("/gate.json", "host"));
    sdImportWaiting = false;
    if (found.empty()) return false;
    if (gateLocked() && !recoveryProved) {
        sdImportWaiting = true; status = "SD files wait for phone approval";
        Log.println("vault: SD files not imported: phone approval needed first");
        return false;
    }
    auto &d = M5Cardputer.Display;
    d.fillScreen(ui::BG); drawHeader("Import from SD?");
    int y = 20;
    for (auto &line : found) { ui::text(4, y, ui::fit(line, d.width() - 8)); y += 12; }
    ui::text(4, y + 6, "Replaces what is stored now.", ui::DIM);
    ui::text(4, y + 18, "Not yours? Press N.", ui::DIM);
    drawFooter("Y import   N keep mine", ui::DIM);
    bool yes = false;
    for (uint32_t started = millis(); millis() - started < 60000; delay(20)) {
        M5Cardputer.update();
        if (!(M5Cardputer.Keyboard.isChange() && M5Cardputer.Keyboard.isPressed())) continue;
        bool no = false;
        for (char c : M5Cardputer.Keyboard.keysState().word) { yes |= c == 'y' || c == 'Y'; no |= c == 'n' || c == 'N' || c == '`'; }
        if (yes || no) break;
    }
    lastActivity = millis();
    if (!yes) { status = "SD files not imported"; Log.println("vault: SD import declined"); }
    return yes;
}

static void importKeysFromSd() {
    if (!vault.unlocked) return;
    if (!sdAvailable) { SPI.begin(40, 39, 14, 12); sdAvailable = SD.begin(12, SPI, 25000000); }
    if (!sdAvailable || !sdImportAllowed()) return;
    struct { const char *path, *field, *label; String *target; } files[] = {
        {"/wake_key.pem", "wake_private_key", "Wake", &privateKey},
        {"/terminal_key.pem", "terminal_private_key", "Terminal", &terminalKey},
    };
    for (auto &f : files) {
        if (!SD.exists(f.path)) continue;
        File file = SD.open(f.path);
        String key = file && file.size() > 0 && file.size() <= 8192 ? file.readString() : String();
        if (file) file.close();
        ssh_key parsed = nullptr;
        if (!key.startsWith("-----BEGIN") ||
            ssh_pki_import_privkey_base64(key.c_str(), nullptr, nullptr, nullptr, &parsed) != SSH_OK) {
            if (parsed) ssh_key_free(parsed);
            Log.printf("vault: %s unreadable; not imported\n", f.path);
            status = String(f.path + 1) + " unreadable; not imported"; continue;
        }
        ssh_key_free(parsed);
        String old = configDoc[f.field] | "";
        configDoc[f.field] = key;
        if (!vault.save(configDoc)) {
            configDoc[f.field] = old; status = String(f.label) + " key import failed"; continue;
        }
        *f.target = key;
        bool removed = SD.remove(f.path);
        Log.printf("vault: %s imported, SD copy %s\n", f.path, removed ? "removed" : "NOT removed");
        status = removed ? String(f.label) + " SSH key imported" : String("Key imported; delete ") + (f.path + 1);
    }
    // Away VPN profile: /backup_wg.json holds the backup_wg object (address,
    // private_key, public_key, endpoint, port). Validated, sealed, then deleted.
    if (SD.exists("/backup_wg.json")) {
        File file = SD.open("/backup_wg.json");
        JsonDocument wg;
        bool parsed = file && file.size() > 0 && file.size() <= 1024 && !deserializeJson(wg, file);
        if (file) file.close();
        BackupRoute probe;
        if (!parsed || !probe.load(wg.as<JsonVariantConst>())) {
            Log.println("vault: /backup_wg.json invalid; not imported");
            status = "backup_wg.json invalid; not imported";
        } else {
            JsonDocument old; old.set(configDoc["backup_wg"]);
            configDoc["backup_wg"] = wg.as<JsonObjectConst>();
            if (!vault.save(configDoc)) {
                configDoc["backup_wg"] = old.as<JsonVariantConst>(); status = "VPN import failed";
            } else {
                backupRoute.load(configDoc["backup_wg"].as<JsonVariantConst>());
                bool removed = SD.remove("/backup_wg.json");
                Log.printf("vault: /backup_wg.json imported, SD copy %s\n", removed ? "removed" : "NOT removed");
                status = removed ? "Away VPN profile imported" : "VPN imported; delete backup_wg.json";
            }
        }
        wg.clear();
    }
    // Passkey gate: /gate.json holds the gate object (host, port, optional
    // address, device_id, device_name). No secrets; sealed like the rest.
    if (SD.exists("/gate.json")) {
        File file = SD.open("/gate.json");
        JsonDocument g;
        bool parsed = file && file.size() > 0 && file.size() <= 1024 && !deserializeJson(g, file);
        if (file) file.close();
        gate::Config probe;
        if (!parsed || !probe.load(g.as<JsonVariantConst>())) {
            status = "gate.json invalid; not imported";
        } else {
            JsonDocument old; old.set(configDoc["gate"]);
            configDoc["gate"] = g.as<JsonObjectConst>();
            if (!vault.save(configDoc)) {
                configDoc["gate"] = old.as<JsonVariantConst>(); status = "Gate import failed";
            } else {
                gateConfig.load(configDoc["gate"].as<JsonVariantConst>());
                bool removed = SD.remove("/gate.json");
                status = removed ? "Passkey gate imported" : "Gate imported; delete gate.json";
                gateAskWhenOnline = true;
            }
        }
    }
}

// Public-key login: the passkey certificate first (when approved), then the
// stored key while servers still accept it. profile: 0 terminal, 1 wake.
static int authPublicKey(ssh_session session, int profile, const String &storedPem, const char *label) {
    int rc = SSH_AUTH_DENIED;
    if (gateAccess.active() && !gateAccess.certs[profile].isEmpty()) {
        ssh_key key = nullptr, cert = nullptr;
        String line = gateAccess.certs[profile];
        int a = line.indexOf(' '), b = line.indexOf(' ', a + 1);
        String b64 = b < 0 ? line.substring(a + 1) : line.substring(a + 1, b);
        if (ssh_pki_import_privkey_base64(gateAccess.keyPem.c_str(), nullptr, nullptr, nullptr, &key) == SSH_OK &&
            ssh_pki_import_cert_base64(b64.c_str(), SSH_KEYTYPE_ED25519_CERT01, &cert) == SSH_OK &&
            ssh_pki_copy_cert_to_privkey(cert, key) == SSH_OK)
            rc = ssh_userauth_publickey(session, nullptr, key);
        else rc = SSH_AUTH_ERROR;
        Log.printf("%s: passkey certificate login %s\n", label, rc == SSH_AUTH_SUCCESS ? "ok" : ssh_get_error(session));
        if (cert) ssh_key_free(cert);
        if (key) ssh_key_free(key);
        if (rc == SSH_AUTH_SUCCESS) { gateCertLoginOk.store(true); return rc; }
    }
    if (storedPem.isEmpty() || gateRequired) return rc;   // phone required: no stored-key fallback
    ssh_key key = nullptr;
    rc = ssh_pki_import_privkey_base64(storedPem.c_str(), nullptr, nullptr, nullptr, &key) == SSH_OK
        ? ssh_userauth_publickey(session, nullptr, key) : SSH_AUTH_ERROR;
    if (key) ssh_key_free(key);
    Log.printf("%s: stored key login %s\n", label, rc == SSH_AUTH_SUCCESS ? "ok" : ssh_get_error(session));
    return rc;
}

// True when the caller must stop: an approval was started, or it could not be
// started and Phone required is on.
static bool gateNeedsApproval() {
    if (!gateConfig.configured || gateAccess.active() || (gateSkipped && !gateRequired)) return false;
    status = "Asking the gate...";
    draw();
    gateFlow.start(gateConfig);
    if (gateFlow.state == gate::State::Failed) { status = gateFlow.message; gateFlow.reset(); return gateLocked(); }
    return true;
}

// Keep non-Wi-Fi settings and key material unchanged during keyboard setup.
static bool saveWifi() {
    bool conflicts = editingHome
        ? (nextSsid == ssid || (!hotspotSsid.isEmpty() && nextSsid == hotspotSsid))
        : (isHomeSsid(nextSsid) || (editingHotspot ? nextSsid == ssid : nextSsid == hotspotSsid));
    if (conflicts) { status = "Home, travel and hotspot names must differ"; return false; }
    if (vault.unlocked) {
        // Hotspot / travel edits remain single-field updates.
        if (!editingHome && !editingHotspot) {
            const char *nameKey = "wifi_ssid", *passwordKey = "wifi_password";
            if (nextSsid == ssid && wifiInput == password) { status = "Unchanged"; return false; }
            String oldName = configDoc[nameKey] | "", oldPassword = configDoc[passwordKey] | "";
            configDoc[nameKey] = nextSsid; configDoc[passwordKey] = wifiInput;
            if (!vault.save(configDoc)) {
                configDoc[nameKey] = oldName; configDoc[passwordKey] = oldPassword;
                return false;
            }
            ssid = nextSsid; password = wifiInput;
            configureNetworks();
            return true;
        }
        if (editingHotspot) {
            const char *nameKey = "hotspot_wifi_ssid", *passwordKey = "hotspot_wifi_password";
            if (nextSsid == hotspotSsid && wifiInput == hotspotPassword) { status = "Unchanged"; return false; }
            String oldName = configDoc[nameKey] | "", oldPassword = configDoc[passwordKey] | "";
            configDoc[nameKey] = nextSsid; configDoc[passwordKey] = wifiInput;
            if (!vault.save(configDoc)) {
                configDoc[nameKey] = oldName; configDoc[passwordKey] = oldPassword;
                return false;
            }
            hotspotSsid = nextSsid; hotspotPassword = wifiInput;
            configureNetworks();
            return true;
        }
        // Home entry edit – either append or update an existing slot.
        String newSsid = nextSsid, newPw = wifiInput;
        HomeEntry oldEntries[MAX_HOME_ENTRIES];
        memcpy(oldEntries, homeEntries, sizeof(homeEntries));
        int oldCount = homeCount;
        bool oldLegacy = legacyHome;
        JsonDocument oldConfig;
        oldConfig.set(configDoc);
        int slot = -1;
        for (int i = 0; i < MAX_HOME_ENTRIES; ++i) {
            if (String(homeEntries[i].ssid) == newSsid) { slot = i; break; }
        }
        if (slot < 0) {
            // Find empty slot.
            for (int i = 0; i < MAX_HOME_ENTRIES; ++i) {
                if (!homeEntries[i].ssid[0]) { slot = i; break; }
            }
        }
        if (slot < 0 || slot >= MAX_HOME_ENTRIES) { status = "Maximum 8 home Wi-Fi entries reached"; return false; }
        memset(homeEntries[slot].ssid, 0, sizeof(homeEntries[slot].ssid));
        memset(homeEntries[slot].password, 0, sizeof(homeEntries[slot].password));
        strncpy(homeEntries[slot].ssid, newSsid.c_str(), sizeof(homeEntries[slot].ssid) - 1);
        strncpy(homeEntries[slot].password, newPw.c_str(), sizeof(homeEntries[slot].password) - 1);
        if (slot >= homeCount) homeCount = slot + 1;
        legacyHome = false;
        // Serialise to config doc as home_entries[].
        JsonArray arr = configDoc["home_entries"].to<JsonArray>();
        // Remove any prior stale legacy keys so they don't persist.
        configDoc.remove("home_wifi_ssid");
        configDoc.remove("home_wifi_password");
        // Clear array first for re-serialization.
        arr.clear();
        for (int i = 0; i < homeCount; ++i) {
            JsonObject obj = arr.createNestedObject();
            obj["ssid"] = homeEntries[i].ssid;
            obj["password"] = homeEntries[i].password;
        }
        if (!vault.save(configDoc)) {
            configDoc.set(oldConfig);
            memcpy(homeEntries, oldEntries, sizeof(homeEntries));
            homeCount = oldCount; legacyHome = oldLegacy;
            return false;
        }
        configureNetworks();
        if (newSsid.length() > 0) {
            homeNetworkRequested = true;
            picker.request();
            status = "Connecting to saved home Wi-Fi...";
        }
        return true;
    }

    // SD-card path; write Home entries in the same multi-network format.
    // Without usable storage (diagnostic build, no card, or no wake.json) a Home
    // network is still used for this session; it is just not remembered.
    auto useHomeUnsaved = [&]() {
        if (!editingHome) return false;
        int slot = -1;
        for (int i = 0; i < homeCount; ++i) if (nextSsid == homeEntries[i].ssid) { slot = i; break; }
        if (slot < 0) slot = homeCount < MAX_HOME_ENTRIES ? homeCount : MAX_HOME_ENTRIES - 1;
        memset(&homeEntries[slot], 0, sizeof(homeEntries[slot]));
        strncpy(homeEntries[slot].ssid, nextSsid.c_str(), sizeof(homeEntries[slot].ssid) - 1);
        strncpy(homeEntries[slot].password, wifiInput.c_str(), sizeof(homeEntries[slot].password) - 1);
        if (slot >= homeCount) homeCount = slot + 1;
        legacyHome = false;
        configureNetworks();
        homeNetworkRequested = true;
        picker.request();
        status = "Home Wi-Fi not saved (no SD); joining";
        return true;
    };
    File file = sdAvailable ? SD.open("/wake.json") : File();
    JsonDocument doc;
    if (!file || deserializeJson(doc, file)) {
        if (file) file.close();
        return useHomeUnsaved();
    }
    file.close();
    HomeEntry oldEntries[MAX_HOME_ENTRIES];
    memcpy(oldEntries, homeEntries, sizeof(homeEntries));
    int oldCount = homeCount;
    bool oldLegacy = legacyHome;
    auto rollbackHome = [&]() {
        memcpy(homeEntries, oldEntries, sizeof(homeEntries));
        homeCount = oldCount; legacyHome = oldLegacy;
    };
    if (editingHome) {
        int slot = -1;
        for (int i = 0; i < homeCount; ++i) if (nextSsid == homeEntries[i].ssid) { slot = i; break; }
        if (slot < 0) slot = homeCount;
        if (slot >= MAX_HOME_ENTRIES) { status = "Maximum 8 home Wi-Fi entries reached"; return false; }
        strncpy(homeEntries[slot].ssid, nextSsid.c_str(), sizeof(homeEntries[slot].ssid) - 1);
        strncpy(homeEntries[slot].password, wifiInput.c_str(), sizeof(homeEntries[slot].password) - 1);
        if (slot >= homeCount) ++homeCount;
        JsonArray arr = doc["home_entries"].to<JsonArray>();
        arr.clear();
        for (int i = 0; i < homeCount; ++i) {
            JsonObject obj = arr.createNestedObject();
            obj["ssid"] = homeEntries[i].ssid;
            obj["password"] = homeEntries[i].password;
        }
        doc.remove("home_wifi_ssid"); doc.remove("home_wifi_password");
    } else {
        const char *name = editingHotspot ? "hotspot_wifi_ssid" : "wifi_ssid";
        const char *pass = editingHotspot ? "hotspot_wifi_password" : "wifi_password";
        if (nextSsid == (editingHotspot ? hotspotSsid : ssid)) return false;
        doc[name] = nextSsid; doc[pass] = wifiInput;
    }
    SD.remove("/wake.json.tmp");
    File output = SD.open("/wake.json.tmp", FILE_WRITE);
    if (!output) { rollbackHome(); return false; }
    size_t expected = measureJson(doc);
    size_t written = serializeJson(doc, output);
    output.flush();
    output.close();
    if (written != expected) { SD.remove("/wake.json.tmp"); rollbackHome(); return false; }
    SD.remove("/wake.json.bak");
    if (!SD.rename("/wake.json", "/wake.json.bak")) { rollbackHome(); return false; }
    if (!SD.rename("/wake.json.tmp", "/wake.json")) {
        SD.rename("/wake.json.bak", "/wake.json");
        rollbackHome();
        return false;
    }
    // Update in-memory state from the written values.
    if (editingHome) { legacyHome = false; }
    else if (editingHotspot) { hotspotSsid = nextSsid; hotspotPassword = wifiInput; }
    else { ssid = nextSsid; password = wifiInput; }
    configDoc.set(doc);
    configureNetworks();
    if (editingHome) {
        homeNetworkRequested = true;
        picker.request();
        status = "Connecting to saved home Wi-Fi...";
    }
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
        // The fingerprint is public; logging it shows what to pin after a mismatch.
        if (!match) Log.printf("ssh host key: server sent SHA256:%s, config pins %s\n",
            reinterpret_cast<char *>(encoded), expected.c_str());
    } else Log.println("ssh host key: could not read the server key");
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
    if (!sshStarted) {
        libssh_begin(); sshStarted = true;
        // Serial diagnostics: why a join failed, and which network was joined.
        WiFi.onEvent([](arduino_event_id_t, arduino_event_info_t info) {
            const uint8_t *b = info.wifi_sta_disconnected.bssid;
            Log.printf("wifi: disconnected from '%.*s' bssid %02x:%02x:%02x:%02x:%02x:%02x, reason %d\n",
                int(info.wifi_sta_disconnected.ssid_len), reinterpret_cast<const char *>(info.wifi_sta_disconnected.ssid),
                b[0], b[1], b[2], b[3], b[4], b[5], int(info.wifi_sta_disconnected.reason));
            picker.onDisconnect(b, info.wifi_sta_disconnected.reason);
        }, ARDUINO_EVENT_WIFI_STA_DISCONNECTED);
        WiFi.onEvent([](arduino_event_id_t, arduino_event_info_t) {
            Log.printf("wifi: joined '%s' bssid %s channel %d, address %s\n", WiFi.SSID().c_str(),
                WiFi.BSSIDstr().c_str(), int(WiFi.channel()), WiFi.localIP().toString().c_str());
        }, ARDUINO_EVENT_WIFI_STA_GOT_IP);
    }
    WiFi.persistent(false);
    WiFi.mode(WIFI_STA);
    bool erased = !vault.unlocked || WiFi.eraseAP();
    // esp_wifi_restore() inside eraseAP() resets the driver without Arduino
    // noticing, so WiFi.mode(WIFI_STA) alone is a no-op and every scan or
    // connect then fails ("disconnect failed!", scan -2). Cycle the radio.
    WiFi.mode(WIFI_OFF);
    delay(50);
    WiFi.mode(WIFI_STA);
    Log.printf("wifi: radio started, mode %d\n", int(WiFi.getMode()));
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

// Remove plaintext provisioning files once the vault is verified.
static bool removePlainSdFiles() {
    bool removed = true;
    for (const char *path : {"/wake.json", "/wake.json.bak", "/wake.json.tmp", "/wake_key.pem"}) {
        if (SD.exists(path) && !SD.remove(path)) removed = false;
    }
    return removed;
}

// Lock: wipe every secret, then restart. A restart alone leaves RAM as it was, so
// keys could be read back over USB without the PIN. Freed copies (JSON, SSH, TLS)
// are covered by overwriting all free heap.
static void secureRestart() {
    backupRoute.wipe(); watchdogClient.wipe();
    vault.lock(); gateAccess.clear(); gateFlow.reset(); picker.clear();
    for (String *s : {&privateKey, &terminalKey, &password, &hotspotPassword, &pendingPassword, &wifiInput,
                      &vaultInput, &vaultNewPin, &recoveryCode, &terminalPassword, &terminalInput})
        clearPassword(*s);
    mbedtls_platform_zeroize(homeEntries, sizeof(homeEntries)); homeCount = 0;
    configDoc.clear(); configDoc.shrinkToFit();
    terminalScreen.clear();
    WiFi.mode(WIFI_OFF); delay(50);
    for (size_t size; (size = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT)) >= 16;) {
        void *block = heap_caps_malloc(size, MALLOC_CAP_8BIT);
        if (!block) break;
        mbedtls_platform_zeroize(block, size);   // kept on purpose: we restart next
    }
    ESP.restart();
}

// Start a new vault, or convert a v1 one: new data key and recovery code.
static bool beginFreshVault() {
    // Enable the RF entropy source before generating keys. No credentials are
    // submitted by enabling station mode.
    WiFi.persistent(false); WiFi.mode(WIFI_STA);
    if (!vault.prepareFresh(recoveryCode)) { status = "Key generation failed"; return false; }
    clearPassword(vaultInput);
    vaultMode = VaultMode::ShowRecovery; status = "";
    return true;
}

// While the gate runs its WebAuthn PRF ceremony (vault enrol or restore), show
// the approval link as a QR code and the current status.
static void prfScreen(const String &url, const String &msg) {
    auto &d = M5Cardputer.Display;
    d.fillScreen(ui::BG);
    ui::strong(4, 4, "PASSKEY", ui::INK);
    d.drawFastHLine(0, 15, d.width(), ui::LINE);
    if (!url.isEmpty()) d.qrcode(url, 2, 22, 98);
    ui::bold();
    ui::text(108, 40, "Scan, then approve", ui::INK);
    ui::text(108, 62, "with your passkey.", ui::INK);
    ui::body();
    ui::text(4, 124, ui::fit(msg, d.width() - 8), ui::DIM);
}

// Restore an SD backup (Import mode) with the phone's passkey instead of typing
// the recovery code: the gate returns the 32-byte PRF secret, whose first 20
// bytes are the recovery code. The device must be online and /gate.json on the
// SD card (a wiped device has no gate address or Wi-Fi of its own).
static void passkeyRestore() {
    if (CredentialVault::isV1Blob(importVault)) { status = "This backup opens with a passphrase, not a passkey"; return; }
    if (!sdAvailable || !SD.exists("/gate.json")) { status = "Passkey restore needs /gate.json on the SD"; return; }
    gate::Config gc;
    {
        File file = SD.open("/gate.json");
        JsonDocument g;
        bool parsed = file && file.size() > 0 && file.size() <= 1024 && !deserializeJson(g, file);
        if (file) file.close();
        if (!parsed || !gc.load(g.as<JsonVariantConst>())) { status = "gate.json invalid"; return; }
    }
    if (WiFi.status() != WL_CONNECTED) { status = "Join Wi-Fi first (H), then retry"; return; }
    status = "Asking the gate..."; draw();
    uint8_t prf[gate::prfBytes];
    String err;
    bool ok = gate::prf(gc, prf, [](const String &url, const String &msg) { prfScreen(url, msg); }, err);
    if (!ok) { status = String("Passkey restore: ") + err; draw(); return; }
    String code = CredentialVault::prfRecoveryCode(prf);
    mbedtls_platform_zeroize(prf, sizeof(prf));
    status = "Unlocking..."; draw();
    ok = vault.unlockImported(code, importVault, configDoc);
    clearPassword(code);
    if (!ok) { status = "Passkey didn't open this backup"; draw(); return; }
    recoveryProved = true; unlockFailures = 0;
    ready = loadConfig();
    if (!ready) { configDoc.clear(); vault.lock(); status = "Restored; config invalid"; draw(); return; }
    vaultMode = VaultMode::NewPin; status = "Choose a new PIN"; draw();
}

// Log whether libssh can parse each stored key (it cannot read every format).
static void checkKeys() {
    for (int i = 0; i < 2; ++i) {
        const String &pem = i == 0 ? privateKey : terminalKey;
        if (pem.isEmpty()) { Log.printf("keys: %s key not set\n", i == 0 ? "wake" : "terminal"); continue; }
        ssh_key key = nullptr;
        bool ok = ssh_pki_import_privkey_base64(pem.c_str(), nullptr, nullptr, nullptr, &key) == SSH_OK;
        Log.printf("keys: %s key (%s) %s\n", i == 0 ? "wake" : "terminal",
            pem.substring(0, pem.indexOf('\n')).c_str(), ok ? "loads OK" : "FAILS TO LOAD");
        if (key) ssh_key_free(key);
    }
}

static void vaultFinished() {
    importVault.clear(); vaultMode = VaultMode::Off; startNetwork();
    importKeysFromSd();
    checkKeys();
    gateAskWhenOnline = gateConfig.configured;
}

static void vaultKeys(const Keyboard_Class::KeysState &keys) {
    if (static_cast<int32_t>(millis() - unlockAfter) < 0) return;
    for (char c : pressedChars(keys)) {
        if (keys.fn && (c == 'q' || c == 'Q') && (changingPin || rotatingRecovery) &&
            (vaultMode == VaultMode::CheckPin || vaultMode == VaultMode::NewPin || vaultMode == VaultMode::ConfirmPin ||
             (rotatingRecovery && vaultMode == VaultMode::ShowRecovery))) {
            clearPassword(vaultInput); clearPassword(vaultNewPin); clearPassword(recoveryCode); vault.dropPending();
            status = rotatingRecovery ? "Recovery code unchanged" : "PIN unchanged";
            changingPin = rotatingRecovery = rotatingViaPasskey = false; vaultMode = VaultMode::Off; return;
        }
        if (keys.fn && (c == 'q' || c == 'Q') && vaultFromSdPlaintext &&
            (vaultMode == VaultMode::ShowRecovery || vaultMode == VaultMode::NewPin || vaultMode == VaultMode::ConfirmPin)) {
            clearPassword(vaultInput); clearPassword(vaultNewPin); clearPassword(recoveryCode);
            vault.lock(); vaultFromSdPlaintext = false;
            vaultMode = VaultMode::Off; startNetwork(); status = "Not encrypted; E encrypts storage"; return;
        }
        if (keys.fn && (c == 'r' || c == 'R') && vaultMode == VaultMode::Unlock) {
            clearPassword(vaultInput); vaultMode = VaultMode::Recovery; status = "Letters/digits; dashes optional"; return;
        }
        if (keys.fn && (c == 'p' || c == 'P') && vaultMode == VaultMode::Import) {
            passkeyRestore(); return;
        }
        if (keys.fn) return;
    }
    const bool pinEntry = vaultMode == VaultMode::Unlock || vaultMode == VaultMode::NewPin ||
        vaultMode == VaultMode::ConfirmPin || vaultMode == VaultMode::CheckPin;
    for (char c : keys.word) {
        if (pinEntry && (c < '0' || c > '9')) continue;
        if (c >= 32 && c <= 126 && vaultInput.length() < (pinEntry ? 12u : 128u)) vaultInput += c;
    }
    if (erasePressed(keys) && !vaultInput.isEmpty()) vaultInput.remove(vaultInput.length() - 1);
    if (!keys.enter) return;

    switch (vaultMode) {
    case VaultMode::ShowRecovery: {
        String last = recoveryCode.substring(recoveryCode.length() - 4);
        if (CredentialVault::normalizeCode(vaultInput) != last) {
            clearPassword(vaultInput); status = "Doesn't match; check the code"; return;
        }
        clearPassword(vaultInput);
        if (rotatingRecovery) {
            // The code has been seen and typed back: now store it.
            status = "Encrypting with a new key..."; draw();
            const auto result = vault.commitRecovery(configDoc);
            rotatingRecovery = rotatingViaPasskey = false; clearPassword(recoveryCode);
            if (result == CredentialVault::Commit::Failed) {
                vaultMode = VaultMode::Off; status = "Not saved; the old code still works"; return;
            }
            // Earlier backups still open with the old code: replace them on this card.
            bool saved = backupVaultToSd();
            if (saved && SD.exists("/wake.vault.bak")) saved = SD.remove("/wake.vault.bak");
            vaultMode = VaultMode::Off;
            status = saved ? "New code saved; delete other backups" : "Code changed; delete old SD backups";
            if (result == CredentialVault::Commit::Unfinished) status = "New code works; press L to finish";
            return;
        }
        vaultMode = VaultMode::NewPin; status = "";
        return;
    }
    case VaultMode::CheckPin: {
        status = "Checking..."; draw();
        bool ok = vault.checkPin(vaultInput);
        if (ok && rotatingRecovery) {
            if (rotatingViaPasskey) {
                // The recovery code comes from the phone's passkey (PRF through
                // the gate); fetch it, then prepare the rotation with that code.
                uint8_t prf[gate::prfBytes]; String err;
                bool got = gate::prf(gateConfig, prf, [](const String &url, const String &msg) { prfScreen(url, msg); }, err);
                if (got) recoveryCode = CredentialVault::prfRecoveryCode(prf);
                mbedtls_platform_zeroize(prf, sizeof(prf));
                if (!got) {
                    clearPassword(vaultInput);
                    rotatingRecovery = rotatingViaPasskey = false; vaultMode = VaultMode::Off;
                    status = String("Passkey recovery: ") + err; return;
                }
                ok = vault.prepareRecoveryWithCode(vaultInput, recoveryCode);
            } else {
                ok = vault.prepareRecovery(vaultInput, recoveryCode);   // nothing is stored yet
            }
            clearPassword(vaultInput);
            if (ok) { vaultMode = VaultMode::ShowRecovery; status = ""; }
            else { rotatingRecovery = rotatingViaPasskey = false; vaultMode = VaultMode::Off; status = "Could not create code; old one kept"; }
            return;
        }
        clearPassword(vaultInput);
        if (!ok) {
            unlockAfter = millis() + 2000;
            status = String("Wrong PIN; ") + (CredentialVault::maxPinFailures - vault.failures()) + " tries left"; return;
        }
        vaultMode = VaultMode::NewPin; status = "";
        return;
    }
    case VaultMode::NewPin:
        if (!CredentialVault::validPin(vaultInput)) { clearPassword(vaultInput); status = "Use 8-12 digits"; return; }
        vaultNewPin = vaultInput; clearPassword(vaultInput);
        vaultMode = VaultMode::ConfirmPin; status = "";
        return;
    case VaultMode::ConfirmPin: {
        if (vaultInput != vaultNewPin) {
            clearPassword(vaultInput); clearPassword(vaultNewPin);
            vaultMode = VaultMode::NewPin; status = "PINs differ; try again"; return;
        }
        status = "Encrypting and verifying..."; draw();
        String pin = vaultInput;
        clearPassword(vaultInput); clearPassword(vaultNewPin);
        bool saved = vault.setPin(pin, configDoc);
        JsonDocument check;
        size_t expected = measureJson(configDoc);
        bool verified = saved && vault.unlockPin(pin, check) == CredentialVault::PinResult::Ok &&
            check["wake_private_key"].as<String>() == privateKey && measureJson(check) == expected;
        clearPassword(pin);
        Log.printf("vault: PIN set saved=%d verified=%d\n", int(saved), int(verified));
        if (!verified) {
            // Keep SD originals; the recovery code opens whatever was committed.
            vaultMode = VaultMode::Off; ready = false; vault.lock(); configDoc.clear();
            status = "Vault not verified; SD files kept"; return;
        }
        clearPassword(recoveryCode);
        if (changingPin) { changingPin = false; vaultMode = VaultMode::Off; status = "PIN changed. Now: New recovery code"; return; }
        bool removed = !vaultFromSdPlaintext || removePlainSdFiles();
        vaultFromSdPlaintext = false;
        vaultFinished();
        if (!removed) status = "Vault saved; remove plaintext SD files";
        else if (!status.startsWith("Old Wi-Fi")) status = "PIN set; needed at every boot";
        return;
    }
    case VaultMode::Unlock: {
        status = "Unlocking..."; draw();
        auto result = vault.unlockPin(vaultInput, configDoc);
        clearPassword(vaultInput);
        Log.printf("vault: PIN unlock result %d, failures %d\n", int(result), int(vault.failures()));
        if (result == CredentialVault::PinResult::LockedOut) {
            vaultMode = VaultMode::Recovery; status = "PIN erased; enter recovery code"; return;
        }
        if (result != CredentialVault::PinResult::Ok) {
            ++unlockFailures;
            unlockAfter = millis() + (unlockFailures < 4 ? 1000 : unlockFailures * 2000);
            status = result == CredentialVault::PinResult::Wrong ? "Wrong PIN" : "Vault read error"; return;
        }
        unlockFailures = 0;
        ready = loadConfig();
        if (ready) vaultFinished(); else { configDoc.clear(); vault.lock(); }
        return;
    }
    case VaultMode::Recovery:
    case VaultMode::Import:
    case VaultMode::Legacy: {
        status = "Unlocking..."; draw();
        const bool v1 = vaultMode == VaultMode::Legacy ||
            (vaultMode == VaultMode::Import && CredentialVault::isV1Blob(importVault));
        bool ok = vaultMode == VaultMode::Recovery ? vault.unlockRecovery(vaultInput, configDoc) :
            vaultMode == VaultMode::Legacy ? vault.unlockLegacy(vaultInput, configDoc) :
            vault.unlockImported(vaultInput, importVault, configDoc);
        clearPassword(vaultInput);
        Log.printf("vault: %s unlock %s\n", v1 ? "passphrase" : "recovery", ok ? "ok" : "failed");
        if (!ok) {
            ++unlockFailures;
            unlockAfter = millis() + (unlockFailures < 6 ? unlockFailures * 1000 : 30000);
            status = "Unlock failed; wait, then retry"; return;
        }
        unlockFailures = 0; recoveryProved = !v1;
        // v1 data is re-encrypted under a fresh key; v2 keeps its key and
        // recovery code and only needs a new PIN.
        if (v1 && !vault.prepareFresh(recoveryCode)) { configDoc.clear(); status = "Key generation failed"; return; }
        ready = loadConfig();
        if (!ready) { configDoc.clear(); vault.lock(); return; }
        vaultMode = v1 ? VaultMode::ShowRecovery : VaultMode::NewPin;
        status = v1 ? "" : "Choose a new PIN";
        return;
    }
    default: return;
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

// ---- Jump through the helper -------------------------------------------------------
// libssh's own ProxyJump needs pthreads/AF_UNIX, which this build lacks. So:
// SSH to the helper as the restricted jump user, open a direct-tcpip channel to
// the server:22, and bridge it to a loopback TCP socket that the normal terminal
// session uses as its transport (SSH_OPTIONS_FD). The the server session is still
// end-to-end encrypted and its host key is still pinned; the helper only relays.
struct JumpTunnel { ssh_session session; ssh_channel channel; int fd; };

static void jumpPumpTask(void *arg) {
    auto *t = static_cast<JumpTunnel *>(arg);
    char buffer[512];
    int flags = fcntl(t->fd, F_GETFL, 0);
    fcntl(t->fd, F_SETFL, flags | O_NONBLOCK);
    bool running = true;
    while (running) {
        bool idle = true;
        int n = recv(t->fd, buffer, sizeof(buffer), 0);
        if (n > 0) {
            idle = false;
            if (ssh_channel_write(t->channel, buffer, n) == SSH_ERROR) break;
        } else if (n == 0) break;
        else if (errno != EAGAIN && errno != EWOULDBLOCK) break;
        n = ssh_channel_read_nonblocking(t->channel, buffer, sizeof(buffer), 0);
        if (n == SSH_ERROR) break;
        if (n > 0) {
            idle = false;
            for (int sent = 0; sent < n && running;) {
                int w = send(t->fd, buffer + sent, n - sent, 0);
                if (w > 0) sent += w;
                else if (errno == EAGAIN || errno == EWOULDBLOCK) vTaskDelay(1);
                else running = false;
            }
        } else if (ssh_channel_is_eof(t->channel)) break;
        if (idle) vTaskDelay(pdMS_TO_TICKS(4));
    }
    Log.println("jump: tunnel closed");
    ::close(t->fd);
    ssh_channel_close(t->channel); ssh_channel_free(t->channel);
    ssh_disconnect(t->session); ssh_free(t->session);
    delete t;
    vTaskDelete(nullptr);
}

// Returns the local socket for the server session, or -1 with err set.
static int openJumpTunnel(String &err) {
    if (terminalKey.isEmpty() && !gateAccess.active()) { err = "No terminal key for the jump"; return -1; }
    String helperHost = (atHome() || vpnWanted()) && !homeHost.isEmpty() ? homeHost : host;
    ssh_session session = ssh_new();
    if (!session) { err = "Not enough memory for jump"; return -1; }
    long timeout = 10;
    ssh_options_set(session, SSH_OPTIONS_HOST, helperHost.c_str());
    ssh_options_set(session, SSH_OPTIONS_USER, jumpUser.c_str());
    ssh_options_set(session, SSH_OPTIONS_HOSTKEYS, "ssh-ed25519");
    ssh_options_set(session, SSH_OPTIONS_PORT, &port);
    ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout);
    ssh_channel channel = nullptr;
    ssh_key key = nullptr;
    int listener = -1, client = -1, accepted = -1;
    do {
        if (ssh_connect(session) != SSH_OK) { err = helperName + " unreachable"; break; }
        if (!pinned(session, fingerprint)) { err = helperName + " host key mismatch"; break; }
        if (authPublicKey(session, 0, terminalKey, "jump") != SSH_AUTH_SUCCESS) {
            Log.printf("jump: %s@%s refused key: %s\n", jumpUser.c_str(), helperHost.c_str(), ssh_get_error(session));
            err = helperName + " refused jump login"; break;
        }
        channel = ssh_channel_new(session);
        if (!channel || ssh_channel_open_forward(channel, terminalHost.c_str(), terminalPort, "127.0.0.1", 22) != SSH_OK) {
            Log.printf("jump: forward to %s:%u refused: %s\n", terminalHost.c_str(), terminalPort, ssh_get_error(session));
            err = helperName + " refused forward to " + serverName; break;
        }
        sockaddr_in address = {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t length = sizeof(address);
        listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listener < 0 || bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 ||
            listen(listener, 1) != 0 || getsockname(listener, reinterpret_cast<sockaddr *>(&address), &length) != 0) {
            err = "Loopback socket failed"; break;
        }
        client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (client < 0 || connect(client, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 ||
            (accepted = accept(listener, nullptr, nullptr)) < 0) { err = "Loopback connect failed"; break; }
        ::close(listener); listener = -1;
        ssh_key_free(key); key = nullptr;
        auto *tunnel = new JumpTunnel{session, channel, accepted};
        if (xTaskCreate(jumpPumpTask, "jump-tunnel", 12288, tunnel, 1, nullptr) != pdPASS) {
            delete tunnel; err = "Not enough memory for jump"; break;
        }
        Log.printf("jump: tunnel via %s@%s to %s:%u open\n", jumpUser.c_str(), helperHost.c_str(), terminalHost.c_str(), terminalPort);
        return client;
    } while (false);
    if (listener >= 0) ::close(listener);
    if (accepted >= 0) ::close(accepted);
    if (client >= 0) ::close(client);
    if (key) ssh_key_free(key);
    if (channel) ssh_channel_free(channel);
    ssh_disconnect(session); ssh_free(session);
    return -1;
}

static void terminalNote(const char *text) {
    TerminalOutput output = {};
    snprintf(output.text, sizeof(output.text), "%s", text);
    output.length = strlen(output.text);
    xQueueSend(terminalRx, &output, pdMS_TO_TICKS(50));
}

// Host, user and timeout for one SSH connection.
static bool prepareSsh(ssh_session session, const String &to, const String &as, unsigned int onPort) {
    long timeout = 10;
    return session && ssh_options_set(session, SSH_OPTIONS_HOST, to.c_str()) == SSH_OK &&
        ssh_options_set(session, SSH_OPTIONS_USER, as.c_str()) == SSH_OK &&
        ssh_options_set(session, SSH_OPTIONS_HOSTKEYS, "ssh-ed25519") == SSH_OK &&
        ssh_options_set(session, SSH_OPTIONS_PORT, &onPort) == SSH_OK &&
        ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout) == SSH_OK;
}
// Connect, with one fresh try if it fails: nothing has been sent to the server
// yet, so trying again can't run a command twice. The host key is checked by
// the caller after this.
static bool connectSsh(ssh_session &session, const String &to, const String &as, unsigned int onPort, const std::atomic<bool> *stop = nullptr) {
    for (int attempt = 1; ; ++attempt) {
        if (ssh_connect(session) == SSH_OK) return true;
        Log.printf("ssh connect %s:%u try %d failed (signal %d dBm): %s\n", to.c_str(), onPort, attempt, WiFi.RSSI(), ssh_get_error(session));
        if (attempt == 2 || (stop && stop->load()) || WiFi.status() != WL_CONNECTED) return false;
        ssh_free(session); session = ssh_new();
        if (!prepareSsh(session, to, as, onPort)) return false;
    }
}
static bool weakWifi() { return WiFi.status() == WL_CONNECTED && WiFi.RSSI() < -72; }

static void terminalTask(void *) {
    ssh_session session = ssh_new();
    ssh_channel channel = nullptr;
    const char *message = "SSH failed";
    bool connected = false;
    int bridgeFd = -1;
    String bridgeMessage;
    do {
        if (!session) { message = "Not enough memory for SSH"; break; }
        WifiAwake awake;   // modem sleep drops SSH packets on weak Wi-Fi
        if (!prepareSsh(session, terminalActiveHost, sessionUser, terminalPort)) break;
        if (terminalStop.load()) break;
        if (watchdogSelected) {
            auto tunnel = watchdogClient.request(watchdogActiveHost, "SSH_G4", true);
            bridgeFd = tunnel.fd;
            if (bridgeFd < 0) { bridgeMessage = "Watchdog: " + tunnel.status; message = bridgeMessage.c_str(); break; }
            if (ssh_options_set(session, SSH_OPTIONS_FD, &bridgeFd) != SSH_OK) break;
        } else {
            bool viaJump = terminalRoute == "jump";
            if (terminalRoute == "auto") {
                WiFiClient probe;
                viaJump = !probe.connect(terminalActiveHost.c_str(), terminalPort, 3000);
                probe.stop();
                if (viaJump) terminalNote(("Direct route down; trying via " + helperName + "...\r\n").c_str());
            }
            if (viaJump) {
                bridgeFd = openJumpTunnel(bridgeMessage);
                if (bridgeFd < 0) { message = bridgeMessage.c_str(); break; }
                terminalNote(("Tunnel via " + helperName + " open\r\n").c_str());
                if (ssh_options_set(session, SSH_OPTIONS_FD, &bridgeFd) != SSH_OK) break;
            }
        }
        // A tunnel's socket can't be reused, so only a direct connection gets the second try.
        if (bridgeFd >= 0 ? ssh_connect(session) != SSH_OK : !connectSsh(session, terminalActiveHost, sessionUser, terminalPort, &terminalStop)) {
            if (bridgeFd >= 0) Log.printf("ssh connect via tunnel failed: %s\n", ssh_get_error(session));
            message = weakWifi() ? "Weak Wi-Fi; move closer and retry" : "Connection failed; check VPN/LAN route"; break;
        }
        connected = true;
        if (!pinned(session, terminalPin)) { message = "Host key mismatch; login blocked"; break; }
        if (terminalStop.load()) break;
        // Ask which logins the server offers; many use keyboard-interactive
        // (PAM) instead of the plain password method.
        int auth = ssh_userauth_none(session, nullptr);
        int methods = auth == SSH_AUTH_SUCCESS ? 0 : ssh_userauth_list(session, nullptr);
        if (auth != SSH_AUTH_SUCCESS && (!terminalKey.isEmpty() || gateAccess.active()) && (methods & SSH_AUTH_METHOD_PUBLICKEY))
            auth = authPublicKey(session, 0, terminalKey, "terminal");
        if (auth != SSH_AUTH_SUCCESS && (methods & SSH_AUTH_METHOD_PASSWORD))
            auth = ssh_userauth_password(session, nullptr, terminalPassword.c_str());
        if (auth != SSH_AUTH_SUCCESS && (methods & SSH_AUTH_METHOD_INTERACTIVE)) {
            auth = ssh_userauth_kbdint(session, nullptr, nullptr);
            for (int round = 0; auth == SSH_AUTH_INFO && round < 4; ++round) {
                int prompts = ssh_userauth_kbdint_getnprompts(session);
                for (int i = 0; i < prompts; ++i)
                    ssh_userauth_kbdint_setanswer(session, i, terminalPassword.c_str());
                auth = ssh_userauth_kbdint(session, nullptr, nullptr);
            }
        }
        if (auth != SSH_AUTH_SUCCESS) {
            Log.printf("ssh login as %s failed (methods 0x%x): %s\n", sessionUser.c_str(), methods, ssh_get_error(session));
            message = !terminalKey.isEmpty() && (methods & SSH_AUTH_METHOD_PUBLICKEY) ? "Terminal key not authorised" :
                (methods & (SSH_AUTH_METHOD_PASSWORD | SSH_AUTH_METHOD_INTERACTIVE)) ?
                "SSH login rejected" : "Server allows key login only; add terminal key";
            break;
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
    Log.printf("ssh terminal ended: %s\n", terminalStop.load() ? "Disconnected" : message);
    snprintf(output.text, sizeof(output.text), "\r\n[%s]\r\n", terminalStop.load() ? "Disconnected" : message);
    output.length = strlen(output.text);
    output.done = true;
    xQueueSend(terminalRx, &output, portMAX_DELAY);
    vTaskDelete(nullptr);
}

static void startTerminal() {
    if (!terminalTx) terminalTx = xQueueCreate(256, sizeof(char));
    if (!terminalRx) terminalRx = xQueueCreate(16, sizeof(TerminalOutput));
    if (!terminalTx || !terminalRx || gateLocked()) {
        clearPassword(terminalPassword);
        terminalMode = TerminalMode::Off;
        status = gateLocked() ? "Phone approval required" : "Not enough memory for terminal";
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
    if (xTaskCreate(terminalTask, "terminal-ssh", 40960, nullptr, 1, nullptr) != pdPASS) {
        clearPassword(terminalPassword);
        terminalMode = TerminalMode::Off;
        status = "Not enough memory for SSH task";
    }
}

static void terminalKeys(const Keyboard_Class::KeysState &keys) {
    for (char c : pressedChars(keys)) {
        if (keys.fn && (c == 'r' || c == 'R')) {
            toggleRotation();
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
        if (erasePressed(keys) && !terminalInput.isEmpty()) terminalInput.remove(terminalInput.length() - 1);
        if (keys.enter && !terminalInput.isEmpty()) {
            if (terminalMode == TerminalMode::Username) {
                terminalUser = terminalInput;
                terminalInput = "";
                // Remember the user name for next time.
                if (vault.unlocked && terminalUser != (configDoc["terminal_user"] | "")) {
                    configDoc["terminal_user"] = terminalUser;
                    if (!vault.save(configDoc)) Log.println("vault: could not save terminal_user");
                }
                sessionUser = terminalUser;
                // With a terminal key or a passkey certificate there is no password to ask for.
                if (!terminalKey.isEmpty() || gateAccess.active()) startTerminal();
                else terminalMode = TerminalMode::Password;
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
        // The library reports the Fn layer as flags: Fn+; , . / are the arrows,
        // Fn+` is Escape and Fn+backspace is Delete.
        const char directions[] = {keys.up ? 'A' : '\0', keys.down ? 'B' : '\0',
            keys.right ? 'C' : '\0', keys.left ? 'D' : '\0'};
        for (char direction : directions) {
            if (!direction) continue;
            input[n++] = 27;
            input[n++] = terminalScreen.applicationCursor ? 'O' : '[';
            input[n++] = direction;
        }
        if (keys.esc) input[n++] = 27;
        if (keys.del) { input[n++] = 27; input[n++] = '['; input[n++] = '3'; input[n++] = '~'; }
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
    if (erasePressed(keys)) input[n++] = 127;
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
            reply.status == "ALREADY_AWAKE" && reply.verified ? serverName + " is already reachable" : "Watchdog: " + reply.status;
        snprintf(result.message, sizeof(result.message), "%s", text.c_str());
        xQueueSend(results, &result, portMAX_DELAY); vTaskDelete(nullptr); return;
    }
    String message = "SSH failed";
    ssh_session session = ssh_new();
    ssh_key key = nullptr;
    ssh_channel channel = nullptr;
    bool connected = false;
    do {
        if (!session) { message = "Not enough memory for SSH"; break; }
        WifiAwake awake;   // modem sleep drops SSH packets on weak Wi-Fi
        if (!prepareSsh(session, activeHost, user, port)) break;
        if (!connectSsh(session, activeHost, user, port)) {
            message = weakWifi() ? "Weak Wi-Fi; move closer and retry" : "SSH connection failed; check route"; break;
        }
        connected = true;
        if (!pinned(session, fingerprint)) { message = "Host key mismatch; wake blocked"; break; }
        if (authPublicKey(session, 1, privateKey, "wake") != SSH_AUTH_SUCCESS) {
            Log.printf("ssh key login as %s failed: %s\n", user.c_str(), ssh_get_error(session));
            message = "SSH key rejected"; break;
        }
        channel = ssh_channel_new(session);
        String command = helperJob == HelperJob::List ? String("list") :
            helperJob == HelperJob::Status ? String("status") :
            helperJob == HelperJob::Monitors ? String("monitors") :
            helperJob == HelperJob::Reboot ? "reboot " + helperTarget :
            helperTarget.isEmpty() ? String("wake-homelab") : "wake " + helperTarget;
        if (!channel || ssh_channel_open_session(channel) != SSH_OK ||
            ssh_channel_request_exec(channel, command.c_str()) != SSH_OK) {
            message = "Helper refused the command"; break;
        }
        ssh_channel_send_eof(channel);
        // Drain both streams. Bound command execution and never interpret missing
        // exit status or a dropped connection as a successful wake.
        uint32_t started = millis();
        const uint32_t limit = helperJob == HelperJob::Status ? 30000 : 15000;   // status asks several hosts
        char buffer[128];
        std::vector<char> response(4096, 0);   // heap: the task's stack is for SSH
        char errText[96] = {};
        size_t used = 0, errUsed = 0;
        bool readFailed = false, overflow = false;
        while (millis() - started < limit) {
            bool received = false;
            for (int stream = 0; stream < 2; ++stream) {
                int n = ssh_channel_read_nonblocking(channel, buffer, sizeof(buffer), stream);
                if (n == SSH_ERROR) readFailed = true;
                if (n > 0) received = true;
                if (stream == 0 && n > 0) {
                    if (used + n >= response.size()) overflow = true;
                    else { memcpy(response.data() + used, buffer, n); used += n; }
                }
                if (stream == 1 && n > 0) {
                    size_t k = std::min(size_t(n), sizeof(errText) - 1 - errUsed);
                    memcpy(errText + errUsed, buffer, k); errUsed += k;
                }
            }
            // Drain buffered output even when EOF has already arrived.
            if (readFailed || (!received && ssh_channel_is_eof(channel))) break;
            vTaskDelay(pdMS_TO_TICKS(20));
        }
        String reply(response.data());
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
            } while (millis() - started < limit);
        }
        bool successfulExit = exitState == SSH_OK && exitCode == 0 && exitSignal == nullptr;
        Log.printf("helper: %s replied '%.60s' err='%s' exit=%d/%u eof=%d readFailed=%d\n", activeHost.c_str(), reply.c_str(), errText,
            exitState, unsigned(exitCode), int(ssh_channel_is_eof(channel)), int(readFailed));
        if (exitSignal) ssh_string_free_char(exitSignal);
        String err(errText); err.trim();
        if (err.indexOf('\n') >= 0) err = err.substring(0, err.indexOf('\n'));
        const char *what = helperJob == HelperJob::List ? "list" : helperJob == HelperJob::Status ? "status" :
                           helperJob == HelperJob::Monitors ? "monitors" :
                           helperJob == HelperJob::Reboot ? "reboot" : "wake";
        if (readFailed) message = String("SSH interrupted; ") + what + " unconfirmed";
        else if (!ssh_channel_is_eof(channel)) message = String("Helper timed out; ") + what + " unconfirmed";
        else if (!successfulExit) {
            if (err.startsWith("Only wake-homelab is permitted")) message = helperName + " helper needs updating";
            else if (err == "KUMA_NOT_SET_UP") message = "Kuma isn't set up on " + helperName;
            else if (err == "KUMA_SILENT") message = "Kuma has stopped checking";
            else if (err.startsWith("KUMA_")) message = "Kuma status is out of date";
            else if (err == "UNKNOWN_TARGET") message = "Not on " + helperName + "'s list; refresh";
            else if (err.startsWith("CONFIG_ERROR")) message = helperName + " targets.json is invalid";
            else if (err == "NOT_RUNNING") message = helperLabel + " is not running";
            else if (err == "REBOOT_FAILED") message = helperLabel + " refused the reboot";
            else if (err == "PROXMOX_401" || err == "PROXMOX_403") message = "Proxmox token not allowed";
            else if (err.startsWith("PROXMOX")) message = "Proxmox: " + err.substring(err.indexOf('_') + 1);
            else message = helperName + " failed; " + what + " unconfirmed";
        }
        else if (overflow) message = String("Reply too long; ") + what + " unconfirmed";
        else if (helperJob == HelperJob::List && reply.startsWith("LIST 1")) { helperListReply = reply; message = "List received"; result.accepted = true; }
        else if (helperJob == HelperJob::Status && reply.startsWith("STATUS 1")) { helperListReply = reply; message = "Status received"; result.accepted = true; }
        else if (helperJob == HelperJob::Monitors && reply.startsWith("MONITORS 1")) { helperListReply = reply; message = "Monitors received"; result.accepted = true; }
        else if (helperJob == HelperJob::Reboot && reply == "REBOOT_SENT") { message = "Reboot sent to " + helperLabel; result.accepted = true; }
        else if (helperJob == HelperJob::Wake && reply == "WAKE_SENT") { message = "Wake packet sent by " + helperName; result.accepted = true; }
        else if (helperJob == HelperJob::Wake && reply == "ALREADY_AWAKE") { message = helperLabel + " is already reachable"; result.accepted = true; }
        else message = String("Unexpected reply; ") + what + " unconfirmed";
    } while (false);
    if (channel) ssh_channel_free(channel);
    if (key) ssh_key_free(key);
    if (connected) ssh_disconnect(session);
    if (session) ssh_free(session);
    snprintf(result.message, sizeof(result.message), "%s", message.c_str());
    xQueueSend(results, &result, portMAX_DELAY);
    vTaskDelete(nullptr);
}

static void watchdogProbeTask(void *) {
    auto reply = watchdogClient.request(watchdogActiveHost, "STATUS_G4");
    Result result = {}; result.probe = true; result.accepted = reply.verified && reply.status == "UP";
    snprintf(result.message, sizeof(result.message), "%s", reply.status.c_str());
    xQueueSend(results, &result, portMAX_DELAY); vTaskDelete(nullptr);
}

// ============================================================================
// Menu UI (Bruce-style lists: ;/. move, ENTER open, ` or DEL back)
// ============================================================================
enum class Screen { Main, Wifi, WifiStatus, NetDetail, Settings, Connections, Display, Security, About, Machines, Updates, Log, WifiMore, Monitors, Alerts, Check };
static Screen screen = Screen::Main;
// Phone required and not approved: everything but Wi-Fi settings is covered.
static bool gateLockScreen() {
    return gateLocked() && terminalMode == TerminalMode::Off &&
        screen != Screen::Wifi && screen != Screen::WifiStatus && screen != Screen::NetDetail && screen != Screen::Log &&
        screen != Screen::WifiMore;
}
struct MenuItem {
    String label, value;
    std::function<void()> action;
    int rssi = 0;   // draws signal bars when set
};
static int menuSelection[16] = {}, menuTop[16] = {};
static int logScroll = 0;   // Log screen: lines scrolled up from the newest
static bool fieldEditing = false, fieldNumeric = false;
static String fieldKey, fieldLabel, fieldInput;
static String forgetName;      // network awaiting "Forget" confirmation
static String detailNet;       // network shown on the NetDetail page
struct SavedNet { String name; int kind; };   // kind: 0 home, 1 travel, 2 hotspot
static std::vector<SavedNet> savedNets() {
    std::vector<SavedNet> v;
    for (int i = 0; i < homeCount; ++i) if (homeEntries[i].ssid[0]) v.push_back({homeEntries[i].ssid, 0});
    if (!ssid.isEmpty()) v.push_back({ssid, 1});
    if (!hotspotSsid.isEmpty()) v.push_back({hotspotSsid, 2});
    return v;
}
static int netKind(const String &name) {
    for (auto &n : savedNets()) if (n.name == name) return n.kind;
    return -1;
}
static String savedPassword(const String &name) {
    for (int i = 0; i < homeCount; ++i) if (name == homeEntries[i].ssid) return homeEntries[i].password;
    if (name == ssid) return password;
    if (name == hotspotSsid) return hotspotPassword;
    return "";
}
static bool saveHomeList();
// Remove a saved network of any kind. Returns false (and restores) on a storage failure.
static bool forgetNet(const String &name) {
    int kind = netKind(name);
    if (kind == 0) {
        HomeEntry saved[MAX_HOME_ENTRIES]; memcpy(saved, homeEntries, sizeof(homeEntries)); int savedCount = homeCount;
        int index = -1;
        for (int i = 0; i < homeCount; ++i) if (name == homeEntries[i].ssid) index = i;
        if (index < 0) return false;
        for (int i = index; i < homeCount - 1; ++i) homeEntries[i] = homeEntries[i + 1];
        homeEntries[homeCount - 1] = HomeEntry(); --homeCount;
        if (!saveHomeList()) { memcpy(homeEntries, saved, sizeof(homeEntries)); homeCount = savedCount; return false; }
    } else if (kind == 1 || kind == 2) {
        const char *nameKey = kind == 1 ? "wifi_ssid" : "hotspot_wifi_ssid";
        const char *passKey = kind == 1 ? "wifi_password" : "hotspot_wifi_password";
        String oldName = configDoc[nameKey] | "", oldPass = configDoc[passKey] | "";
        configDoc[nameKey] = ""; configDoc[passKey] = "";
        if (!vault.save(configDoc)) { configDoc[nameKey] = oldName; configDoc[passKey] = oldPass; return false; }
        if (kind == 1) { ssid = ""; password = ""; } else { hotspotSsid = ""; hotspotPassword = ""; }
    } else return false;
    setNetOff(name, false);
    if (WiFi.status() == WL_CONNECTED && WiFi.SSID() == name) WiFi.disconnect(false, false);
    configureNetworks(); picker.request();
    return true;
}
static uint8_t brightnessLevel = 0, dimSetting = 0;   // indexes into the tables below
static const uint8_t BRIGHTNESS[] = {255, 170, 100, 45};
static const char *BRIGHTNESS_NAME[] = {"100%", "66%", "40%", "18%"};
static const uint32_t DIM_MS[] = {0, 30000, 60000, 300000};
static const char *DIM_NAME[] = {"Never", "30 s", "1 min", "5 min"};
// True when an address we use at home belongs to the network we're on now.
static bool clashesWithHome() {
    const uint32_t mask = WiFi.subnetMask(), here = WiFi.localIP();
    if (!mask || !here) return false;
    for (const String *target : {&host, &homeHost, &terminalHost, &terminalAwayHost, &gateConfig.address}) {
        IPAddress ip;
        if (ip.fromString(*target) && (uint32_t(ip) & mask) == (here & mask)) return true;
    }
    return false;
}

static uint8_t lockSetting = 2;   // index into LOCK_MS
static const uint32_t LOCK_MS[] = {0, 300000, 600000, 1800000};
static constexpr uint32_t SSH_LOCK_MS = 1800000;   // no key pressed during an SSH session
static const char *LOCK_NAME[] = {"Never", "5 min", "10 min", "30 min"};
static bool screenAsleep = false;

static const char *screenTitle(Screen s) {
    switch (s) {
    case Screen::Main: return APP_NAME;
    case Screen::Wifi: return "Wi-Fi";
    case Screen::WifiStatus: return "Wi-Fi details";
    case Screen::WifiMore: return "Wi-Fi advanced";
    case Screen::NetDetail: {
        static String title;
        title = detailNet.length() > 16 ? detailNet.substring(0, 15) + "~" : detailNet;
        return title.c_str();
    }
    case Screen::Settings: return "Settings";
    case Screen::Connections: return "Connections";
    case Screen::Display: return "Display";
    case Screen::Security: return "Security";
    case Screen::About: return "About";
    case Screen::Log: return "Log";
    case Screen::Machines: return "Machines";
    case Screen::Updates: return "Updates";
    case Screen::Monitors: return "Monitors";
    case Screen::Alerts: return "Recent alerts";
    case Screen::Check: return kumaCheck.label.c_str();
    }
    return APP_NAME;
}
static Screen parentOf(Screen s) {
    switch (s) {
    case Screen::WifiStatus: case Screen::Log: return Screen::WifiMore;
    case Screen::NetDetail: case Screen::WifiMore: return Screen::Wifi;
    case Screen::Updates: return Screen::Machines;
    case Screen::Alerts: case Screen::Check: return Screen::Monitors;
    case Screen::Wifi:
    case Screen::Connections: case Screen::Display: case Screen::Security: case Screen::About: return Screen::Settings;
    default: return Screen::Main;
    }
}
static bool denseScreen(Screen s) { return s == Screen::Connections; }

static void saveUiPrefs() {
    Preferences p;
    if (p.begin("wake_ui", false)) {
        p.putUChar("bri", brightnessLevel); p.putUChar("dim", dimSetting); p.putUChar("lock", lockSetting); p.end();
    }
}
static void loadUiPrefs() {
    Preferences p;
    if (p.begin("wake_ui", true)) {
        brightnessLevel = p.getUChar("bri", 0) % 4; dimSetting = p.getUChar("dim", 0) % 4;
        lockSetting = p.getUChar("lock", 2) % 4; p.end();
    }
    M5Cardputer.Display.setBrightness(BRIGHTNESS[brightnessLevel]);
}

// Save one config field; loadConfig() re-validates and the old value returns on failure.
static bool saveConfigField(const String &key, const String &value, bool numeric) {
    // Without the vault, loadConfig() re-reads wake.json and would drop the change.
    if (!vault.unlocked) { status = "Encrypt storage to change settings"; return false; }
    JsonDocument old; old.set(configDoc);
    if (numeric) configDoc[key] = value.toInt(); else configDoc[key] = value;
    if (!loadConfig()) { String why = status; configDoc.set(old); loadConfig(); status = why; return false; }
    if (vault.unlocked && !vault.save(configDoc)) { configDoc.set(old); loadConfig(); status = "Storage write failed"; return false; }
    status = vault.unlocked ? "Saved" : "Changed for this session";
    return true;
}

static bool saveHomeList() {
    JsonArray list = configDoc["home_entries"].to<JsonArray>();
    configDoc.remove("home_wifi_ssid"); configDoc.remove("home_wifi_password");
    for (int i = 0; i < homeCount; ++i) {
        if (!homeEntries[i].ssid[0]) continue;
        JsonObject entry = list.add<JsonObject>();
        entry["ssid"] = homeEntries[i].ssid; entry["password"] = homeEntries[i].password;
    }
    return !vault.unlocked || vault.save(configDoc);
}

static void startWifiEdit(bool hotspot) {
    Log.printf("wifi: editing %s network\n", hotspot ? "hotspot" : "travel");
    homeNetworkRequested = false;
    editingHome = false; editingHotspot = hotspot;
    wifiEdit = WifiEdit::Ssid;
    wifiInput = hotspot ? hotspotSsid : ssid;
}

static void startScan() {
    scanForHotspot = scanForTravel = false;
    scanState = ScanState::Scanning;
    lastAttempt = millis() - 10000;
    status = "Scanning nearby Wi-Fi...";
}

// Start the helper task for the job already chosen (helperJob / helperTarget).
static void launchHelper() {
    if (updates.busy()) { status = "Update in progress; try again"; return; }
    if (gateLocked()) { connectAfterWake = false; status = "Phone approval required"; return; }
    activeHost = (atHome() || vpnWanted()) && !homeHost.isEmpty() ? homeHost : host;
    status = helperJob == HelperJob::List ? "Asking " + helperName + " for its list..." :
             helperJob == HelperJob::Status ? String("Asking every box (up to 30 s)...") : String("Connecting securely...");
    busy = true;
    if (xTaskCreate(wakeTask, "wake-ssh", 40960, nullptr, 1, nullptr) != pdPASS) {
        busy = connectAfterWake = false; status = "Not enough memory for SSH task";
    }
}

// List, wake a named machine, or reboot a guest through the wake helper.
// Wake asks for ENTER; reboot needs a deliberate Y.
static void startHelperJob(HelperJob job, const Target *t) {
    if (WiFi.status() != WL_CONNECTED) { status = "Wi-Fi offline"; return; }
    if (watchdogSelected) { status = "Needs the " + helperName + " route, not watchdog"; return; }
    if (host.isEmpty() || (privateKey.isEmpty() && !gateConfig.configured)) { status = "No wake key or host"; return; }
    if (!backupRoute.usable(vpnWanted(), atHome())) { status = "Away VPN not ready yet"; return; }
    if (gateNeedsApproval()) return;
    helperJob = job; helperTarget = t ? t->name : String(); helperLabel = t ? t->label : serverName;
    connectAfterWake = false;
    if (job == HelperJob::List || job == HelperJob::Status || job == HelperJob::Monitors) { launchHelper(); return; }
    confirming = true; confirmAt = millis();
    status = job == HelperJob::Reboot ? "Reboot " + helperLabel + "? Y = yes" : "Wake " + helperLabel + "? ENTER";
}

static void openUpdates() {
    screen = Screen::Updates;
    if (boxes.empty() && !busy && !watchdogSelected) startHelperJob(HelperJob::Status, nullptr);
}

static void askKuma() {
    kumaTried = millis();
    startHelperJob(HelperJob::Monitors, nullptr);
}
static void openMonitors() {
    screen = Screen::Monitors;
    if (!busy && (!kumaAt || millis() - kumaAt > KUMA_REFRESH_MS)) askKuma();
}
// While Monitors is open it refreshes itself, but never asks the phone by itself.
static bool kumaRefreshDue() {
    return (screen == Screen::Monitors || screen == Screen::Alerts) && kumaAt && !busy && !confirming &&
        !watchdogSelected && terminalMode == TerminalMode::Off && scanState == ScanState::None &&
        WiFi.status() == WL_CONNECTED && (gateAccess.active() || (!gateRequired && !privateKey.isEmpty())) &&
        backupRoute.usable(vpnWanted(), atHome()) && millis() - kumaTried > KUMA_REFRESH_MS;
}
static String kumaSummary() {
    if (!kumaAt) return "Uptime Kuma (M)";
    const int down = monitors::countDown(kuma);
    return down ? String(down) + " DOWN of " + String(kuma.size()) : String(kuma.size()) + " checks, none down";
}

static String boxValue(const BoxStatus &b) {
    if (b.rebootNeeded) return "REBOOT";
    if (b.pending == "-") return "?";
    if (b.pending == "0") return "ok";
    return b.pending + (b.security != "0" && b.security != "-" ? " sec" : " upd");
}

static void openMachines() {
    screen = Screen::Machines;
    if (targets.empty() && !busy && !watchdogSelected) startHelperJob(HelperJob::List, nullptr);
}

static void startWake(bool thenSsh) {
    helperJob = HelperJob::Wake; helperTarget = ""; helperLabel = serverName;
    bool connected = WiFi.status() == WL_CONNECTED;
    if (!connected) status = "Wi-Fi offline";
    else if (!watchdogSelected && (host.isEmpty() || (privateKey.isEmpty() && !gateConfig.configured))) status = "No wake key or host";
    else if (!backupRoute.usable(vpnWanted(), atHome())) status = "Away VPN not ready yet";
    else if ((!watchdogSelected || gateLocked()) && gateNeedsApproval()) return;
    else if (thenSsh && (!terminalPin.startsWith("SHA256:") || terminalPin.length() != 50)) status = "Set terminal fingerprint first";
    else {
        connectAfterWake = thenSsh;
        watchdogActiveHost = atHome() || vpnWanted() ? watchdogClient.homeHost : watchdogClient.awayHost;
        terminalActiveHost = atHome() || vpnWanted() || watchdogSelected ? terminalHost : terminalAwayHost;
        confirming = true; confirmAt = millis();
        status = thenSsh ? "Wake " + serverName + ", then SSH?" : "Wake " + serverName + "?";
    }
}

static void startSsh() {
    if (updates.busy()) status = "Update in progress; try again";
    else if (WiFi.status() != WL_CONNECTED) status = "Wi-Fi offline";
    else if (!backupRoute.usable(vpnWanted(), atHome())) status = "Away VPN not ready yet";
    else if (!terminalPin.startsWith("SHA256:") || terminalPin.length() != 50) status = "Set terminal fingerprint first";
    else if (gateNeedsApproval()) return;
    else {
        watchdogActiveHost = atHome() || vpnWanted() ? watchdogClient.homeHost : watchdogClient.awayHost;
        terminalActiveHost = atHome() || vpnWanted() || watchdogSelected ? terminalHost : terminalAwayHost;
        terminalInput = terminalUser;
        terminalMode = TerminalMode::Username;
    }
}

static void startAgentChat() {
    if (updates.busy()) status = "Update in progress; try again";
    else if (WiFi.status() != WL_CONNECTED) status = "Wi-Fi offline";
    else if (!backupRoute.usable(vpnWanted(), atHome())) status = "Away VPN not ready yet";
    else if (!terminalPin.startsWith("SHA256:") || terminalPin.length() != 50) status = "Set terminal fingerprint first";
    else if (agentUser.isEmpty()) status = "Set the agent user first";
    else if (gateNeedsApproval()) return;
    else if (terminalKey.isEmpty() && !gateAccess.active()) status = "Agent Chat needs a key or passkey";
    else {
        watchdogActiveHost = atHome() || vpnWanted() ? watchdogClient.homeHost : watchdogClient.awayHost;
        terminalActiveHost = atHome() || vpnWanted() || watchdogSelected ? terminalHost : terminalAwayHost;
        sessionUser = agentUser;
        startTerminal();
    }
}

static void editField(const char *key, const String &label, bool numeric) {
    fieldKey = key; fieldLabel = label; fieldNumeric = numeric;
    JsonVariantConst v = configDoc[key];
    fieldInput = v.isNull() ? String() : v.as<String>();
    if (String(key) == "jump_user" && fieldInput.isEmpty()) fieldInput = jumpUser;
    fieldEditing = true;
}

static String shortFingerprint(const String &fp) {
    return fp.length() > 20 ? fp.substring(7, 19) + "..." : (fp.isEmpty() ? String("not set") : fp);
}

// M5Launcher's boot loader opens Launcher only after a power-on or a
// deep-sleep wake (other resets start the app directly), so a short deep
// sleep returns to Launcher.
static bool launcherInstalled() {
    return esp_partition_find_first(ESP_PARTITION_TYPE_APP, ESP_PARTITION_SUBTYPE_APP_TEST, nullptr) != nullptr;
}
static void openLauncher() {
    status = "Launcher: press Enter to stay"; draw(); delay(1200);
    M5Cardputer.Display.setBrightness(0);
    esp_sleep_enable_timer_wakeup(100 * 1000);
    esp_deep_sleep_start();
}

static String updateValue() {
    switch (updates.state.load()) {
    case updater::State::Checking: return "checking...";
    case updater::State::Downloading: {
        uint32_t t = updates.total.load();
        return t ? String(uint32_t(uint64_t(updates.done.load()) * 100 / t)) + "%" : String("...");
    }
    case updater::State::Available: return "get v" + updates.manifest.version;
    case updater::State::Saved: return "open Launcher";
    case updater::State::UpToDate: return "up to date";
    case updater::State::Failed: return "failed; retry";
    default: return "check";
    }
}

// Check -> (newer, signed) download to SD -> Launcher installs it.
static void updateAction() {
    if (updates.busy()) return;
    if (updates.state.load() == updater::State::Saved) {
        if (launcherInstalled()) openLauncher(); else status = "Install /LabLink.bin with Launcher";
        return;
    }
    if (WiFi.status() != WL_CONNECTED) { status = "Wi-Fi offline"; return; }
    if (busy || terminalMode != TerminalMode::Off) { status = "Busy; try again"; return; }
    if (updates.state.load() == updater::State::Available) {
        if (!sdAvailable) { SPI.begin(40, 39, 14, 12); sdAvailable = SD.begin(12, SPI, 25000000); }
        if (!sdAvailable) { status = "Insert the SD card"; return; }
        updates.startDownload();
    } else updates.startCheck(APP_VERSION, &gateConfig);
    status = updates.message;
}

static const char *netKindName(int kind) { return kind == 0 ? "Home" : kind == 1 ? "Travel" : "Hotspot"; }
static void openNet(const String &name) {
    detailNet = name; menuSelection[int(Screen::NetDetail)] = 0; screen = Screen::NetDetail;
}
static std::vector<MenuItem> buildMenu() {
    std::vector<MenuItem> m;
    const bool online = WiFi.status() == WL_CONNECTED;
    switch (screen) {
    case Screen::Main:
        // Order must match CAROUSEL_ICON below.
        m.push_back({"Machines", "Wake, reboot, updates", [] { openMachines(); }});
        m.push_back({"Wake+SSH", "Wake, wait, then SSH (A)", [] { startWake(true); }});
        m.push_back({"SSH", "Terminal to " + serverName + " (S)", [] { startSsh(); }});
        m.push_back({"Monitors", kumaSummary(), [] { openMonitors(); }});
        m.push_back({"Agent Chat", "AI tools on " + serverName + " (C)", [] { startAgentChat(); }});
        m.push_back({"Settings", online ? "Wi-Fi: " + WiFi.SSID() : String("Wi-Fi offline"), [] { screen = Screen::Settings; }});
        if (vault.unlocked) m.push_back({"Lock", "Restart; PIN needed (L)", [] {
            status = "Locking; PIN needed"; draw(); delay(100); secureRestart(); }});
        break;
    case Screen::Monitors:
        // The helper sends what's down first.
        for (auto &k : kuma) {
            const String age = monitors::age(k.minutes).c_str(), name = k.label.c_str();
            const String word = k.state == monitors::Down ? "DOWN " + age : k.state == monitors::Up ? String("up") :
                k.state == monitors::Pending ? String("checking") : String("maintenance");
            m.push_back({name, word, [k, name, word, age] {
                const String detail = k.state == monitors::Up ? "up for " + age : word;
                if (k.box < 0) { status = name + ": " + detail; return; }
                kumaCheck = k; kumaBox = kumaBoxes[k.box];
                menuSelection[int(Screen::Check)] = 0; screen = Screen::Check; status = detail;
            }});
        }
        if (kumaAt) m.push_back({"Recent alerts", String(kumaAlerts.size()), [] {
            menuSelection[int(Screen::Alerts)] = 0; screen = Screen::Alerts; }});
        m.push_back({"Refresh", kumaAt ? String((millis() - kumaAt) / 60000) + " min ago" : String("ask Kuma"), [] { askKuma(); }});
        break;
    case Screen::Check: {
        const Target box{kumaBox.name.c_str(), kumaBox.label.c_str(), true};
        if (kumaBox.reboot) m.push_back({"Reboot", box.label, [box] { startHelperJob(HelperJob::Reboot, &box); }});
        if (kumaBox.wake) m.push_back({"Wake", box.label, [box] { startHelperJob(HelperJob::Wake, &box); }});
        m.push_back({"Check again", "ask Kuma", [] { screen = Screen::Monitors; askKuma(); }});
        break;
    }
    case Screen::Alerts:
        for (auto &k : kumaAlerts) {
            const String name = k.label.c_str(), what = String(k.state == monitors::Down ? "DOWN " : "up ") + monitors::age(k.minutes).c_str() + " ago";
            m.push_back({name, what, [name, what] { status = name + ": " + what; }});
        }
        if (kumaAlerts.empty()) m.push_back({"Nothing in 30 days", "", [] {}});
        break;
    case Screen::Updates:
        for (size_t i = 0; i < boxes.size(); ++i) {
            BoxStatus b = boxes[i];
            m.push_back({b.label, boxValue(b), [b] {
                String detail = b.pending == "-" ? String("No answer") :
                    b.pending + " updates (" + b.security + " security)";
                if (b.days != "-") detail += ", updated " + b.days + " d ago";
                if (b.rebootNeeded) detail += "; reboot needed";
                if (!b.rebootable) { status = detail; return; }
                Target t{b.name, b.label, true};
                startHelperJob(HelperJob::Reboot, &t);
                if (confirming) status = detail + ". Reboot? Y = yes";
            }});
        }
        m.push_back({"Refresh", boxes.empty() ? String("ask every box") :
                     String((millis() - boxesAt) / 60000) + " min ago", [] { startHelperJob(HelperJob::Status, nullptr); }});
        break;
    case Screen::Machines:
        m.push_back({"Updates", boxes.empty() ? String("check") : String(boxes.size()) + " boxes", [] { openUpdates(); }});
        if (targets.empty()) m.push_back({"Wake " + serverName, "W", [] { startWake(false); }});
        for (size_t i = 0; i < targets.size(); ++i) {
            Target t = targets[i];
            m.push_back({t.label, t.vm ? "reboot VM" : "wake", [t] {
                startHelperJob(t.vm ? HelperJob::Reboot : HelperJob::Wake, &t); }});
        }
        m.push_back({"Refresh list", "from " + helperName, [] { startHelperJob(HelperJob::List, nullptr); }});
        break;
    case Screen::Wifi:
        // What you're on, how to join another, the other saved ones, then the rest.
        if (online) {
            String name = WiFi.SSID();
            m.push_back({name, "connected", [name] {
                if (netKind(name) >= 0) openNet(name); else screen = Screen::WifiStatus; }, WiFi.RSSI()});
        } else m.push_back({"Not connected", "retry", [] { picker.request(); status = "Looking for saved networks..."; }});
        m.push_back({"Join a network", "scan (H)", [] { startScan(); }});
        for (auto &n : savedNets()) {
            if (online && WiFi.SSID() == n.name) continue;
            String name = n.name;
            m.push_back({name, String(netKindName(n.kind)) + (netOff(name) ? ", off" : ""), [name] { openNet(name); }});
        }
        m.push_back({"Advanced", "log, details", [] { menuSelection[int(Screen::WifiMore)] = 0; screen = Screen::WifiMore; }});
        break;
    case Screen::WifiMore:
        m.push_back({"Log", "what happened", [] { logScroll = 0; screen = Screen::Log; }});
        m.push_back({"Details", "IP, live signal", [] { screen = Screen::WifiStatus; }});
        m.push_back({"Reconnect", "", [] { WiFi.disconnect(false, false); picker.request(); status = "Reconnecting..."; }});
        if (hotspotSsid.isEmpty()) m.push_back({"Add hotspot", "phone", [] {
            startScan(); scanForHotspot = true; status = "Scanning for your hotspot (2.4 GHz)..."; }});
        if (ssid.isEmpty()) m.push_back({"Add travel", "router", [] {
            startScan(); scanForTravel = true; status = "Scanning for your travel router (2.4 GHz)..."; }});
        m.push_back({"Home only", homeNetworkRequested ? "On" : "Off", [] {
            homeNetworkRequested = !homeNetworkRequested; picker.request();
            status = homeNetworkRequested ? "Only Home networks" : "All saved networks"; }});
        break;
    case Screen::NetDetail: {
        const String name = detailNet;
        int kind = netKind(name);
        if (kind < 0) break;
        static const char *KIND[] = {"Home", "Travel router", "Phone hotspot"};
        bool current = online && WiFi.SSID() == name;
        bool off = netOff(name);
        m.push_back({current ? "Turn off" : "Connect now", current ? String("connected") : String(""), [name, current] {
            if (current) {
                setNetOff(name, true); configureNetworks();
                WiFi.disconnect(false, false); picker.request();
                Log.printf("wifi: '%s' turned off\n", name.c_str());
                status = name + " off; joining another network";
                return;
            }
            if (netOff(name)) { setNetOff(name, false); configureNetworks(); }
            homeNetworkRequested = false; picker.prefer(name); status = "Joining " + name + "...";
        }});
        if (current) m.push_back({"Signal", net::signalWord(WiFi.RSSI()), [] { screen = Screen::WifiStatus; }, WiFi.RSSI()});
        m.push_back({"Auto-join", off ? "Off" : "On", [name, off] {
            setNetOff(name, !off); configureNetworks();
            Log.printf("wifi: '%s' auto-join %s\n", name.c_str(), off ? "on" : "off");
            if (!off && WiFi.status() == WL_CONNECTED && WiFi.SSID() == name) { WiFi.disconnect(false, false); picker.request(); }
            status = name + (off ? " on" : " off");
        }});
        m.push_back({"Password", "change", [name, kind] {
            nextSsid = name; editingHome = kind == 0; editingHotspot = kind == 2;
            wifiInput = ""; wifiEdit = WifiEdit::Password; status = "";
        }});
        m.push_back({"Forget", "", [name] { forgetName = name; }});
        m.push_back({"Type", KIND[kind], nullptr});
        break;
    }
    case Screen::Settings: {
        int route = terminalRoute == "direct" ? 1 : terminalRoute == "jump" ? 2 : 0;
        String routeName = route == 1 ? String("Direct") : route == 2 ? "Via " + helperName : String("Auto");
        m.push_back({"Wi-Fi", online ? WiFi.SSID() : String("offline"), [] { screen = Screen::Wifi; }});
        m.push_back({"SSH route", routeName, [route] {
            static const char *ROUTE_KEY[] = {"auto", "direct", "jump"};
            saveConfigField("terminal_route", ROUTE_KEY[(route + 1) % 3], false); }});
        if (watchdogClient.configured)
            m.push_back({"Wake via", watchdogSelected ? String("Watchdog") : helperName, [] {
                configDoc["watchdog_bridge_enabled"] = !watchdogSelected;
                if (!vault.unlocked || vault.save(configDoc)) watchdogSelected = !watchdogSelected;
                else { configDoc["watchdog_bridge_enabled"] = watchdogSelected; status = "Route save failed"; } }});
        m.push_back({"Connections", "", [] { screen = Screen::Connections; }});
        m.push_back({"Display", "", [] { screen = Screen::Display; }});
        m.push_back({"Security", vault.unlocked ? "PIN" : "off", [] { screen = Screen::Security; }});
        m.push_back({"Update", updateValue(), [] { updateAction(); }});
        m.push_back({"About", APP_VERSION, [] { screen = Screen::About; }});
        break;
    }
    case Screen::Connections:
        m.push_back({"Server name", serverName, [] { editField("server_name", "Name of the machine to wake", false); }});
        m.push_back({"Helper name", helperName, [] { editField("helper_name", "Name of the always-on helper", false); }});
        m.push_back({helperName + " home", homeHost, [] { editField("home_ssh_host", helperName + " address at home", false); }});
        m.push_back({helperName + " away", host, [] { editField("ssh_host", helperName + " address away (VPN)", false); }});
        m.push_back({helperName + " port", String(port), [] { editField("ssh_port", helperName + " SSH port", true); }});
        m.push_back({"Wake user", user, [] { editField("ssh_user", "Wake account on " + helperName, false); }});
        m.push_back({"Jump user", jumpUser, [] { editField("jump_user", "Jump account on " + helperName, false); }});
        m.push_back({serverName + " home", terminalHost, [] { editField("terminal_host", serverName + " address at home", false); }});
        m.push_back({serverName + " away", terminalAwayHost, [] { editField("terminal_away_host", serverName + " address away (VPN)", false); }});
        m.push_back({serverName + " port", String(terminalPort), [] { editField("terminal_port", serverName + " SSH port", true); }});
        m.push_back({"SSH user", terminalUser.isEmpty() ? String("ask") : terminalUser, [] { editField("terminal_user", serverName + " user name", false); }});
        m.push_back({"Agent user", agentUser, [] { editField("agent_user", "Agent Chat user name", false); }});
        m.push_back({helperName + " key", shortFingerprint(fingerprint), [] { status = "Fingerprints: edit wake.json"; }});
        m.push_back({serverName + " key", shortFingerprint(terminalPin), [] { status = "Fingerprints: edit wake.json"; }});
        break;
    case Screen::Display:
        m.push_back({"Rotation", rotation == 0 ? "Normal" : "Flipped", [] { toggleRotation(); }});
        m.push_back({"Brightness", BRIGHTNESS_NAME[brightnessLevel], [] {
            brightnessLevel = (brightnessLevel + 1) % 4;
            M5Cardputer.Display.setBrightness(BRIGHTNESS[brightnessLevel]); saveUiPrefs(); }});
        m.push_back({"Screen off", DIM_NAME[dimSetting], [] { dimSetting = (dimSetting + 1) % 4; saveUiPrefs(); }});
        // Only shown when Launcher is installed.
        if (launcherInstalled()) m.push_back({"Open Launcher", "Enter there", [] { openLauncher(); }});
        break;
    case Screen::Security:
        if (vault.unlocked) {
            m.push_back({"Auto-lock", LOCK_NAME[lockSetting], [] { lockSetting = (lockSetting + 1) % 4; saveUiPrefs(); }});
            m.push_back({"Change PIN", "", [] {
                changingPin = true; clearPassword(vaultInput); vaultMode = VaultMode::CheckPin; status = ""; }});
            m.push_back({"New recovery code", "", [] {
                rotatingRecovery = true; clearPassword(vaultInput); vaultMode = VaultMode::CheckPin; status = ""; }});
            m.push_back({"Passkey recovery", "", [] {
                if (!gateConfig.configured) { status = "Set up the gate first"; return; }
                rotatingRecovery = rotatingViaPasskey = true;
                clearPassword(vaultInput); vaultMode = VaultMode::CheckPin; status = ""; }});
            if (gateConfig.configured) {
                m.push_back({"Passkey access", gateAccess.left(), [] {
                    if (gateAccess.active()) { gateAccess.clear(); status = "Passkey access ended"; return; }
                    gateSkipped = false; gateNeedsApproval(); }});
                m.push_back({"Phone required", gateRequired ? "On" : "Off", [] {
                    if (!gateCertLoginOk.load()) { status = "First wake or SSH with the pass"; return; }
                    configDoc["gate_required"] = !gateRequired;
                    if (!vault.save(configDoc)) { configDoc["gate_required"] = gateRequired; status = "Storage write failed"; return; }
                    gateRequired = !gateRequired;
                    status = gateRequired ? "Phone required: saved" : "Phone no longer required"; }});
                if (!privateKey.isEmpty() || !terminalKey.isEmpty())
                    m.push_back({"Remove old keys", "", [] {
                        static uint32_t armedAt = 0;
                        if (!gateCertLoginOk.load()) { status = "First wake or SSH with the pass"; return; }
                        if (!armedAt || millis() - armedAt > 5000) { armedAt = millis(); status = "Select again to delete old keys"; return; }
                        armedAt = 0;
                        JsonDocument old; old.set(configDoc);
                        configDoc.remove("wake_private_key"); configDoc.remove("terminal_private_key");
                        if (!vault.save(configDoc)) { configDoc.set(old); status = "Storage write failed"; return; }
                        clearPassword(privateKey); clearPassword(terminalKey);
                        status = "Old keys deleted; press K"; }});
            }
            m.push_back({"SD backup", "K", [] {
                status = backupVaultToSd() ? "Encrypted SD backup saved" : "Backup failed; check SD card"; }});
            m.push_back({"Lock & restart", "L", [] {
                status = "Locking; PIN needed"; draw(); delay(100); secureRestart(); }});
        } else {
            m.push_back({"Encrypt storage", "E", [] {
                clearPassword(vaultInput); clearPassword(vaultNewPin);
                vaultFromSdPlaintext = true; beginFreshVault(); }});
        }
        if (BackupRoute::compiled())
            m.push_back({"Away VPN", !backupRoute.configured ? String("not set up") : awayVpnAuto ? String("Auto") : String("Off"), [] {
                if (!backupRoute.configured) { status = "Add backup_wg to the vault first"; return; }
                saveConfigField("away_vpn", awayVpnAuto ? "off" : "auto", false);
                status = awayVpnAuto ? "VPN on hotspot/unknown Wi-Fi" : "Away VPN off (restart to drop)"; }});
        break;
    case Screen::WifiStatus: case Screen::About: case Screen::Log: break;
    }
    return m;
}

// Top of the Log screen: where the device is and whether it can reach home.
static std::vector<String> logSummary() {
    std::vector<String> l;
    const bool online = WiFi.status() == WL_CONNECTED;
    l.push_back(online ? String(atHome() ? "Home " : WiFi.SSID() == hotspotSsid ? "Hotspot " : "Travel ") + WiFi.SSID() + " " + WiFi.localIP().toString()
                       : String("Wi-Fi offline"));
    if (!BackupRoute::compiled()) l.push_back("Away VPN: not in this build");
    else if (!backupRoute.configured) l.push_back("Away VPN: not set up");
    else if (!vpnWanted()) l.push_back(String("Away VPN: ") + (awayVpnAuto ? "idle (not needed)" : "Off"));
    else l.push_back(String(backupRoute.message()) + " -> " + backupRoute.endpoint);
    if (!gateConfig.configured) l.push_back("Gate: not set up");
    else l.push_back("Gate " + (gateConfig.address.isEmpty() ? gateConfig.host + " (DNS)" : gateConfig.address) + ":" + String(gateConfig.port));
    if (online && !hotspotSsid.isEmpty() && WiFi.SSID() == hotspotSsid && !backupRoute.configured)
        l.push_back("Hotspot has no route home: set up Away VPN");
    return l;
}

static std::vector<String> infoLines() {
    std::vector<String> l;
    const bool online = WiFi.status() == WL_CONNECTED;
    if (screen == Screen::WifiStatus) {
        l.push_back(online ? "Network  " + WiFi.SSID() : String("Network  offline"));
        if (online) {
            l.push_back("Type     " + String(atHome() ? "Home" : WiFi.SSID() == hotspotSsid ? "Hotspot" : "Travel"));
            l.push_back("Address  " + WiFi.localIP().toString());
            l.push_back("Gateway  " + WiFi.gatewayIP().toString());
            l.push_back("Signal   " + String(WiFi.RSSI()) + " dBm, " + net::signalWord(WiFi.RSSI()));
            l.push_back("Channel  " + String(WiFi.channel()));
            l.push_back("AP       " + WiFi.BSSIDstr());
        }
        l.push_back("Mode     " + String(homeNetworkRequested ? "Home only" : "All saved"));
    } else {
        l.push_back(String(APP_NAME) + " " + APP_VERSION);
        l.push_back("Storage  " + String(vault.unlocked ? "encrypted (PIN)" : "SD card (plain)"));
        l.push_back("Wake     " + (watchdogSelected ? String("watchdog bridge") : helperName) + (privateKey.isEmpty() ? " (no key)" : ""));
        l.push_back("SSH key  " + String(terminalKey.isEmpty() ? "none" : "set") + ", route " + terminalRoute);
        l.push_back("Address  " + (online ? WiFi.localIP().toString() : String("offline")));
        l.push_back("Memory   " + String(ESP.getFreeHeap() / 1024) + " KB free");
        l.push_back("Uptime   " + String(millis() / 60000) + " min");
        int battery = M5Cardputer.Power.getBatteryLevel();
        if (battery >= 0 && battery <= 100) l.push_back("Battery  " + String(battery) + "%");
    }
    return l;
}

static void drawHeader(const String &title) {
    auto &d = M5Cardputer.Display;
    d.fillRect(0, 0, d.width(), 14, ui::BG);
    ui::strong(4, 3, title, ui::INK);
    ui::body();
    const bool up = WiFi.status() == WL_CONNECTED;
    String right = up ? WiFi.SSID() : String("no Wi-Fi");
    if (right.length() > 16) right = right.substring(0, 15) + "~";
    const int rx = d.width() - 4 - d.textWidth(right);
    d.setTextColor(up ? ui::DIM : ui::BAD, ui::BG); d.setCursor(rx, 3); d.print(right);
    d.fillCircle(rx - 6, 6, 2, up ? ui::OK : ui::BAD);
    if (vault.unlocked) {   // small padlock: storage is encrypted
        d.drawRoundRect(rx - 17, 3, 6, 5, 2, ui::DIM); d.fillRect(rx - 18, 6, 8, 5, ui::DIM);
    }
    d.drawFastHLine(0, 14, d.width(), ui::LINE);
    d.setTextColor(ui::INK, ui::BG);
}

// Footer: key hints in grey, status in its own colour, confirmations inverted.
static void drawFooter(const String &text, uint16_t colour) {
    auto &d = M5Cardputer.Display;
    const int y = d.height() - 11;
    String t = text.length() > 39 ? text.substring(0, 39) : text;
    ui::body();
    if (colour == ui::INK && confirming) {
        d.fillRect(0, y - 1, d.width(), 12, ui::INK);
        d.setTextColor(ui::BG, ui::INK); d.setCursor(3, y + 1); d.print(t);
        return;
    }
    d.fillRect(0, y - 1, d.width(), 12, ui::BG);
    d.drawFastHLine(0, y - 2, d.width(), ui::LINE);
    d.setTextColor(colour, ui::BG); d.setCursor(3, y + 1); d.print(t);
}

// The footer for menu screens: what just happened, or else what keys do.
static void statusFooter(const char *hint) {
    if (confirming) drawFooter(status + "  ENTER=yes", ui::INK);
    else if (status.isEmpty() || status == "Starting") drawFooter(hint, ui::DIM);
    else drawFooter(status, busy ? ui::INK : ui::tone(status));
}

// ---- Carousel icons (simple vector drawings, scale with r) --------------------
enum class Icon { Wake, WakeSsh, Ssh, Monitors, Agent, Settings, Lock };
static const Icon CAROUSEL_ICON[] = {Icon::Wake, Icon::WakeSsh, Icon::Ssh, Icon::Monitors, Icon::Agent, Icon::Settings, Icon::Lock};

static void drawPower(int cx, int cy, int r, uint16_t c) {
    auto &d = M5Cardputer.Display;
    int t = r / 5 + 1;
    d.fillArc(cx, cy, r - t, r, 300, 360, c);
    d.fillArc(cx, cy, r - t, r, 0, 240, c);
    d.fillRoundRect(cx - t / 2 - 1, cy - r - 2, t + 2, r + 2, 2, c);
}
static void drawIcon(Icon icon, int cx, int cy, int r, uint16_t c) {
    auto &d = M5Cardputer.Display;
    switch (icon) {
    case Icon::Wake:
        drawPower(cx, cy, r, c);
        break;
    case Icon::WakeSsh: {
        drawPower(cx - r / 3, cy, r * 2 / 3, c);
        int x = cx + r / 2, h = r / 2, t = r / 6 + 1;
        d.fillTriangle(x, cy - h, x + h, cy, x, cy + h, c);
        d.fillTriangle(x, cy - h + t * 2, x + h - t * 2, cy, x, cy + h - t * 2, ui::BG);
        break;
    }
    case Icon::Ssh: {
        int w = r * 2, h = r * 3 / 2, x = cx - r, y = cy - h / 2, t = r / 8 + 1;
        d.fillRoundRect(x, y, w, h, 4, c);
        d.fillRoundRect(x + t, y + t + r / 4, w - 2 * t, h - 2 * t - r / 4, 2, ui::BG);
        int px = x + r / 3, py = cy + r / 8, s = r / 3;
        d.fillTriangle(px, py - s, px + s, py, px, py + s, c);
        d.fillTriangle(px, py - s + t * 2, px + s - t * 2, py, px, py + s - t * 2, ui::BG);
        d.fillRect(px + s + 2, py + s - t, s, t, c);
        break;
    }
    case Icon::Monitors: {   // heartbeat line
        const float xs[] = {-1, -0.45f, -0.2f, 0.15f, 0.4f, 1}, ys[] = {0.1f, 0.1f, -0.8f, 0.8f, 0.1f, 0.1f};
        for (int k = 0; k < 5; ++k)
            d.drawWideLine(cx + xs[k] * r, cy + ys[k] * r, cx + xs[k + 1] * r, cy + ys[k + 1] * r, r / 12 + 1, c);
        break;
    }
    case Icon::Agent: {   // speech bubble with three dots
        int w = r * 2, h = r * 3 / 2, x = cx - r, y = cy - h / 2 - r / 6, t = r / 8 + 1;
        d.fillRoundRect(x, y, w, h, r / 3, c);
        d.fillRoundRect(x + t, y + t, w - 2 * t, h - 2 * t, r / 3 - t > 1 ? r / 3 - t : 2, ui::BG);
        d.fillTriangle(x + r / 2, y + h - t, x + r / 2 + r / 2, y + h - t, x + r / 3, y + h + r / 3, c);
        d.fillTriangle(x + r / 2 + t, y + h - t - 1, x + r / 2 + r / 2 - t, y + h - t - 1, x + r / 3 + t / 2, y + h + r / 3 - t * 2, ui::BG);
        for (int k = -1; k <= 1; ++k) d.fillCircle(cx + k * r / 2, y + h / 2, r / 7 + 1, c);
        break;
    }
    case Icon::Settings: {
        for (int k = 0; k < 8; ++k) {
            float a = k * PI / 4;
            d.fillCircle(cx + cosf(a) * r * 0.8f, cy + sinf(a) * r * 0.8f, r / 4, c);
        }
        d.fillCircle(cx, cy, r * 3 / 4, c);
        d.fillCircle(cx, cy, r / 3, ui::BG);
        break;
    }
    case Icon::Lock: {
        int w = r * 3 / 2, h = r, x = cx - w / 2, y = cy - r / 6, t = r / 5 + 1;
        d.fillArc(cx, y, r / 2 - t, r / 2, 180, 360, c);
        d.fillRect(cx - r / 2, y - 1, t, 3, c); d.fillRect(cx + r / 2 - t, y - 1, t, 3, c);
        d.fillRoundRect(x, y, w, h, 4, c);
        d.fillCircle(cx, y + h / 2 - 2, t, ui::BG);
        d.fillRect(cx - t / 3, y + h / 2 - 2, t * 2 / 3 + 1, h / 3, ui::BG);
        break;
    }
    }
}

static void drawCarousel(const std::vector<MenuItem> &items, int sel) {
    auto &d = M5Cardputer.Display;
    const int n = items.size(), cx = d.width() / 2, cy = 50;
    if (!n) return;
    // Neighbours: small and dark either side; the selection large and white in the centre.
    auto at = [&](int offset) { return ((sel + offset) % n + n) % n; };
    drawIcon(CAROUSEL_ICON[at(-1)], 38, cy, 13, ui::LINE);
    drawIcon(CAROUSEL_ICON[at(1)], d.width() - 38, cy, 13, ui::LINE);
    drawIcon(CAROUSEL_ICON[sel], cx, cy, 28, ui::INK);
    d.fillTriangle(6, cy, 12, cy - 6, 12, cy + 6, ui::DIM);
    d.fillTriangle(d.width() - 6, cy, d.width() - 12, cy - 6, d.width() - 12, cy + 6, ui::DIM);
    ui::big(); d.setTextColor(ui::INK, ui::BG);
    d.setCursor(cx - d.textWidth(items[sel].label) / 2, 84); d.print(items[sel].label);
    ui::body(); d.setTextColor(ui::DIM, ui::BG);
    const String &hint = items[sel].value;
    d.setCursor(cx - d.textWidth(hint) / 2, 106); d.print(hint);
    for (int i = 0; i < n; ++i)   // page marks
        d.fillRect(cx - (n - 1) * 6 + i * 12 - (i == sel ? 4 : 2), 116, i == sel ? 8 : 4, 2, i == sel ? ui::INK : ui::LINE);
}

// Boot splash: the LabLink mark in black and white.
static void drawSplash() {
    auto &d = M5Cardputer.Display;
    d.fillScreen(ui::BG);
    const int cx = d.width() / 2, cy = 48;
    d.fillRoundRect(cx - 34, cy - 30, 68, 60, 10, ui::INK);
    d.fillRoundRect(cx - 30, cy - 20, 60, 46, 6, ui::BG);
    for (int i = 0; i < 3; ++i) d.fillCircle(cx - 24 + i * 7, cy - 25, 2, ui::BG);
    drawPower(cx, cy + 4, 15, ui::INK);
    ui::big(); d.setTextColor(ui::INK, ui::BG);
    d.setCursor(cx - d.textWidth(APP_NAME) / 2, 86); d.print(APP_NAME);
    ui::body(); d.setTextColor(ui::DIM, ui::BG);
    String sub = String("wake + ssh  v") + APP_VERSION;
    d.setCursor(cx - d.textWidth(sub) / 2, 114); d.print(sub);
}

static void drawMenu() {
    auto &d = M5Cardputer.Display;
    drawHeader(screenTitle(screen));
    const int top = 17, bottom = d.height() - 13, L = 4;
    ui::body();
    if (fieldEditing) {
        ui::text(L, top + 6, fieldLabel, ui::DIM);
        ui::bold(); ui::text(L, top + 20, fieldInput + "_"); ui::body();
        drawFooter("ENTER save   DEL erase   ` cancel", ui::DIM);
        return;
    }
    if (!forgetName.isEmpty()) {
        ui::text(L, top + 8, "Forget this network?", ui::DIM);
        ui::bold(); ui::text(L, top + 22, forgetName); ui::body();
        drawFooter("ENTER forget   other key: keep", ui::DIM);
        return;
    }
    if (screen == Screen::Log) {
        // Live summary first, then the log (newest at the bottom), wrapped to the screen.
        const int cols = 39, rowH = 10, rows = (bottom - top - 2) / rowH;
        std::vector<String> wrapped;
        auto wrap = [&](const String &line) {
            if (line.isEmpty()) { wrapped.push_back(""); return; }
            for (int i = 0; i < int(line.length()); i += i ? cols - 2 : cols)
                wrapped.push_back(i ? "  " + line.substring(i, i + cols - 2) : line.substring(0, cols));
        };
        for (auto &line : logSummary()) wrap(line);
        const int summaryRows = wrapped.size();
        wrapped.push_back("---------------------------------------");
        for (auto &line : Log.lines()) wrap(line);
        const int maxScroll = std::max(0, int(wrapped.size()) - rows);
        if (logScroll > maxScroll) logScroll = maxScroll;
        const int first = maxScroll - logScroll;
        for (int r = 0; r < rows && first + r < int(wrapped.size()); ++r) {
            const String &t = wrapped[first + r];
            uint16_t c = t.indexOf("fail") >= 0 || t.indexOf("NOT") >= 0 || t.indexOf("refused") >= 0 ? ui::BAD : first + r < summaryRows ? ui::INK : ui::DIM;
            ui::text(L, top + 2 + r * rowH, t, c);
        }
        drawFooter(logScroll ? "; older  . newer  ` back  (scrolled)" : "; older  . newer  C clear  ` back", ui::DIM);
        return;
    }
    if (screen == Screen::WifiStatus || screen == Screen::About) {
        int y = top + 3;
        for (auto &line : infoLines()) {   // "Label    value": label grey, value white
            if (line.length() > 9 && line[8] == ' ') { ui::text(L, y, line.substring(0, 9), ui::DIM); ui::text(L + 54, y, line.substring(9)); }
            else ui::text(L, y, line);
            y += 11;
        }
        drawFooter("` back", ui::DIM);
        return;
    }
    auto items = buildMenu();
    if (screen == Screen::Main) {
        int &sel = menuSelection[0];
        if (sel >= int(items.size())) sel = 0;
        drawCarousel(items, sel);
        statusFooter(", / left right   ENTER select");
        return;
    }
    const bool dense = denseScreen(screen);
    const int rowH = dense ? 12 : 21, visible = (bottom - top) / rowH;
    int &sel = menuSelection[int(screen)], &first = menuTop[int(screen)];
    if (items.empty()) sel = 0; else if (sel >= int(items.size())) sel = items.size() - 1;
    if (sel < first) first = sel;
    if (sel >= first + visible) first = sel - visible + 1;
    for (int row = 0; row < visible && first + row < int(items.size()); ++row) {
        const auto &item = items[first + row];
        const int y = top + row * rowH;
        const bool chosen = first + row == sel;
        const uint16_t bg = chosen ? ui::INK : ui::BG, fg = chosen ? ui::BG : ui::INK;
        if (chosen) d.fillRect(2, y, d.width() - 4, rowH - 2, ui::INK);
        if (dense) { ui::body(); d.setTextColor(fg, bg); d.setCursor(8, y + 2); }
        else { ui::bold(); d.setTextColor(fg, bg); d.setCursor(8, y + 2); }
        const uint16_t side = chosen ? ui::BG : ui::DIM;
        String v = item.value.length() > 18 ? item.value.substring(0, 17) + "~" : item.value;
        const int right = d.width() - 8 - (item.rssi ? 16 : 0);
        ui::body(); const int valueX = right - d.textWidth(v);
        if (!dense) ui::bold();
        d.setTextColor(fg, bg); d.setCursor(8, y + 2); d.print(ui::fit(item.label, valueX - 14));
        ui::body();
        if (item.rssi) ui::bars(d.width() - 8, y + 6, item.rssi, side);
        if (!v.isEmpty()) { d.setTextColor(side, bg); d.setCursor(valueX, y + (dense ? 2 : 7)); d.print(v); }
    }
    ui::body();
    if (first > 0) d.fillTriangle(d.width() - 8, top + 1, d.width() - 12, top + 5, d.width() - 4, top + 5, ui::DIM);
    if (first + visible < int(items.size())) d.fillTriangle(d.width() - 8, bottom - 1, d.width() - 12, bottom - 5, d.width() - 4, bottom - 5, ui::DIM);
    statusFooter(screen == Screen::Wifi ? "; . move  ENTER open  H scan  ` back" : "; up  . down  ENTER open  ` back");
}

static void menuKeys(const Keyboard_Class::KeysState &keys) {
    if (fieldEditing) {
        for (char c : keys.word) {
            if (c == '`' && !keys.fn) { fieldEditing = false; status = "Unchanged"; return; }
            if (c >= 32 && c <= 126 && fieldInput.length() < 64 && (!fieldNumeric || (c >= '0' && c <= '9'))) fieldInput += c;
        }
        if (erasePressed(keys) && !fieldInput.isEmpty()) fieldInput.remove(fieldInput.length() - 1);
        if (keys.enter) { fieldEditing = false; fieldInput.trim(); saveConfigField(fieldKey, fieldInput, fieldNumeric); }
        return;
    }
    if (!forgetName.isEmpty()) {
        String name = forgetName; forgetName = "";
        if (!keys.enter) { status = "Kept"; return; }
        if (!forgetNet(name)) { status = "Storage write failed"; return; }
        Log.printf("wifi: forgot '%s'\n", name.c_str());
        screen = Screen::Wifi; status = "Forgot " + name;
        return;
    }
    if (screen == Screen::Log) {
        for (char c : pressedChars(keys)) {
            if (c == ';') { logScroll += 3; return; }
            if (c == '.') { logScroll = std::max(0, logScroll - 3); return; }
            if (c == 'c' || c == 'C') { Log.clear(); logScroll = 0; status = "Log cleared"; return; }
            if (c == '`' || c == ',') { screen = parentOf(screen); status = ""; return; }
        }
        return;
    }
    auto items = buildMenu();
    int &sel = menuSelection[int(screen)];
    const bool info = screen == Screen::WifiStatus || screen == Screen::About;
    if (screen == Screen::Main && !items.empty()) {
        for (char c : pressedChars(keys)) {
            if (c == ',' || c == ';') { sel = (sel + items.size() - 1) % items.size(); return; }
            if (c == '/' || c == '.') { sel = (sel + 1) % items.size(); return; }
        }
    }
    for (char c : pressedChars(keys)) {
        // Arrows: ; up, . down, , back, / open (with or without Fn).
        if (c == ';') { if (!items.empty()) sel = (sel + items.size() - 1) % items.size(); return; }
        if (c == '.') { if (!items.empty()) sel = (sel + 1) % items.size(); return; }
        if (c == '`' || c == ',') { if (screen != Screen::Main) screen = parentOf(screen); status = ""; return; }
        if (c == '/') { if (!info && sel < int(items.size()) && items[sel].action) { status = ""; items[sel].action(); } return; }
        if (keys.fn) continue;
        switch (c) {
        case 'w': case 'W': startWake(false); return;
        case 'a': case 'A': startWake(true); return;
        case 's': case 'S': startSsh(); return;
        case 'c': case 'C': startAgentChat(); return;
        case 'm': case 'M': openMonitors(); return;
        case 'h': case 'H': startScan(); return;
        case 'r': case 'R': toggleRotation(); return;
        case 'k': case 'K': if (vault.unlocked) status = backupVaultToSd() ? "Encrypted SD backup saved" : "Backup failed; check SD card"; return;
        case 'l': case 'L': if (vault.unlocked) { status = "Locking; PIN needed"; draw(); delay(100); secureRestart(); } return;
        case 'e': case 'E': if (!vault.unlocked) { vaultFromSdPlaintext = true; beginFreshVault(); } return;
        default: break;
        }
    }
    if (erasePressed(keys) && screen != Screen::Main) { screen = parentOf(screen); status = ""; return; }
    if (keys.enter) {
        if (info) { screen = parentOf(screen); return; }
        if (sel < int(items.size()) && items[sel].action) { status = ""; items[sel].action(); }
    }
}

void setup() {
    auto cfg = M5.config();
    M5Cardputer.begin(cfg, true);
    Serial.begin(115200);
    Log.println("cardputer_wake: boot");
    if (esp_reset_reason() != ESP_RST_SW || backupMagic != 0x43505747 || backupRequested > 1 ||
        !BackupRoute::compiled()) backupRequested = 0;
    backupMagic = 0x43505747;
    Log.printf("cardputer_wake: reset reason %d\n", int(esp_reset_reason()));
    {
        esp_reset_reason_t why = esp_reset_reason();
        bool crashed = why == ESP_RST_PANIC || why == ESP_RST_INT_WDT || why == ESP_RST_TASK_WDT || why == ESP_RST_WDT;
        if (crashed && vpnBreadcrumb[0] && strnlen(vpnBreadcrumb, sizeof(vpnBreadcrumb)) < sizeof(vpnBreadcrumb))
            Log.printf("cardputer_wake: crashed after vpn step '%s'\n", vpnBreadcrumb);
        vpnBreadcrumb[0] = 0;
    }
    loadRotation();
    M5Cardputer.Display.setRotation(rotation);
    loadUiPrefs();
    drawSplash();
    delay(900);
    lastActivity = millis();
    Log.printf("cardputer_wake: board %d, display %dx%d, rotation %d\n", int(M5.getBoard()),
        int(M5Cardputer.Display.width()), int(M5Cardputer.Display.height()), int(rotation));
    results = xQueueCreate(1, sizeof(Result));
    if (!results) { status = "Not enough memory"; draw(); return; }
#if !defined(CARDPUTER_DISABLE_VAULT)
    if (vault.exists()) {
        vaultMode = vault.isLegacy() ? VaultMode::Legacy : vault.hasPin() ? VaultMode::Unlock : VaultMode::Recovery;
        status = vaultMode == VaultMode::Recovery ? "PIN erased; enter recovery code" : "";
        draw(); return;
    }
#endif
    SPI.begin(40, 39, 14, 12);
    sdAvailable = SD.begin(12, SPI, 25000000);
#if !defined(CARDPUTER_DISABLE_VAULT)
    if (sdAvailable && SD.exists("/wake.vault")) {
        File file = SD.open("/wake.vault");
        if (!file || file.size() < 8 + CredentialVault::tagSize || file.size() > CredentialVault::maxBlob) {
            status = "Invalid wake.vault size"; draw(); return;
        }
        importVault.resize(file.size());
        if (file.read(importVault.data(), importVault.size()) != importVault.size()) {
            importVault.clear(); status = "Cannot read wake.vault"; draw(); return;
        }
        file.close();
        vaultMode = VaultMode::Import; status = ""; draw(); return;
    }
#endif
#if defined(CARDPUTER_DISABLE_VAULT)
    // Diagnostic mode must remain usable after a factory wipe, even without
    // wake.json. It initializes an empty network profile so H/R/key logging
    // can be tested before provisioning SSH credentials.
    // When the card does hold wake.json (and wake_key.pem), load it so wake
    // and SSH can be tested in this build too.
    ready = true;
    bool configLoaded = loadConfig();
    if (!configLoaded) Log.println(String("config not loaded: ") + status);
    startNetwork();
    status = configLoaded ? "Debug: wake.json loaded from SD" : "Diag: no SD config; H tests Wi-Fi";
#else
    ready = loadConfig();
    if (ready) { vaultFromSdPlaintext = true; beginFreshVault(); }
#endif
    draw();
}

void loop() {
    M5Cardputer.update();
    // isChange() is one-shot (it records the new key count), so read it exactly
    // once per loop and share the result. Calling it twice swallowed every key.
    const bool keyEvent = M5Cardputer.Keyboard.isChange() && M5Cardputer.Keyboard.isPressed();
    // Screen off after the chosen idle time; the next key only wakes it.
    if (keyEvent) {
        lastActivity = millis();
        if (screenAsleep) {
            screenAsleep = false;
            M5Cardputer.Display.setBrightness(BRIGHTNESS[brightnessLevel]);
            delay(150); M5Cardputer.update(); return;
        }
    } else if (vault.unlocked && LOCK_MS[lockSetting] && !busy && !waitingForSsh &&
               millis() - lastActivity > (terminalMode == TerminalMode::Running ? SSH_LOCK_MS : LOCK_MS[lockSetting])) {
        // Auto-lock: restarting wipes the keys from RAM; the PIN is needed again.
        Log.println("vault: auto-lock after idle");
        secureRestart();
    } else if (!screenAsleep && DIM_MS[dimSetting] && terminalMode != TerminalMode::Running &&
               millis() - lastActivity > DIM_MS[dimSetting]) {
        screenAsleep = true;
        M5Cardputer.Display.setBrightness(0);
    }
    if (vaultMode != VaultMode::Off) {
        if (keyEvent) {
            vaultKeys(M5Cardputer.Keyboard.keysState()); draw();
        }
        delay(20); return;
    }
    if (gateAskWhenOnline && !gateFlow.busy() && WiFi.status() == WL_CONNECTED &&
        backupRoute.usable(vpnWanted(), atHome()) && terminalMode == TerminalMode::Off && !busy) {
        gateAskWhenOnline = false;
        gateNeedsApproval(); draw();
    }
    if (gateFlow.busy()) {
        static uint32_t lastDraw = 0;
        if (gateFlow.state == gate::State::Pending) {
            gateFlow.tick(gateConfig, gateAccess);
            if (gateFlow.state == gate::State::Approved) { status = gateFlow.message; lastActivity = millis(); }
        }
        if (keyEvent) {
            auto keys = M5Cardputer.Keyboard.keysState();
            bool cancel = false, retry = false;
            for (char c : keys.word) { if (c == '`') cancel = true; if (c == 'r' || c == 'R') retry = true; }
            if (gateFlow.state == gate::State::Pending && cancel) {
                gateFlow.cancel();
                if (gateRequired) status = "Phone approval required";
                else { gateSkipped = true; status = "Passkey cancelled; stored keys"; }
            } else if (gateFlow.state != gate::State::Pending && retry) {
                gateFlow.reset(); gateSkipped = false; gateNeedsApproval();
            } else if (gateFlow.state != gate::State::Pending && (keys.enter || cancel)) {
                if (gateFlow.state != gate::State::Approved) { status = gateFlow.message; gateSkipped = !gateRequired; }
                gateFlow.reset();
            }
            draw(); lastDraw = millis();
        } else if (millis() - lastDraw > 1000) { draw(); lastDraw = millis(); }
        delay(20); return;
    }
    if (sdImportWaiting && !busy && !gateLocked() && terminalMode == TerminalMode::Off) { importKeysFromSd(); draw(); }
    // Phone required: until approved, only Wi-Fi settings are reachable.
    if (!busy && gateLockScreen()) {
        if (keyEvent) {
            auto keys = M5Cardputer.Keyboard.keysState();
            bool wifi = false, lock = false;
            for (char c : keys.word) { if (c == 'w' || c == 'W') wifi = true; if (c == 'l' || c == 'L') lock = true; }
            if (lock) { status = "Locking; PIN needed"; draw(); delay(100); secureRestart(); }
            else if (wifi) { screen = Screen::Wifi; status = ""; }
            else if (keys.enter) gateNeedsApproval();
        }
        static uint32_t lockDraw = 0;
        if (keyEvent || millis() - lockDraw > 1000) { draw(); lockDraw = millis(); }
        delay(20); return;
    }
    if (terminalMode != TerminalMode::Off) {
        TerminalOutput output;
        bool changed = false;
        // Bound work per frame so heavy output cannot starve the keyboard.
        for (int i = 0; i < 16 && terminalRx && xQueueReceive(terminalRx, &output, 0) == pdTRUE; ++i) {
            for (size_t j = 0; j < output.length; ++j) terminalScreen.put(output.text[j]);
            if (output.done) terminalMode = TerminalMode::Closed;
            lastActivity = millis();
            changed = true;
        }
        if (terminalScreen.replyLength && terminalConnected.load() &&
            uxQueueSpacesAvailable(terminalTx) >= terminalScreen.replyLength) {
            for (size_t i = 0; i < terminalScreen.replyLength; ++i) xQueueSend(terminalTx, &terminalScreen.reply[i], 0);
            terminalScreen.replyLength = 0;
        }
        if (keyEvent) {
            terminalKeys(M5Cardputer.Keyboard.keysState());
            changed = true;
        }
        if (changed) draw();
        delay(20);
        return;
    }
    if (updates.finished.exchange(false)) {
        status = updates.message;
        Log.printf("update: %s\n", updates.message);
        draw();
    } else if (updates.busy() && terminalMode == TerminalMode::Off) {
        static uint32_t lastUpdateDraw = 0;
        if (millis() - lastUpdateDraw > 700) { lastUpdateDraw = millis(); draw(); }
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
        Log.printf("helper: %s (accepted=%d)\n", result.message, int(result.accepted));
        busy = false; status = result.message;
        if (helperJob == HelperJob::List) {
            std::vector<Target> parsed;
            if (result.accepted && parseTargets(helperListReply, parsed)) {
                targets = parsed;
                status = String(targets.size()) + " on " + helperName + "'s list";
            } else if (result.accepted) status = "List unreadable";
            helperListReply = "";
        } else if (helperJob == HelperJob::Status) {
            std::vector<BoxStatus> parsed;
            if (result.accepted && parseStatus(helperListReply, parsed)) {
                boxes = parsed; boxesAt = millis();
                int reboots = 0, pending = 0;
                for (auto &b : boxes) { reboots += b.rebootNeeded; pending += b.pending != "-" && b.pending != "0"; }
                status = String(pending) + " with updates, " + String(reboots) + " need reboot";
            } else if (result.accepted) status = "Status unreadable";
            helperListReply = "";
        } else if (helperJob == HelperJob::Monitors) {
            monitors::Report report;
            if (result.accepted && monitors::parse(helperListReply.c_str(), report)) {
                const bool beep = kumaAt && monitors::newlyDown(kuma, report.list);
                kuma = report.list; kumaAlerts = report.alerts; kumaBoxes = report.boxes; kumaAt = millis(); status = kumaSummary();
                if (beep) { M5Cardputer.Speaker.tone(1760, 180); screenAsleep = false; M5Cardputer.Display.setBrightness(BRIGHTNESS[brightnessLevel]); }
            } else if (result.accepted) status = "Monitor list unreadable";
            helperListReply = "";
        }
        if (connectAfterWake && result.accepted) {
            waitingForSsh = busy = true;
            waitStarted = millis(); lastProbe = millis() - 3000;
            status = "Waiting for SSH; Fn+Q cancels";
        }
        connectAfterWake = false; draw();
        }
    }
    if (!picker.missed.isEmpty()) {
        status = picker.missed;
        picker.missed = ""; draw();
    }
    if (ready && !busy && !confirming && wifiEdit == WifiEdit::None && scanState == ScanState::None) {
        bool before = WiFi.status() == WL_CONNECTED;
        picker.tick(homeNetworkRequested && homeCount > 0);
        if (homeNetworkRequested && homeCount == 0) status = "No Home networks saved; press H to scan";
        else if (!before && WiFi.status() == WL_CONNECTED) status = atHome() ? "Connected to Home Wi-Fi" : "Wi-Fi connected";
    }
    if (ready && !busy && !confirming && wifiEdit == WifiEdit::None &&
        scanState == ScanState::Scanning && !picker.scanning() && millis() - lastAttempt >= 10000) {
        {
            // A scan fails while the station is still trying to join a network.
            picker.pause();
            if (WiFi.status() != WL_CONNECTED) { WiFi.disconnect(false, false); delay(150); }
            int foundCount = WiFi.scanNetworks(false);
            if (foundCount < 0) { WiFi.scanDelete(); delay(300); foundCount = WiFi.scanNetworks(false); }
            Log.printf("wifi scan result: %d\n", foundCount);
            scanCount = 0;
            for (int i = 0; i < foundCount; ++i) {
                String found = WiFi.SSID(i);
                Log.printf("  '%s' channel %d signal %d security %d\n", found.c_str(),
                    int(WiFi.channel(i)), int(WiFi.RSSI(i)), int(WiFi.encryptionType(i)));
                if (found.isEmpty() || found.length() > 32) continue;
                bool duplicate = false;
                for (int j = 0; j < scanCount; ++j) if (scanSsids[j] == found) duplicate = true;
                if (duplicate) continue;
                if (scanCount < MAX_SCAN) {
                    memcpy(scanBssid[scanCount], WiFi.BSSID(i), 6);
                    scanChannel[scanCount] = WiFi.channel(i); scanRssi[scanCount] = WiFi.RSSI(i);
                    scanSsids[scanCount++] = found;
                }
            }
            WiFi.scanDelete();
            selectedIndex = 0;
            scanState = ScanState::ShowList;
            status = foundCount < 0 ? "Wi-Fi scan failed; H retries" :
                scanCount ? (scanForHotspot ? "Choose your phone hotspot" : scanForTravel ? "Choose your travel router" : "ENTER joins") : "No Wi-Fi networks found";
            draw();
            picker.request();
        }
        lastAttempt = millis();
    }
    static bool wasConnected = false;
    bool connected = WiFi.status() == WL_CONNECTED;
    if (waitingForSsh) {
        if (keyEvent) {
            const auto &keys = M5Cardputer.Keyboard.keysState();
            for (char c : pressedChars(keys)) if (keys.fn && (c == 'q' || c == 'Q')) {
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
    backupRoute.tick(vpnWanted(), connected, atHome(), connected && clashesWithHome());
    static BackupRoute::State previousRouteState = BackupRoute::Idle;
    if (backupRoute.state.load() != previousRouteState) {
        previousRouteState = backupRoute.state.load(); status = backupRoute.message();
        Log.printf("vpn: state %s\n", status.c_str()); draw();
    }
    if (connected != wasConnected) { wasConnected = connected; draw(); }
    if (kumaRefreshDue()) { askKuma(); draw(); }
    static uint32_t logDraw = 0;   // the Log screen updates itself
    if ((screen == Screen::Log || screen == Screen::WifiStatus) && scanState == ScanState::None && !busy && terminalMode == TerminalMode::Off && millis() - logDraw > 1000) { logDraw = millis(); draw(); }
    if (confirming && millis() - confirmAt > 10000) { confirming = connectAfterWake = false; status = ""; draw(); }
    if (ready && !busy && keyEvent) {
        auto &keys = M5Cardputer.Keyboard.keysState();
        if (scanState == ScanState::ShowList) {
            for (char c : pressedChars(keys)) {
                if ((keys.fn && (c == 'q' || c == 'Q')) || c == '`') { scanState = ScanState::None; scanForHotspot = scanForTravel = false; status = ""; break; }
                if (keys.fn) continue;
                // J/K, or the arrow-marked . and ; keys, move the selection.
                // The extra last row (index scanCount) is "type network name".
                if (c == 'j' || c == 'J' || c == '.') selectedIndex = (selectedIndex + 1) % (scanCount + 1);
                else if (c == 'k' || c == 'K' || c == ';') selectedIndex = (selectedIndex + scanCount) % (scanCount + 1);
                else if (c == 'h' || c == 'H') { scanState = ScanState::Scanning; status = "Scanning..."; lastAttempt = millis() - 10000; }  // keeps scanForHotspot / scanForTravel
            }
            if (scanState == ScanState::ShowList && keys.enter && selectedIndex == scanCount) {
                bool hotspotMode = scanForHotspot, travelMode = scanForTravel;
                scanState = ScanState::None; scanForHotspot = scanForTravel = false;
                Log.println("wifi: typing a network name");
                joinAfterSave = false; askHomeAfterPassword = false;
                if (hotspotMode || travelMode) startWifiEdit(hotspotMode);
                else { editingHome = true; editingHotspot = false; wifiEdit = WifiEdit::Ssid; }
                wifiInput = ""; status = "";
            } else if (scanState == ScanState::ShowList && keys.enter && selectedIndex >= 0 && selectedIndex < scanCount) {
                const int i = selectedIndex;
                const bool hotspotMode = scanForHotspot, travelMode = scanForTravel;
                scanState = ScanState::None; scanForHotspot = scanForTravel = false;
                nextSsid = scanSsids[i];
                memcpy(pendingBssid, scanBssid[i], 6); pendingChannel = scanChannel[i];
                const int kind = netKind(nextSsid);
                Log.printf("wifi: picked '%s' ch %d rssi %d (%s)\n", nextSsid.c_str(), int(pendingChannel),
                    int(scanRssi[i]), kind >= 0 ? "saved" : "new");
                if (kind >= 0 && !hotspotMode && !travelMode) {
                    if (WiFi.status() == WL_CONNECTED && WiFi.SSID() == nextSsid) status = "Already connected to " + nextSsid;
                    else {
                        if (netOff(nextSsid)) { setNetOff(nextSsid, false); configureNetworks(); }
                        homeNetworkRequested = false;
                        picker.joinNow(nextSsid, savedPassword(nextSsid), pendingBssid, pendingChannel);
                        status = "Joining " + nextSsid + "...";
                    }
                } else {
                    if (hotspotMode || travelMode) {
                        // A network can't be both Home and the hotspot or travel router.
                        for (int h = 0; h < homeCount; ++h) if (nextSsid == homeEntries[h].ssid) {
                            for (int j = h; j < homeCount - 1; ++j) homeEntries[j] = homeEntries[j + 1];
                            homeEntries[--homeCount] = HomeEntry();
                            saveHomeList(); configureNetworks();
                            break;
                        }
                    }
                    homeNetworkRequested = false;
                    editingHome = false; editingHotspot = hotspotMode;   // neither: the travel router
                    joinAfterSave = true; askHomeAfterPassword = !hotspotMode && !travelMode;
                    wifiInput = ""; wifiEdit = WifiEdit::Password; status = "";
                }
            }
            draw();
            delay(20);
            return;
        }
        if (wifiEdit != WifiEdit::None) {
            size_t limit = wifiEdit == WifiEdit::Ssid ? 32 : 63;
            bool cancel = false;
            for (char c : keys.word) if (c == '`' && !keys.fn) cancel = true;
            if (cancel) { wifiEdit = WifiEdit::None; wifiInput = ""; pendingPassword = ""; joinAfterSave = askHomeAfterPassword = false; status = "Wi-Fi unchanged"; Log.println("wifi: entry cancelled"); draw(); return; }
            if (wifiEdit == WifiEdit::AskHome) {
                int answer = -1;
                for (char c : keys.word) { if (c == 'y' || c == 'Y') answer = 1; if (c == 'n' || c == 'N') answer = 0; }
                if (answer < 0) { draw(); return; }
                editingHome = answer == 1; editingHotspot = answer == 0;
                wifiInput = pendingPassword; pendingPassword = "";
                Log.printf("wifi: '%s' saved as %s\n", nextSsid.c_str(), editingHome ? "home" : "away");
                status = "";
                if (saveWifi()) {
                    picker.joinNow(nextSsid, wifiInput, pendingBssid, pendingChannel);
                    status = "Saved; joining " + nextSsid + "...";
                } else if (status.isEmpty()) status = "Storage write failed; Wi-Fi not saved";
                wifiInput = ""; wifiEdit = WifiEdit::None; joinAfterSave = false;
                draw(); return;
            }
            for (char c : keys.word) {
                if (c >= 32 && c <= 126 && wifiInput.length() < limit) wifiInput += c;
            }
            if (erasePressed(keys) && !wifiInput.isEmpty()) wifiInput.remove(wifiInput.length() - 1);
            if (keys.enter) {
                if (wifiEdit == WifiEdit::Password && askHomeAfterPassword) {
                    askHomeAfterPassword = false;
                    pendingPassword = wifiInput; wifiInput = "";
                    wifiEdit = WifiEdit::AskHome;
                    draw(); return;
                }
                if (wifiEdit == WifiEdit::Ssid && !wifiInput.isEmpty()) {
                    nextSsid = wifiInput;
                    Log.printf("wifi: name '%s' entered (%s); asking password\n", nextSsid.c_str(),
                        editingHome ? "home" : editingHotspot ? "hotspot" : "travel");
                    wifiInput = "";
                    wifiEdit = WifiEdit::Password;
                } else if (wifiEdit == WifiEdit::Password) {
                    status = "";
                    Log.printf("wifi: saving '%s' with %u-character password\n", nextSsid.c_str(), unsigned(wifiInput.length()));
                    if (saveWifi()) {
                        if (joinAfterSave) {
                            // Picked from the scan: join that exact access point now.
                            picker.joinNow(nextSsid, wifiInput, pendingBssid, pendingChannel);
                            status = "Saved; joining " + nextSsid + "...";
                        } else if (!editingHome) {
                            // Typed name: switch to it even with Home Wi-Fi in range.
                            picker.prefer(nextSsid);
                            status = "Wi-Fi saved; joining " + nextSsid + "...";
                        }
                    } else if (status.isEmpty()) status = "Storage write failed; Wi-Fi not saved";
                    wifiInput = ""; joinAfterSave = false;
                    wifiEdit = WifiEdit::None;
                }
            }
        } else if (confirming) {
            confirming = false;
            bool yes = keys.enter;
            if (helperJob == HelperJob::Reboot) {   // ENTER alone never reboots
                yes = false;
                for (char c : keys.word) if (c == 'y' || c == 'Y') yes = true;
            }
            if (yes && connected) {
                if (!backupRoute.usable(vpnWanted(), atHome())) {
                    status = "Away VPN not ready yet"; draw(); return;
                }
                launchHelper();
            } else { connectAfterWake = false; status = "Cancelled"; }
        } else menuKeys(keys);
        draw();
    }
    delay(20);
}
