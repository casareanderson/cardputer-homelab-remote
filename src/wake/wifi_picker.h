// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

#pragma once
#include <Arduino.h>
#include <WiFi.h>
#include <Preferences.h>
#include <vector>

// Non-blocking replacement for WiFiMulti.
//
// WiFiMulti always joins the strongest access point for a known SSID and then
// blocks for the whole attempt. At home one access point of the home network rejects
// this device every time (reason 202, auth fail), so each retry wasted ~7 s
// plus a 10 s back-off. This picker:
//   - scans asynchronously (keyboard stays responsive),
//   - joins a specific BSSID, strongest first,
//   - remembers access points that failed and skips them for a while,
//   - moves to the next candidate immediately after a failure.
class WifiPicker {
public:
    struct Net { String ssid, pass; bool home; };
    String missed;   // preferred network that wasn't found; main shows it once
    enum class State { Idle, Scanning, Joining };

    void clear() { nets.clear(); }
    void add(const char *ssid, const char *pass, bool home) {
        if (!ssid || !ssid[0]) return;
        for (auto &n : nets) if (n.ssid == ssid) { n.home = n.home || home; return; }
        nets.push_back({ssid, pass ? pass : "", home});
    }
    // Start a fresh attempt now (e.g. after choosing a network).
    void request() {
        if (state == State::Scanning) return;   // the running scan will be used
        if (state == State::Joining) WiFi.disconnect(false, false);
        state = State::Idle; nextTry = 0;
    }
    // Join this network next even if a saved Home network is in range (used
    // after setting up the phone hotspot). Cleared once joined, or if it
    // isn't found or fails, so the normal choice takes over again.
    void prefer(const String &ssid) {
        preferred = ssid;
        Serial.printf("wifi: picker will prefer '%s'\n", ssid.c_str());
        if (WiFi.status() == WL_CONNECTED && WiFi.SSID() != ssid) WiFi.disconnect(false, false);
        state = State::Idle; nextTry = 0;
    }
    // Join one access point now (picked from a scan), without scanning again.
    // On failure the normal choice takes over and `missed` says why.
    void joinNow(const String &ssid, const String &pass, const uint8_t *ap, int32_t channel) {
        preferred = ssid; missed = "";
        if (WiFi.status() == WL_CONNECTED || state == State::Joining) WiFi.disconnect(false, false);
        if (state == State::Scanning) WiFi.scanDelete();
        targetSsid = ssid; memcpy(bssid, ap, 6);
        Serial.printf("wifi: joining '%s' now on ch %d (%u-character password)\n", ssid.c_str(), int(channel), unsigned(pass.length()));
        failPending = false; failReason = 0;
        WiFi.begin(ssid.c_str(), pass.c_str(), channel, bssid, true);
        joinStarted = millis(); state = State::Joining;
    }
    // "Use hotspot" switch: while on, Home networks are never joined.
    void setAvoidHome(bool on) { avoidHome = on; }
    // The H menu runs its own blocking scan; stop competing with it.
    void pause() {
        if (state == State::Joining && WiFi.status() != WL_CONNECTED) WiFi.disconnect(false, false);
        state = State::Idle; nextTry = millis() + 1000;
    }
    bool scanning() const { return state == State::Scanning; }
    State current() const { return state; }
    const String &target() const { return targetSsid; }

    // Called from the Wi-Fi event task.
    void onDisconnect(const uint8_t *bssid, uint8_t reason) {
        memcpy(const_cast<uint8_t *>(failBssid), bssid, 6);
        failReason = reason; failPending = true;
    }

    void tick(bool homeOnly) {
        if (WiFi.status() == WL_CONNECTED) {
            if (state == State::Joining) Serial.printf("wifi: picker joined in %lu ms\n", millis() - joinStarted);
            if (!wasConnected) remember(WiFi.SSID(), WiFi.BSSID(), WiFi.channel());
            if (!preferred.isEmpty() && WiFi.SSID() == preferred) preferred = "";
            wasConnected = true;
            if (state != State::Scanning) state = State::Idle;
            failPending = false;
            return;
        }
        wasConnected = false;
        uint32_t now = millis();
        switch (state) {
        case State::Idle: {
            if (static_cast<int32_t>(now - nextTry) < 0 || nets.empty()) return;
            failPending = false;
            // Fast path: join the access point that worked last time, on its
            // known channel, without scanning (a scan here takes ~7 s).
            loadKnown();
            for (int pass = 0; pass < 2; ++pass) {
                for (auto &k : known) {
                    if (!k.ssid[0] || k.channel == 0) continue;
                    const Net *net = find(k.ssid, homeOnly && preferred.isEmpty());
                    if (!preferred.isEmpty() && (!net || net->ssid != preferred)) continue;
                    if (!net || (pass == 0 && !net->home && preferred.isEmpty()) || isBad(k.bssid, now)) continue;
                    targetSsid = net->ssid; memcpy(bssid, k.bssid, 6);
                    Serial.printf("wifi: picker joining remembered '%s' %02x:%02x:%02x:%02x:%02x:%02x ch %d\n",
                        targetSsid.c_str(), bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5], int(k.channel));
                    failReason = 0;
                    WiFi.begin(net->ssid.c_str(), net->pass.c_str(), k.channel, bssid, true);
                    joinStarted = now; state = State::Joining;
                    return;
                }
            }
            // The core fails an async scan after 20 x max_ms_per_chan. A full
            // scan on this device takes ~7 s, so 500 ms gives a 10 s limit
            // (300 ms gave 6 s and every scan was reported as failed).
            if (WiFi.scanNetworks(true, false, false, 500) == WIFI_SCAN_FAILED) {
                Serial.println("wifi: picker scan could not start"); nextTry = now + 2000; return;
            }
            scanStarted = now;
            state = State::Scanning;
            Serial.printf("wifi: picker scanning%s\n", preferred.isEmpty() ? "" : (" for '" + preferred + "'").c_str());
            return;
        }
        case State::Scanning: {
            int16_t n = WiFi.scanComplete();
            if (n == WIFI_SCAN_RUNNING) {
                if (now - scanStarted < 15000) return;
                Serial.println("wifi: picker scan stuck; restarting it");
                WiFi.scanDelete(); state = State::Idle; nextTry = now + 500;
                return;
            }
            state = State::Idle;
            Serial.printf("wifi: picker scan %d networks in %lu ms\n", int(n), now - scanStarted);
            if (n < 0) { WiFi.scanDelete(); nextTry = now + 1000; return; }
            int best = -1, bestScore = -1000, hidden = 0;
            const Net *bestNet = nullptr;
            for (int i = 0; i < n; ++i) {
                const Net *net = find(WiFi.SSID(i), homeOnly && preferred.isEmpty());
                if (!net || (!preferred.isEmpty() && net->ssid != preferred)) continue;
                if (isBad(WiFi.BSSID(i), now)) { ++hidden; continue; }
                // Prefer WPA2: some WPA3-only access points reject this core.
                int score = WiFi.RSSI(i) - (WiFi.encryptionType(i) == WIFI_AUTH_WPA3_PSK ? 25 : 0);
                if (score > bestScore) { bestScore = score; best = i; bestNet = net; }
            }
            if (best < 0 && !preferred.isEmpty()) {
                WiFi.scanDelete();
                Serial.printf("wifi: preferred '%s' not found; back to normal choice\n", preferred.c_str());
                missed = preferred + " not found (hotspot on? 2.4 GHz?)";
                preferred = ""; nextTry = now + 300;
                return;
            }
            if (best < 0) {
                WiFi.scanDelete();
                // Everything known is marked bad: forget the marks and retry.
                if (hidden) { for (auto &b : bad) b.until = 0; nextTry = now + 1000; }
                else nextTry = now + 5000;
                Serial.printf("wifi: picker found no saved network%s\n", hidden ? " (all marked bad; clearing)" : "");
                return;
            }
            memcpy(bssid, WiFi.BSSID(best), 6);
            int32_t channel = WiFi.channel(best);
            targetSsid = bestNet->ssid;
            Serial.printf("wifi: picker joining '%s' %s ch %d rssi %d\n", targetSsid.c_str(),
                WiFi.BSSIDstr(best).c_str(), int(channel), int(WiFi.RSSI(best)));
            WiFi.scanDelete();
            failPending = false; failReason = 0;
            WiFi.begin(bestNet->ssid.c_str(), bestNet->pass.c_str(), channel, bssid, true);
            joinStarted = now; state = State::Joining;
            return;
        }
        case State::Joining: {
            bool hardFail = false;
            if (failPending) {
                failPending = false;
                uint8_t r = failReason;
                // 2 (auth expire) is retried by the core and often succeeds;
                // these mean the access point will not take us.
                hardFail = r == 15 || r == 201 || r == 202 || r == 203 || r == 204 || r == 205;
            }
            bool timedOut = now - joinStarted > 10000;
            if (!hardFail && !timedOut) return;
            markBad(bssid, now + (failReason == 202 ? 600000 : 60000));
            if (!preferred.isEmpty()) {
                Serial.printf("wifi: preferred '%s' failed (reason %d); back to normal choice\n", preferred.c_str(), int(failReason));
                uint8_t r = failReason;
                missed = preferred + (r == 15 || r == 202 || r == 204 ? ": wrong password?" :
                    r == 201 ? ": not found" : timedOut ? ": no answer" : ": failed (" + String(r) + ")");
                preferred = "";
            }
            Serial.printf("wifi: picker %s on %02x:%02x:%02x:%02x:%02x:%02x; trying next\n",
                hardFail ? "failed" : "timed out", bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]);
            WiFi.disconnect(false, false);
            state = State::Idle; nextTry = now + 300;
            return;
        }
        }
    }

private:
    struct Bad { uint8_t bssid[6]; uint32_t until; };
    // Last access point that worked per SSID (not secret: SSID, BSSID, channel).
    struct Known { char ssid[33]; uint8_t bssid[6]; uint8_t channel; };
    Known known[4] = {};
    bool knownLoaded = false, wasConnected = false;
    String preferred;
    bool avoidHome = false;
    void loadKnown() {
        if (knownLoaded) return;
        knownLoaded = true;
        Preferences p;
        if (p.begin("wake_wifi", true)) {
            if (p.getBytesLength("known") == sizeof(known)) p.getBytes("known", known, sizeof(known));
            p.end();
        }
    }
    void remember(const String &ssid, const uint8_t *b, int32_t channel) {
        if (!b || ssid.isEmpty() || ssid.length() > 32 || channel <= 0) return;
        loadKnown();
        Known *slot = nullptr;
        for (auto &k : known) if (ssid == k.ssid) { slot = &k; break; }
        if (slot && !memcmp(slot->bssid, b, 6) && slot->channel == channel) return;
        if (!slot) {   // shift out the oldest entry
            memmove(&known[1], &known[0], sizeof(Known) * 3);
            slot = &known[0];
        }
        memset(slot, 0, sizeof(Known));
        strncpy(slot->ssid, ssid.c_str(), 32); memcpy(slot->bssid, b, 6); slot->channel = channel;
        Preferences p;
        if (p.begin("wake_wifi", false)) { p.putBytes("known", known, sizeof(known)); p.end(); }
        Serial.printf("wifi: remembered '%s' ch %d\n", slot->ssid, int(channel));
    }
    std::vector<Net> nets;
    Bad bad[8] = {};
    State state = State::Idle;
    uint32_t nextTry = 0, joinStarted = 0, scanStarted = 0;
    uint8_t bssid[6] = {};
    String targetSsid;
    volatile bool failPending = false;
    volatile uint8_t failReason = 0;
    volatile uint8_t failBssid[6] = {};

    const Net *find(const String &ssid, bool homeOnly) const {
        for (auto &n : nets) if (n.ssid == ssid && (!homeOnly || n.home) && !(avoidHome && n.home)) return &n;
        return nullptr;
    }
    bool isBad(const uint8_t *b, uint32_t now) const {
        for (auto &e : bad) if (e.until && static_cast<int32_t>(e.until - now) > 0 && !memcmp(e.bssid, b, 6)) return true;
        return false;
    }
    void markBad(const uint8_t *b, uint32_t until) {
        Bad *slot = &bad[0];
        for (auto &e : bad) {
            if (!memcmp(e.bssid, b, 6)) { slot = &e; break; }
            if (e.until < slot->until) slot = &e;
        }
        memcpy(slot->bssid, b, 6); slot->until = until ? until : 1;
    }
};
