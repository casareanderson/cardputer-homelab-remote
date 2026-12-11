// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

#pragma once

// LabLink signed updates from GitHub releases.
//
// Check: download lablink-update.json and its .sig from the latest release,
// verify the ECDSA P-256 signature against UPDATE_PUBLIC_KEY (compiled in),
// and offer the update only if its version is newer than the running one.
// Download: stream LabLink.bin from that exact release tag to the SD card,
// hashing as it goes, and keep it only if size and SHA-256 match the signed
// manifest. The old /LabLink.bin moves to /bkp. Launcher installs it.
//
// LabLink never writes its own flash: under Launcher the next OTA slot is
// Launcher itself. TLS checks the server chain; the signature is what decides.

#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <SD.h>
#include <ArduinoJson.h>
#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>
#include <atomic>
#include <functional>
#include "github_roots.h"
#include "update_key.h"

#ifndef LABLINK_UPDATE_REPO
#define LABLINK_UPDATE_REPO "casareanderson/cardputer-homelab-remote"
#endif

namespace updater {

enum class State : uint8_t { Idle, Checking, UpToDate, Available, Downloading, Saved, Failed };

static const size_t MAX_MANIFEST = 2048, MAX_SIG = 160;
static const uint32_t MIN_IMAGE = 64 * 1024, MAX_IMAGE = 3 * 1024 * 1024;

// Numeric compare of "2026.12.10.1"-style versions: <0, 0, >0.
static int compareVersions(const String &a, const String &b) {
    int i = 0, j = 0;
    while (i < int(a.length()) || j < int(b.length())) {
        long x = 0, y = 0;
        while (i < int(a.length()) && a[i] != '.') x = x * 10 + (a[i++] - '0');
        while (j < int(b.length()) && b[j] != '.') y = y * 10 + (b[j++] - '0');
        if (x != y) return x < y ? -1 : 1;
        ++i; ++j;
    }
    return 0;
}

static bool validVersion(const String &v) {
    if (v.isEmpty() || v.length() > 20 || v[0] == '.' || v[v.length() - 1] == '.') return false;
    for (size_t i = 0; i < v.length(); ++i) {
        char c = v[i];
        if (!(c >= '0' && c <= '9') && !(c == '.' && v[i - 1] != '.')) return false;
    }
    return true;
}

static bool configured() { return UPDATE_PUBLIC_KEY[0] != 0; }

static bool verifySignature(const String &data, const uint8_t *sig, size_t sigLen) {
    if (!configured()) return false;
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    int rc = mbedtls_pk_parse_public_key(&pk, reinterpret_cast<const unsigned char *>(UPDATE_PUBLIC_KEY),
                                         sizeof(UPDATE_PUBLIC_KEY));
    if (rc == 0 && !mbedtls_pk_can_do(&pk, MBEDTLS_PK_ECDSA)) rc = -1;
    uint8_t hash[32];
    if (rc == 0) rc = mbedtls_sha256_ret(reinterpret_cast<const unsigned char *>(data.c_str()), data.length(), hash, 0);
    if (rc == 0) rc = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, sizeof(hash), sig, sigLen);
    mbedtls_pk_free(&pk);
    return rc == 0;
}

static const char *roots() {
    static String all;
    if (all.isEmpty()) { all = gate::ROOTS; all += GITHUB_ROOTS; }
    return all.c_str();
}

// GET over HTTPS (redirects followed, https only). `sink` gets each chunk.
// With `offset` > 0 it asks for the rest of the file from that byte (HTTP
// Range) and accepts only a 206 that really starts there. `got` counts the
// bytes handed to `sink`, so a caller can resume after a dropped connection.
static String get(const String &url, size_t maxBytes, size_t &total,
                  const std::function<bool(const uint8_t *, size_t)> &sink,
                  std::atomic<uint32_t> *progress = nullptr, size_t offset = 0, size_t *gotOut = nullptr) {
    WiFiClientSecure client;
    client.setCACert(roots());
    client.setTimeout(20);
    HTTPClient http;
    http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
    http.setRedirectLimit(5);
    http.setTimeout(20000);
    http.setUserAgent("LabLink-updater");
    if (!http.begin(client, url)) return "Bad update URL";
    const char *keep[] = {"Content-Range"};
    http.collectHeaders(keep, 1);
    if (offset) http.addHeader("Range", "bytes=" + String(offset) + "-");
    int code = http.GET();
    if (code != (offset ? 206 : 200)) {
        String e = code == 404 ? String("No signed update on GitHub") :
                   code < 0 ? "Download failed: " + HTTPClient::errorToString(code) :
                   offset && code == 200 ? String("GitHub would not resume the download") : "GitHub said " + String(code);
        http.end(); return e;
    }
    if (offset && !http.header("Content-Range").startsWith("bytes " + String(offset) + "-")) {
        http.end(); return "GitHub resumed at the wrong place";
    }
    int len = http.getSize();
    if (len <= 0 || offset + size_t(len) > maxBytes) { http.end(); return "Unexpected download size"; }
    total = offset + len;
    WiFiClient *stream = http.getStreamPtr();
    static uint8_t buffer[2048];
    size_t got = 0;
    uint32_t last = millis();
    bool closed = false;
    while (got < size_t(len)) {
        size_t avail = stream->available();
        if (!avail) {
            if (!http.connected()) { closed = true; break; }
            if (millis() - last > 10000) break;
            delay(5); continue;
        }
        size_t want = std::min(std::min(avail, sizeof(buffer)), size_t(len) - got);
        int n = stream->read(buffer, want);   // one TLS read, not readBytes()'s byte-at-a-time loop
        if (n <= 0) { delay(2); continue; }
        last = millis();
        if (!sink(buffer, n)) { http.end(); if (gotOut) *gotOut = got; return "Could not write to SD"; }
        got += n;
        if (progress) progress->store(offset + got);
    }
    http.end();
    if (gotOut) *gotOut = got;
    if (got == size_t(len)) return String();
    Serial.printf("update: %s after %u of %u bytes\n", closed ? "connection closed" : "stalled 10 s",
                  unsigned(offset + got), unsigned(total));
    return String("Download cut short at ") + String(unsigned((offset + got) / 1024)) + " KB (" +
           (closed ? "connection closed" : "stalled") + ")";
}

struct Manifest { String version, tag; uint32_t size = 0; uint8_t sha[32] = {}; };

static bool hexBytes(const String &hex, uint8_t *out, size_t n) {
    if (hex.length() != n * 2) return false;
    for (size_t i = 0; i < n; ++i) {
        auto v = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
        int h = v(hex[2 * i]), l = v(hex[2 * i + 1]);
        if (h < 0 || l < 0) return false;
        out[i] = uint8_t(h << 4 | l);
    }
    return true;
}

class Updater {
public:
    std::atomic<State> state{State::Idle};
    std::atomic<uint32_t> done{0}, total{0};
    std::atomic<bool> finished{false};   // set when a job ends; the UI clears it
    char message[96] = {};
    Manifest manifest;

    bool busy() const { State s = state.load(); return s == State::Checking || s == State::Downloading; }

    bool startCheck(const char *running) {
        if (busy()) return false;
        current = running;
        state = State::Checking; finished = false; setMessage("Checking GitHub...");
        return xTaskCreate(checkTask, "update-check", 20480, this, 1, nullptr) == pdPASS || fail("Not enough memory");
    }
    bool startDownload() {
        if (busy() || state.load() != State::Available) return false;
        state = State::Downloading; finished = false; done = 0; total = manifest.size;
        setMessage("Downloading...");
        return xTaskCreate(downloadTask, "update-get", 20480, this, 1, nullptr) == pdPASS || fail("Not enough memory");
    }

private:
    String current;

    void setMessage(const String &m) { snprintf(message, sizeof(message), "%s", m.c_str()); }
    bool fail(const String &m) { setMessage(m); state = State::Failed; finished = true; return false; }

    static String base() { return String("https://github.com/") + LABLINK_UPDATE_REPO + "/releases/"; }

    // Wi-Fi modem sleep (the Arduino default) drops incoming frames on long
    // transfers: GitHub then resends the same packet with growing gaps and the
    // download stalls. Keep the radio awake while an update job runs.
    struct Awake {
        Awake() { WiFi.setSleep(false); }
        ~Awake() { WiFi.setSleep(true); }
    };

    static void checkTask(void *arg) {
        auto *u = static_cast<Updater *>(arg);
        { Awake awake; u->check(); }
        u->finished = true;
        vTaskDelete(nullptr);
    }
    static void downloadTask(void *arg) {
        auto *u = static_cast<Updater *>(arg);
        { Awake awake; u->download(); }
        u->finished = true;
        vTaskDelete(nullptr);
    }

    void check() {
        if (!configured()) { fail("Updates not set up (no signing key)"); return; }
        String text; size_t n = 0;
        String err = get(base() + "latest/download/lablink-update.json", MAX_MANIFEST, n,
            [&](const uint8_t *d, size_t len) { text.concat(reinterpret_cast<const char *>(d), len); return true; });
        if (!err.isEmpty()) { fail(err); return; }
        uint8_t sig[MAX_SIG]; size_t sigLen = 0;
        err = get(base() + "latest/download/lablink-update.json.sig", MAX_SIG, n,
            [&](const uint8_t *d, size_t len) { memcpy(sig + sigLen, d, len); sigLen += len; return true; });
        if (!err.isEmpty()) { fail(err); return; }
        if (!verifySignature(text, sig, sigLen)) { fail("Signature check failed: not installed"); return; }

        JsonDocument doc;
        if (deserializeJson(doc, text)) { fail("Signed manifest unreadable"); return; }
        Manifest m;
        m.version = doc["version"] | ""; m.tag = doc["tag"] | "";
        m.size = doc["size"] | 0;
        String app = doc["app"] | "", file = doc["file"] | "", sha = doc["sha256"] | "";
        if (app != "LabLink" || file != "LabLink.bin" || !validVersion(m.version) || m.tag != "v" + m.version ||
            m.size < MIN_IMAGE || m.size > MAX_IMAGE || !hexBytes(sha, m.sha, 32)) {
            fail("Signed manifest invalid"); return;
        }
        manifest = m;
        if (compareVersions(m.version, current) <= 0) {
            setMessage("Up to date (" + current + ")"); state = State::UpToDate; return;
        }
        setMessage("v" + m.version + " ready to download"); state = State::Available;
    }

    void download() {
        if (SD.cardType() == CARD_NONE) { fail("Insert the SD card"); return; }
        if (SD.totalBytes() - SD.usedBytes() < uint64_t(manifest.size) + 1024 * 1024) { fail("SD card is full"); return; }
        const char *part = "/LabLink.bin.part";
        SD.remove(part);
        File f = SD.open(part, FILE_WRITE);
        if (!f) { fail("Could not write to SD"); return; }
        mbedtls_sha256_context ctx;
        mbedtls_sha256_init(&ctx);
        mbedtls_sha256_starts_ret(&ctx, 0);
        bool first = true, magic = false;
        size_t written = 0, n = 0;
        String err;
        // A long download over Wi-Fi can drop part way: resume from what is on
        // the SD card (the hash keeps running) for as long as each attempt
        // gets somewhere; give up after 3 attempts in a row that get nothing.
        int idle = 0;
        for (int attempt = 0; attempt < 40 && idle < 3; ++attempt) {
            size_t got = 0;
            err = get(base() + "download/" + manifest.tag + "/LabLink.bin", MAX_IMAGE, n,
                [&](const uint8_t *d, size_t len) {
                    if (first) { magic = d[0] == 0xE9; first = false; }
                    mbedtls_sha256_update_ret(&ctx, d, len);
                    return f.write(d, len) == len;
                }, &done, written, &got);
            written += got;
            idle = got ? 0 : idle + 1;
            if (err.isEmpty() || !(err.startsWith("Download cut short") || err.startsWith("Download failed"))) break;
            if (written >= manifest.size) break;
            Serial.printf("update: attempt %d: %s; resuming at %u\n", attempt + 1, err.c_str(), unsigned(written));
            setMessage("Resuming at " + String(unsigned(written / 1024)) + " KB...");
            delay(idle ? 2000 * idle : 300);
        }
        n = written;
        f.close();
        uint8_t hash[32];
        mbedtls_sha256_finish_ret(&ctx, hash);
        mbedtls_sha256_free(&ctx);
        if (err.isEmpty() && (n != manifest.size || !magic || memcmp(hash, manifest.sha, 32) != 0))
            err = "Download did not match the signature";
        if (!err.isEmpty()) { SD.remove(part); fail(err); return; }

        if (SD.exists("/LabLink.bin")) {
            SD.mkdir("/bkp");
            String old = "/bkp/LabLink-" + current + ".bin";
            SD.remove(old);
            if (!SD.rename("/LabLink.bin", old)) { SD.remove(part); fail("Could not back up old LabLink.bin"); return; }
        }
        if (!SD.rename(part, "/LabLink.bin")) { fail("Could not save LabLink.bin"); return; }
        setMessage("v" + manifest.version + " saved: install in Launcher");
        state = State::Saved;
    }
};

}  // namespace updater
