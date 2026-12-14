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
// Home copy: when the passkey gate is set up, the same files are first read
// from https://<gate>/updates/ (a mirror next to the gate, see
// tools/update-mirror). It is only a faster source, not a trusted one: the
// same signature, version and hash checks apply. If the home copy is
// unreachable, stale or fails, the device uses GitHub; a download that fails
// part way from the home copy carries on from GitHub at the same byte.
//
// Weak Wi-Fi: a dropped connection is retried (after Wi-Fi reconnects) rather
// than ending the job. A download that stops keeps its part file on the SD
// card, and the next try carries on from it; the finished file is hashed as
// read back from the card, so a resumed or rewritten part is still checked
// in full.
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
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <functional>
#include "github_roots.h"
#include "update_key.h"
#include "update_util.h"

#ifndef LABLINK_UPDATE_REPO
#define LABLINK_UPDATE_REPO "casareanderson/cardputer-homelab-remote"
#endif

namespace updater {

enum class State : uint8_t { Idle, Checking, UpToDate, Available, Downloading, Saved, Failed };

static const size_t MAX_MANIFEST = 2048, MAX_SIG = 160;
static const uint32_t MIN_IMAGE = 64 * 1024, MAX_IMAGE = 3 * 1024 * 1024;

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

// Errors from a connection that dropped or went quiet: worth another try.
static bool transient(const String &err) {
    return err.startsWith("Download failed") || err.startsWith("Download cut short") || err == "Wi-Fi offline";
}

// Wait for Wi-Fi to come back (Arduino reconnects on its own).
static bool waitWifi(uint32_t ms) {
    for (uint32_t start = millis(); WiFi.status() != WL_CONNECTED; delay(250))
        if (millis() - start > ms) return false;
    return true;
}

// When the signal is the likely cause, say so (empty otherwise).
static String signalNote() {
    if (WiFi.status() != WL_CONNECTED) return "Wi-Fi dropped";
    int rssi = WiFi.RSSI();
    return rssi < -78 ? "weak Wi-Fi " + String(rssi) + " dBm, move closer" : String();
}
static String wifiHint(const String &err) {
    String note = signalNote();
    return note.isEmpty() ? err : note + ": " + err;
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
            if (millis() - last > 20000) break;   // weak Wi-Fi can go quiet for 7 s and recover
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
    Serial.printf("update: %s after %u of %u bytes\n", closed ? "connection closed" : "stalled 20 s",
                  unsigned(offset + got), unsigned(total));
    return String("Download cut short at ") + String(unsigned((offset + got) / 1024)) + " KB (" +
           (closed ? "connection closed" : "stalled") + ")";
}

// The same GET from the home copy next to the gate: plain HTTP/1.1 over TLS to
// the gate's host (or fixed address), checked against the gate's roots. Short
// timeouts, so an unreachable home copy hands over to GitHub quickly.
static String homeGet(const gate::Config &c, const String &path, size_t maxBytes, size_t &total,
                      const std::function<bool(const uint8_t *, size_t)> &sink,
                      std::atomic<uint32_t> *progress = nullptr, size_t offset = 0, size_t *gotOut = nullptr) {
    if (gotOut) *gotOut = 0;
    WiFiClientSecure tls;
    tls.setHandshakeTimeout(8);
    tls.setTimeout(8);
    IPAddress ip;
    int ok = ip.fromString(c.address) ? tls.connect(ip, c.port, c.host.c_str(), gate::ROOTS, nullptr, nullptr)
                                      : (tls.setCACert(gate::ROOTS), tls.connect(c.host.c_str(), c.port));
    if (!ok) return "unreachable";
    String req = "GET " + path + " HTTP/1.1\r\nHost: " + c.host + (c.port == 443 ? String("") : ":" + String(c.port)) +
                 "\r\nUser-Agent: LabLink-updater\r\nConnection: close\r\n";
    if (offset) req += "Range: bytes=" + String(offset) + "-\r\n";
    req += "\r\n";
    tls.print(req);
    // Headers: byte by byte up to the blank line, so no body byte is lost.
    String head; uint32_t deadline = millis() + 8000;
    while (!head.endsWith("\r\n\r\n")) {
        if (head.length() > 4096 || static_cast<int32_t>(deadline - millis()) <= 0) { tls.stop(); return "no reply"; }
        if (tls.available()) { head += static_cast<char>(tls.read()); continue; }
        if (!tls.connected()) { tls.stop(); return "no reply"; }
        delay(2);
    }
    int sp = head.indexOf(' ');
    int code = head.startsWith("HTTP/1.") && sp > 0 ? head.substring(sp + 1, sp + 4).toInt() : 0;
    head.toLowerCase();
    auto field = [&](const char *name) -> String {
        int i = head.indexOf(String("\r\n") + name + ":");
        if (i < 0) return "";
        int start = i + 3 + strlen(name), end = head.indexOf("\r\n", start);
        String v = head.substring(start, end); v.trim(); return v;
    };
    if (code != (offset ? 206 : 200)) { tls.stop(); return code == 404 ? "not there" : "said " + String(code); }
    if (offset && !field("content-range").startsWith("bytes " + String(offset) + "-")) { tls.stop(); return "bad resume"; }
    if (field("transfer-encoding").length()) { tls.stop(); return "reply unreadable"; }
    String lenText = field("content-length");
    long len = lenText.toInt();
    if (lenText.isEmpty() || len <= 0 || offset + size_t(len) > maxBytes) { tls.stop(); return "unexpected size"; }
    total = offset + len;
    static uint8_t buffer[2048];
    size_t got = 0;
    uint32_t last = millis();
    while (got < size_t(len)) {
        int avail = tls.available();
        if (avail <= 0) {
            if (!tls.connected() || millis() - last > 8000) break;
            delay(2); continue;
        }
        size_t want = std::min(std::min(size_t(avail), sizeof(buffer)), size_t(len) - got);
        int n = tls.read(buffer, want);
        if (n <= 0) { delay(2); continue; }
        last = millis();
        if (!sink(buffer, n)) { tls.stop(); if (gotOut) *gotOut = got; return "Could not write to SD"; }
        got += n;
        if (progress) progress->store(offset + got);
    }
    tls.stop();
    if (gotOut) *gotOut = got;
    return got == size_t(len) ? String() : "cut short at " + String(unsigned((offset + got) / 1024)) + " KB";
}

// Writes the download to the SD card in 4 KB blocks, opening the file only
// for each block (POSIX, not stdio). Tearing down the HTTPS client closed a
// file descriptor it did not own: a file held open across a download lost
// its last bytes (EBADF, errno 9), silently under stdio. Nothing is held open
// while the network code runs, and every write, fsync and close is checked.
struct PartWriter {
    const char *path = nullptr;
    int error = 0;
    size_t used = 0;
    bool truncate = false;
    uint8_t block[4096];

    void begin(const char *p, bool append) { path = p; used = 0; error = 0; truncate = !append; }
    bool put(const uint8_t *d, size_t n) {
        while (n) {
            size_t k = std::min(n, sizeof(block) - used);
            memcpy(block + used, d, k); used += k; d += k; n -= k;
            if (used == sizeof(block) && !drain()) return false;
        }
        return true;
    }
    bool drain() {
        if (!used && !truncate) return true;
        int fd = ::open(path, O_WRONLY | O_CREAT | (truncate ? O_TRUNC : O_APPEND), 0666);
        if (fd < 0) { error = errno; return false; }
        truncate = false;
        bool ok = true;
        for (size_t off = 0; ok && off < used;) {
            ssize_t w = ::write(fd, block + off, used - off);
            if (w <= 0) { error = w < 0 ? errno : ENOSPC; ok = false; }
            else off += size_t(w);
        }
        if (ok && ::fsync(fd) != 0) { error = errno; ok = false; }
        if (::close(fd) != 0 && ok) { error = errno; ok = false; }
        if (ok) used = 0;
        return ok;
    }
    bool finish() { return drain(); }
};

struct Manifest { String version, tag; uint32_t size = 0; uint8_t sha[32] = {}; bool home = false; };

static void pruneBackups();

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

    // `home`: the passkey gate config, whose host also serves the home copy.
    bool startCheck(const char *running, const gate::Config *home = nullptr) {
        if (busy()) return false;
        current = running;
        homeConfig = home ? *home : gate::Config();
        state = State::Checking; finished = false;
        setMessage(homeConfig.configured ? "Checking home copy..." : "Checking GitHub...");
        return xTaskCreate(checkTask, "update-check", 20480, this, 1, nullptr) == pdPASS || fail("Not enough memory");
    }
    bool startDownload() {
        if (busy() || state.load() != State::Available) return false;
        state = State::Downloading; finished = false; done = 0; total = manifest.size;
        setMessage(manifest.home ? "Downloading from home copy..." : "Downloading from GitHub...");
        return xTaskCreate(downloadTask, "update-get", 20480, this, 1, nullptr) == pdPASS || fail("Not enough memory");
    }

private:
    String current;
    gate::Config homeConfig;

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

    // Fetch and verify the signed manifest from one source.
    String fetchManifest(bool home, Manifest &out) {
        String text; size_t n = 0;
        auto toText = [&](const uint8_t *d, size_t len) { text.concat(reinterpret_cast<const char *>(d), len); return true; };
        uint8_t sig[MAX_SIG]; size_t sigLen = 0;
        auto toSig = [&](const uint8_t *d, size_t len) {
            if (sigLen + len > sizeof(sig)) return false;
            memcpy(sig + sigLen, d, len); sigLen += len; return true;
        };
        String err;
        if (home) {
            err = homeGet(homeConfig, "/updates/lablink-update.json", MAX_MANIFEST, n, toText);
            if (err.isEmpty()) err = homeGet(homeConfig, "/updates/lablink-update.json.sig", MAX_SIG, n, toSig);
        } else {
            // GitHub is the only source for most devices: ride out a weak
            // signal (4 tries, waiting for Wi-Fi and backing off) before failing.
            for (int attempt = 0; attempt < 4; ++attempt) {
                if (attempt) {
                    Serial.printf("update: check attempt %d: %s\n", attempt, err.c_str());
                    setMessage("Retrying (" + wifiHint(err) + ")...");
                    delay(2000u << attempt);
                }
                if (!waitWifi(30000)) { err = "Wi-Fi offline"; continue; }
                text = ""; sigLen = 0;
                err = get(base() + "latest/download/lablink-update.json", MAX_MANIFEST, n, toText);
                if (err.isEmpty()) err = get(base() + "latest/download/lablink-update.json.sig", MAX_SIG, n, toSig);
                if (!transient(err)) break;
            }
            if (transient(err)) err = wifiHint(err);
        }
        if (!err.isEmpty()) return err;
        if (!verifySignature(text, sig, sigLen)) return "Signature check failed: not installed";

        JsonDocument doc;
        if (deserializeJson(doc, text)) return "Signed manifest unreadable";
        Manifest m;
        m.version = doc["version"] | ""; m.tag = doc["tag"] | "";
        m.size = doc["size"] | 0; m.home = home;
        String app = doc["app"] | "", file = doc["file"] | "", sha = doc["sha256"] | "";
        if (app != "LabLink" || file != "LabLink.bin" || !validVersion(m.version) || m.tag != "v" + m.version ||
            m.size < MIN_IMAGE || m.size > MAX_IMAGE || !hexBytes(sha, m.sha, 32))
            return "Signed manifest invalid";
        out = m;
        return String();
    }

    // Home copy first. GitHub is asked too when the home copy is unreachable
    // or has nothing newer (it may lag a release by up to its sync interval).
    void check() {
        if (!configured()) { fail("Updates not set up (no signing key)"); return; }
        Manifest best; bool have = false;
        if (homeConfig.configured) {
            String err = fetchManifest(true, best);
            have = err.isEmpty();
            if (!have) { Serial.printf("update: home copy: %s\n", err.c_str()); setMessage("Checking GitHub..."); }
        }
        if (!have || update_util::compareVersions(best.version.c_str(), current.c_str()) <= 0) {
            Manifest g;
            String err = fetchManifest(false, g);
            if (err.isEmpty()) {
                if (!have || update_util::compareVersions(g.version.c_str(), best.version.c_str()) > 0) best = g;
                have = true;
            } else if (!have) { fail(err); return; }
            else Serial.printf("update: GitHub: %s\n", err.c_str());
        }
        manifest = best;
        const char *from = best.home ? "home copy" : "GitHub";
        if (update_util::compareVersions(best.version.c_str(), current.c_str()) <= 0) {
            setMessage("Up to date (" + current + ", " + from + ")"); state = State::UpToDate; return;
        }
        setMessage("v" + best.version + " ready to download (" + from + ")"); state = State::Available;
    }

    static size_t partSize(const char *path) {
        File f = SD.open(path);
        size_t n = f ? f.size() : 0;
        if (f) f.close();
        return n;
    }

    void download() {
        if (SD.cardType() == CARD_NONE) { fail("Insert the SD card"); return; }
        const char *part = "/LabLink.bin.part", *partId = "/LabLink.bin.part.id";
        char shaHex[65];
        for (int i = 0; i < 32; ++i) snprintf(shaHex + 2 * i, 3, "%02x", manifest.sha[i]);
        const String id = manifest.tag + " " + shaHex;

        // A part file from an earlier try is kept only if it belongs to this
        // same signed release (tag and hash in the .id file beside it).
        size_t written = 0;
        {
            File f = SD.open(partId);
            String was = f ? f.readString() : String();
            if (f) f.close();
            size_t have = partSize(part);
            if (was == id && have <= manifest.size) written = have;
        }
        if (written) {
            Serial.printf("update: continuing %s from %u\n", manifest.tag.c_str(), unsigned(written));
        } else {
            SD.remove(part); SD.remove(partId);
            if (SD.totalBytes() - SD.usedBytes() < uint64_t(manifest.size) + 1024 * 1024) { fail("SD card is full"); return; }
            File f = SD.open(partId, FILE_WRITE);
            bool ok = f && f.print(id) == id.length();
            if (f) f.close();
            if (!ok) { fail("Could not write to SD"); return; }
        }
        done = written;

        // Each try appends to what is really on the card, so a try that died
        // half way through a write costs nothing. The home copy goes first;
        // if it fails, GitHub carries on from the same byte. From GitHub,
        // keep going while tries make progress; 5 tries in a row that get
        // nothing (waiting for Wi-Fi between them) end this job, but the part
        // file stays for the next one.
        String err; size_t n = 0;
        bool home = manifest.home, fromHome = false;
        int idle = 0;
        for (int attempt = 0; attempt < 40 && idle < 5; ++attempt) {
            written = partSize(part);
            if (written >= manifest.size) { err = String(); break; }
            size_t got = 0;
            static PartWriter out;   // 4 KB block: keep it off the task stack
            out.begin("/sd/LabLink.bin.part", written > 0);
            {
                auto sink = [&](const uint8_t *d, size_t len) { return out.put(d, len); };
                err = home ? homeGet(homeConfig, "/updates/" + manifest.tag + "/LabLink.bin", MAX_IMAGE, n, sink, &done, written, &got)
                           : get(base() + "download/" + manifest.tag + "/LabLink.bin", MAX_IMAGE, n, sink, &done, written, &got);
            }
            // The last partial block goes to the card only now, after the
            // HTTPS client is gone.
            if (!out.finish() && err.isEmpty()) err = "Could not write to SD";
            if (out.error) Serial.printf("update: SD write error, errno %d\n", out.error);
            // Trust the card, not the byte count: if fewer bytes landed than
            // arrived, the next try asks for the rest.
            const size_t onCard = partSize(part);
            if (onCard != written + got) {
                Serial.printf("update: card has %u bytes, expected %u\n", unsigned(onCard), unsigned(written + got));
                if (err.isEmpty()) err = "Could not write to SD";
            }
            got = onCard > written ? onCard - written : 0;
            if (err.isEmpty()) { fromHome = home; written = onCard; break; }
            if (home) {
                Serial.printf("update: home copy: %s; GitHub from %u\n", err.c_str(), unsigned(written + got));
                setMessage("Home copy " + err + ": GitHub from " + String(unsigned((written + got) / 1024)) + " KB...");
                home = false; continue;
            }
            idle = got ? 0 : idle + 1;
            const bool sdErr = err == "Could not write to SD";
            if (!transient(err) && !sdErr) break;
            Serial.printf("update: attempt %d: %s (RSSI %d); resuming at %u\n", attempt + 1, err.c_str(),
                          WiFi.RSSI(), unsigned(written + got));
            setMessage("Resuming at " + String(unsigned((written + got) / 1024)) + " KB (" +
                       (sdErr ? String("SD write retry") : signalNote().isEmpty() ? String("connection lost") : signalNote()) + ")...");
            delay(idle ? std::min(2000u << idle, 16000u) : 300);
            if (!sdErr) waitWifi(30000);
        }
        written = partSize(part);

        if (!err.isEmpty()) {
            if (transient(err) || err == "Could not write to SD") {
                // Keep the part file: selecting the update again continues it.
                String why = signalNote();
                if (why.isEmpty()) why = err == "Could not write to SD" ? "SD write failed" : "connection lost";
                setMessage("Stopped at " + String(unsigned(written / 1024)) + " KB (" + why + "). Select to continue");
                state = State::Available; finished = true; return;
            }
            SD.remove(part); SD.remove(partId); fail(err); return;
        }

        // Hash the file as it reads back from the card, not as it arrived.
        setMessage("Checking the download...");
        mbedtls_sha256_context ctx;
        mbedtls_sha256_init(&ctx);
        mbedtls_sha256_starts_ret(&ctx, 0);
        static uint8_t buffer[2048];
        size_t total = 0; bool magic = false;
        File r = SD.open(part);
        for (int k; r && (k = r.read(buffer, sizeof(buffer))) > 0; total += k) {
            if (!total) magic = buffer[0] == 0xE9;
            mbedtls_sha256_update_ret(&ctx, buffer, k);
        }
        if (r) r.close();
        uint8_t hash[32];
        mbedtls_sha256_finish_ret(&ctx, hash);
        mbedtls_sha256_free(&ctx);
        if (total != manifest.size || !magic || memcmp(hash, manifest.sha, 32) != 0) {
            SD.remove(part); SD.remove(partId); fail("Download did not match the signature"); return;
        }

        if (SD.exists("/LabLink.bin")) {
            SD.mkdir("/bkp");
            String old = "/bkp/LabLink-" + current + ".bin";
            SD.remove(old);
            if (!SD.rename("/LabLink.bin", old)) { fail("Could not back up old LabLink.bin"); return; }
        }
        pruneBackups();
        if (!SD.rename(part, "/LabLink.bin")) { fail("Could not save LabLink.bin"); return; }
        SD.remove(partId);
        setMessage("v" + manifest.version + " saved (" + (fromHome ? "home copy" : "GitHub") + "): install in Launcher");
        state = State::Saved;
    }
};

// Keep only the two newest backups in /bkp (LabLink-<version>.bin files).
static void pruneBackups() {
    File dir = SD.open("/bkp");
    if (!dir) return;
    std::vector<std::string> versions;
    while (true) {
        File f = dir.openNextFile();
        if (!f) break;
        String name = f.name();
        std::string v = update_util::backupVersion(name.c_str());
        if (!v.empty()) versions.push_back(v);
        f.close();
    }
    dir.close();
    std::vector<bool> remove = update_util::deleteOldest(versions);
    for (size_t i = 0; i < versions.size(); ++i)
        if (remove[i]) SD.remove(String("/bkp/LabLink-") + versions[i].c_str() + ".bin");
}

}  // namespace updater
