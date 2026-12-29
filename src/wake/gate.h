// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

#pragma once
#include "cert_dates.h"
#include "gate_cert.h"
#include "net_quality.h"
#include "wifi_awake.h"

// LabLink Gate client: passkey-approved, short-lived SSH certificates.
//
// The device makes a fresh Ed25519 key in RAM, asks the gate for access, shows
// the approval link as a QR code with a 4-word fingerprint of that key, and
// polls until the owner approves on the phone (passkey sign-in). The gate then
// returns OpenSSH user certificates ("terminal", "wake") for that key. Key and
// certificates live only in RAM: a lock or reboot wipes them.
//
// TLS: the chain is checked against ISRG Root X1 (X2 as a spare) and the host
// name. The leaf is deliberately not pinned: it changes at every renewal.
// Optional "address" connects to a fixed IPv4 (no DNS needed over the VPN)
// while still checking the certificate against "host".

#include <WiFiClientSecure.h>
#include <ArduinoJson.h>
#include <mbedtls/sha256.h>
#include <mbedtls/base64.h>
#include <mbedtls/platform_util.h>
#include <libssh/libssh.h>
#include <functional>
#include "bip39_words.h"

namespace gate {

static const char ROOTS[] =
"-----BEGIN CERTIFICATE-----\n"
"MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw\n"
"TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh\n"
"cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4\n"
"WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu\n"
"ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY\n"
"MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc\n"
"h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+\n"
"0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U\n"
"A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW\n"
"T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH\n"
"B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC\n"
"B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv\n"
"KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn\n"
"OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn\n"
"jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw\n"
"qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI\n"
"rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV\n"
"HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq\n"
"hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL\n"
"ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ\n"
"3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK\n"
"NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5\n"
"ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur\n"
"TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC\n"
"jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc\n"
"oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq\n"
"4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA\n"
"mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d\n"
"emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=\n"
"-----END CERTIFICATE-----\n"
"-----BEGIN CERTIFICATE-----\n"
"MIICGzCCAaGgAwIBAgIQQdKd0XLq7qeAwSxs6S+HUjAKBggqhkjOPQQDAzBPMQsw\n"
"CQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJuZXQgU2VjdXJpdHkgUmVzZWFyY2gg\n"
"R3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBYMjAeFw0yMDA5MDQwMDAwMDBaFw00\n"
"MDA5MTcxNjAwMDBaME8xCzAJBgNVBAYTAlVTMSkwJwYDVQQKEyBJbnRlcm5ldCBT\n"
"ZWN1cml0eSBSZXNlYXJjaCBHcm91cDEVMBMGA1UEAxMMSVNSRyBSb290IFgyMHYw\n"
"EAYHKoZIzj0CAQYFK4EEACIDYgAEzZvVn4CDCuwJSvMWSj5cz3es3mcFDR0HttwW\n"
"+1qLFNvicWDEukWVEYmO6gbf9yoWHKS5xcUy4APgHoIYOIvXRdgKam7mAHf7AlF9\n"
"ItgKbppbd9/w+kHsOdx1ymgHDB/qo0IwQDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0T\n"
"AQH/BAUwAwEB/zAdBgNVHQ4EFgQUfEKWrt5LSDv6kviejM9ti6lyN5UwCgYIKoZI\n"
"zj0EAwMDaAAwZQIwe3lORlCEwkSHRhtFcP9Ymd70/aTSVaYgLXTWNLxBo1BfASdW\n"
"tL4ndQavEi51mI38AjEAi/V3bNTIZargCyzuFJ0nN6T5U6VR5CmD1/iQMVtCnwr1\n"
"/q4AaOeMSQ+2b1tbFfLn\n"
"-----END CERTIFICATE-----\n";

static void wipe(String &s) { for (size_t i = 0; i < s.length(); ++i) s.setCharAt(i, 0); s = ""; }

// 4-word fingerprint of an OpenSSH public key line (must match the gate's):
// SHA-256 of the key blob; the top 44 bits pick four BIP-39 words.
static String words(const String &publicLine) {
    int a = publicLine.indexOf(' ');
    if (a < 0) return "";
    int b = publicLine.indexOf(' ', a + 1);
    String b64 = b < 0 ? publicLine.substring(a + 1) : publicLine.substring(a + 1, b);
    uint8_t blob[256]; size_t n = 0;
    if (mbedtls_base64_decode(blob, sizeof(blob), &n, (const uint8_t *)b64.c_str(), b64.length()) != 0) return "";
    uint8_t d[32];
    mbedtls_sha256(blob, n, d, 0);
    uint64_t v = 0;
    for (int i = 0; i < 6; ++i) v = (v << 8) | d[i];
    v >>= 4;
    String out;
    for (int shift : {33, 22, 11, 0}) {
        if (out.length()) out += ' ';
        const char *w = BIP39_WORDS + 8 * ((v >> shift) & 2047);
        for (int i = 0; i < 8 && w[i]; ++i) out += w[i];
    }
    return out;
}

struct Config {
    String host, address, deviceId = "cardputer1", deviceName = "LabLink";
    uint16_t port = 8443;
    bool configured = false;
    // {"host": "...", "port": 8443, "address": "a.b.c.d" (optional),
    //  "device_id": "cardputer1", "device_name": "LabLink"}
    bool load(JsonVariantConst c) {
        configured = false;
        if (!c.is<JsonObjectConst>()) return false;
        host = c["host"] | ""; address = c["address"] | "";
        deviceId = c["device_id"] | "cardputer1"; deviceName = c["device_name"] | "LabLink";
        int p = c["port"] | 8443;
        if (host.isEmpty() || host.length() > 253 || p < 1 || p > 65535) return false;
        for (char ch : host) if (!isalnum((unsigned char)ch) && ch != '.' && ch != '-') return false;
        IPAddress ip;
        if (!address.isEmpty() && !ip.fromString(address)) return false;
        if (deviceId.isEmpty() || deviceId.length() > 32) return false;
        for (char ch : deviceId) if (!isalnum((unsigned char)ch) && ch != '_' && ch != '-') return false;
        if (deviceName.isEmpty() || deviceName.length() > 32) deviceName = deviceId;
        port = p; configured = true; return true;
    }
};

// Approved access: RAM only.
struct Access {
    String keyPem, certs[2];   // 0 terminal, 1 wake
    uint32_t until = 0; int hours = 0;
    bool active() const { return !keyPem.isEmpty() && static_cast<int32_t>(until - millis()) > 0; }
    String left() const {
        if (!active()) return "not approved";
        uint32_t m = (until - millis()) / 60000;
        return m >= 60 ? String(m / 60) + " h " + String(m % 60) + " min" : String(m) + " min";
    }
    void clear() { wipe(keyPem); wipe(certs[0]); wipe(certs[1]); until = 0; hours = 0; }
};

// http() result when the link failed before anything was sent: safe to retry.
static constexpr int LINK_FAILED = -2;

// One HTTPS request; returns the status code, or a negative value with err set.
static int http(const Config &c, const char *method, const String &path, const String &body,
                const String &bearer, String &response, String &err) {
    response = "";
    WifiAwake awake;
    static bool clockAsked = false;   // in the background; the build date is used until it is set
    if (!clockAsked && time(nullptr) < certdates::FLOOR) {
        clockAsked = true; configTime(0, 0, "pool.ntp.org", "time.cloudflare.com");
    }
    WiFiClientSecure tls;
    tls.setTimeout(10); tls.setHandshakeTimeout(15);
    IPAddress ip;
    int ok = ip.fromString(c.address) ? tls.connect(ip, c.port, c.host.c_str(), ROOTS, nullptr, nullptr)
                                      : (tls.setCACert(ROOTS), tls.connect(c.host.c_str(), c.port));
    if (!ok) {
        char buf[100] = ""; int e = tls.lastError(buf, sizeof(buf));
        const int rssi = WiFi.RSSI();
        Log.printf("gate: TLS to %s:%u failed: %d %s (signal %d dBm)\n", c.host.c_str(), c.port, e, buf, rssi);
        if (net::linkFailure(e)) {
            err = net::signalBars(rssi) == 1 ? "Weak Wi-Fi: move closer, try again" : "Gate timed out; try again";
            return LINK_FAILED;
        }
        err = e ? "Gate TLS check failed" : "Gate unreachable"; return -1;
    }
    // The chain and host name are already checked; the end date is not.
    const mbedtls_x509_crt *leaf = tls.getPeerCertificate();
    if (!leaf) { err = "Gate TLS check failed"; return -1; }
    const mbedtls_x509_time &end = leaf->valid_to;
    if (certdates::expired(certdates::epoch(end.year, end.mon, end.day, end.hour, end.min, end.sec), time(nullptr))) {
        Log.printf("gate: certificate ended %04d-%02d-%02d\n", end.year, end.mon, end.day);
        err = "Gate certificate has expired"; return -1;
    }
    String req = String(method) + " " + path + " HTTP/1.1\r\nHost: " + c.host +
        (c.port == 443 ? String("") : ":" + String(c.port)) +
        "\r\nUser-Agent: LabLink\r\nAccept: application/json\r\nConnection: close\r\n";
    if (!bearer.isEmpty()) req += "Authorization: Bearer " + bearer + "\r\n";
    if (!body.isEmpty()) req += "Content-Type: application/json\r\nContent-Length: " + String(body.length()) + "\r\n";
    req += "\r\n"; req += body;
    tls.print(req);
    wipe(req);
    // Read the whole reply (Connection: close), at most 24 KiB, 15 s.
    String raw; uint32_t deadline = millis() + 15000;
    while (static_cast<int32_t>(deadline - millis()) > 0 && raw.length() < 24576) {
        while (tls.available() && raw.length() < 24576) raw += static_cast<char>(tls.read());
        if (!tls.connected() && !tls.available()) break;
        delay(5);
    }
    tls.stop();
    int sp = raw.indexOf(' '), headEnd = raw.indexOf("\r\n\r\n");
    if (!raw.startsWith("HTTP/1.") || sp < 0 || headEnd < 0) { err = "Gate reply unreadable"; return -1; }
    int code = raw.substring(sp + 1, sp + 4).toInt();
    String head = raw.substring(0, headEnd); head.toLowerCase();
    String bodyIn = raw.substring(headEnd + 4);
    if (head.indexOf("transfer-encoding: chunked") >= 0) {   // de-chunk
        String plain; int i = 0;
        while (i < (int)bodyIn.length()) {
            int eol = bodyIn.indexOf("\r\n", i); if (eol < 0) break;
            long size = strtol(bodyIn.substring(i, eol).c_str(), nullptr, 16);
            if (size <= 0) break;
            plain += bodyIn.substring(eol + 2, eol + 2 + size); i = eol + 2 + size + 2;
        }
        bodyIn = plain;
    }
    response = bodyIn;
    return code;
}

static String errorText(const String &body, const String &fallback) {
    JsonDocument doc;
    if (!deserializeJson(doc, body) && doc["error"].is<const char *>()) {
        String e = doc["error"].as<const char *>();
        if (e.length() > 36) e = e.substring(0, 36);
        return e;
    }
    return fallback;
}

static constexpr size_t prfBytes = 32;   // WebAuthn PRF output: the vault secret

// Fetch the 32-byte WebAuthn PRF secret from the gate (its "vault enrol/restore"
// call). Blocks while the owner approves on the phone; `show` is called to draw
// the approval link and a status line as the request progresses. On success it
// fills out[prfBytes] and returns true. `show` may be null.
static bool prf(const Config &c, uint8_t out[prfBytes],
                const std::function<void(const String &url, const String &msg)> &show, String &err) {
    err = "";
    if (!c.configured) { err = "Gate not set up"; return false; }
    JsonDocument req;
    req["device_id"] = c.deviceId; req["device_name"] = c.deviceName;
    String body, reply; serializeJson(req, body);
    int code = http(c, "POST", "/v1/prf", body, "", reply, err);
    if (code == LINK_FAILED) code = http(c, "POST", "/v1/prf", body, "", reply, err);
    if (code != 201) {
        err = code < 0 ? err : code == 403 ? String("Revoked or not allowed") :
              code == 429 ? String("Too many requests; wait") : errorText(reply, "Gate said " + String(code));
        return false;
    }
    JsonDocument doc;
    if (deserializeJson(doc, reply)) { err = "Gate reply unreadable"; return false; }
    String requestId = doc["request_id"] | "", secret = doc["secret"] | "";
    String url = doc["approve_url"] | "";
    int ttl = doc["expires_in"] | 300;
    if (requestId.isEmpty() || secret.isEmpty() || !url.startsWith("https://" + c.host)) {
        err = "Gate reply incomplete"; return false;
    }
    for (char ch : requestId) if (!isalnum((unsigned char)ch) && ch != '-' && ch != '_') { err = "Gate reply invalid"; return false; }
    uint32_t expiresAt = millis() + ttl * 1000UL;
    if (show) show(url, "Approve on your phone");
    while (static_cast<int32_t>(expiresAt - millis()) > 0) {
        delay(2500);
        String r2, e2;
        int code2 = http(c, "GET", "/v1/prf/" + requestId, "", secret, r2, e2);
        if (code2 < 0 || code2 >= 500) { if (show) show(url, "Gate trouble; retrying"); continue; }
        if (code2 == 429) { if (show) show(url, "Gate busy; waiting"); delay(60000); continue; }
        if (code2 == 403) { wipe(secret); err = "Revoked or not allowed"; return false; }
        if (code2 == 404 || code2 == 409) { wipe(secret); err = "Request gone; try again"; return false; }
        JsonDocument d2;
        if (code2 != 200 || deserializeJson(d2, r2)) { if (show) show(url, "Gate reply unreadable"); continue; }
        String st = d2["state"] | "";
        if (st == "denied") { wipe(secret); err = "Denied on the phone"; return false; }
        if (st != "approved") continue;
        String b64 = d2["prf"] | "";
        uint8_t raw[64]; size_t n = 0;
        bool ok = mbedtls_base64_decode(raw, sizeof(raw), &n, (const uint8_t *)b64.c_str(), b64.length()) == 0 && n == prfBytes;
        if (ok) memcpy(out, raw, prfBytes);
        mbedtls_platform_zeroize(raw, sizeof(raw));
        wipe(secret);
        if (!ok) { err = "Gate secret invalid"; return false; }
        return true;
    }
    wipe(secret);
    err = "Request expired"; return false;
}

enum class State { Idle, Pending, Approved, Denied, Expired, Failed };

class Flow {
public:
    State state = State::Idle;
    String words, url, message;
    uint32_t expiresAt = 0;

    bool busy() const { return state != State::Idle; }
    int secondsLeft() const {
        int32_t ms = static_cast<int32_t>(expiresAt - millis());
        return ms > 0 ? ms / 1000 : 0;
    }

    // Make a key, ask the gate, check its words. Blocks for one HTTPS call.
    void start(const Config &c) {
        reset(); state = State::Failed;
        if (!c.configured) { message = "Gate not set up"; return; }
        ssh_key key = nullptr; char *pub = nullptr, *priv = nullptr;
        bool ok = ssh_pki_generate(SSH_KEYTYPE_ED25519, 0, &key) == SSH_OK &&
                  ssh_pki_export_pubkey_base64(key, &pub) == SSH_OK &&
                  ssh_pki_export_privkey_base64(key, nullptr, nullptr, nullptr, &priv) == SSH_OK;
        if (ok) { publicLine = String("ssh-ed25519 ") + pub; keyPem = priv; }
        if (priv) { memset(priv, 0, strlen(priv)); ssh_string_free_char(priv); }
        if (pub) ssh_string_free_char(pub);
        if (key) ssh_key_free(key);
        if (!ok) { message = "Could not make a key"; return; }
        String mine = gate::words(publicLine);

        JsonDocument req;
        req["device_id"] = c.deviceId; req["device_name"] = c.deviceName;
        req["public_key"] = publicLine; req["purpose"] = "ssh";
        JsonArray p = req["profiles"].to<JsonArray>(); p.add("terminal"); p.add("wake");
        String body, reply, err; serializeJson(req, body);
        int code = http(c, "POST", "/v1/requests", body, "", reply, err);
        if (code == LINK_FAILED) {   // no request was sent yet: one more try
            Log.println("gate: retrying once");
            code = http(c, "POST", "/v1/requests", body, "", reply, err);
        }
        if (code != 201) {
            message = code < 0 ? err : code == 403 ? String("Revoked or not allowed") :
                      code == 429 ? String("Too many requests; wait") : errorText(reply, "Gate said " + String(code));
            reset(false); return;
        }
        JsonDocument doc;
        if (deserializeJson(doc, reply)) { message = "Gate reply unreadable"; reset(false); return; }
        requestId = doc["request_id"] | ""; secret = doc["secret"] | "";
        words = doc["words"] | ""; url = doc["approve_url"] | "";
        int ttl = doc["expires_in"] | 300;
        if (requestId.isEmpty() || secret.isEmpty() || !url.startsWith("https://" + c.host)) {
            message = "Gate reply incomplete"; reset(false); return;
        }
        for (char ch : requestId) if (!isalnum((unsigned char)ch) && ch != '-' && ch != '_') { message = "Gate reply invalid"; reset(false); return; }
        if (words != mine) {   // key swapped or not our gate: never continue
            Log.printf("gate: words mismatch (gate '%s', device '%s')\n", words.c_str(), mine.c_str());
            message = "Words differ: not trusted"; reset(false); return;
        }
        expiresAt = millis() + ttl * 1000UL; nextPoll = millis() + 2500;
        state = State::Pending; message = "Approve on your phone";
        Log.printf("gate: request %s pending, words '%s'\n", requestId.c_str(), words.c_str());
    }

    // Poll when due. On approval, moves the key and certificates into `out`.
    void tick(const Config &c, Access &out) {
        if (state != State::Pending || static_cast<int32_t>(millis() - nextPoll) < 0) return;
        if (static_cast<int32_t>(millis() - expiresAt) > 10000) { state = State::Expired; message = "Request expired"; reset(false); return; }
        String reply, err;
        int code = http(c, "GET", "/v1/requests/" + requestId, "", secret, reply, err);
        nextPoll = millis() + 2500;
        if (code < 0 || code >= 500) { message = code < 0 ? err : String("Gate trouble; retrying"); nextPoll = millis() + 5000; return; }
        if (code == 429) { message = "Gate busy; waiting"; nextPoll = millis() + 60000; return; }
        if (code == 403) { state = State::Failed; message = "Revoked or not allowed"; reset(false); return; }
        if (code == 404 || code == 409) { state = State::Expired; message = "Request gone; try again"; reset(false); return; }
        JsonDocument doc;
        if (code != 200 || deserializeJson(doc, reply)) { message = "Gate reply unreadable"; return; }
        String s = doc["state"] | "";
        if (s == "pending") {
            int ttl = doc["expires_in"] | 0;
            expiresAt = millis() + ttl * 1000UL; message = "Approve on your phone"; return;
        }
        if (s == "denied") { state = State::Denied; message = "Denied on the phone"; reset(false); return; }
        if (s != "approved") { state = State::Expired; message = "Request expired"; reset(false); return; }
        String t = doc["certificates"]["terminal"] | "", w = doc["certificates"]["wake"] | "";
        int hours = doc["hours"] | 0;
        const std::string mine = publicLine.c_str();
        if (!gatecert::carriesKey(t.c_str(), mine) || !gatecert::carriesKey(w.c_str(), mine) || hours < 1 || hours > 24) {
            state = State::Failed; message = "Certificates invalid"; reset(false); return;
        }
        out.clear();
        out.keyPem = keyPem; out.certs[0] = t; out.certs[1] = w; out.hours = hours;
        out.until = millis() + hours * 3600000UL - 300000UL;   // 5 min early
        wipe(keyPem);
        state = State::Approved; message = "Approved for " + String(hours) + " h";
        Log.printf("gate: approved for %d h\n", hours);
        reset(false);
    }

    void cancel() { reset(); }
    void reset(bool toIdle = true) {
        wipe(secret); wipe(keyPem); requestId = ""; publicLine = "";
        if (toIdle) { state = State::Idle; words = ""; url = ""; message = ""; }
    }

private:
    String keyPem, publicLine, requestId, secret;
    uint32_t nextPoll = 0;
};

}  // namespace gate
