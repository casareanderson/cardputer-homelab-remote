// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

#pragma once
#include <Arduino.h>
#include <ArduinoJson.h>
#include <Preferences.h>
#include <esp_system.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/platform_util.h>
#include <vector>

// Software vault, version 2 (PIN + recovery code).
//
// A random 256-bit data key encrypts the config (AES-256-GCM, fresh nonce on
// every write). The data key is stored twice, each copy wrapped with AES-GCM:
//   "pin"  - key derived from a 6-12 digit PIN (PBKDF2-SHA256)
//   "rec"  - key derived from a random 160-bit recovery code shown once as a QR
// NVS namespace "cp-vault" holds: data, pin, rec, fails, and "next" while a new
// recovery code is being stored (see commitRecovery).
// After maxPinFailures wrong PINs the "pin" slot is erased; the recovery code
// then restores access and a new PIN is chosen. The attempt counter is written
// before each try so cutting power does not reset it.
//
// Limits: no eFuse, flash-encryption or secure-boot settings change (kept
// compatible with M5 Launcher). Someone who dumps the flash can brute-force a
// short PIN offline, so revoke the wake key on the helper if the device is lost.
//
// Version 1 vaults (passphrase-only, "CPVAULT1", made by tools/seal_config.py
// or older firmware) can still be unlocked once and are then converted.
class CredentialVault {
public:
    // Writes are capped at 7 KiB: NVS (20 KiB partition) needs room for the old
    // and new blob during an update. Vaults written under the earlier 12 KiB
    // limit stay readable.
    static constexpr size_t tagSize = 16, maxPlaintext = 7168, maxPlaintextLegacy = 12288;
    static constexpr size_t v1HeaderSize = 44, v2HeaderSize = 24;
    static constexpr size_t slotSize = 80;       // salt16 iters4 nonce12 key32 tag16
    static constexpr size_t backupHeaderSize = 8 + slotSize;
    static constexpr size_t maxBlob = backupHeaderSize + v1HeaderSize + maxPlaintextLegacy + tagSize;
    static constexpr uint32_t v1Iterations = 120000, pinIterations = 120000, recoveryIterations = 10000;
    static constexpr uint8_t maxPinFailures = 10;
    static constexpr size_t recoveryBytes = 20;  // 32 base32 characters
    static constexpr size_t prfBytes = 32;       // WebAuthn PRF output (256 bits)
    bool unlocked = false;

    ~CredentialVault() { lock(); }
    void lock() {
        mbedtls_platform_zeroize(key, sizeof(key));
        mbedtls_platform_zeroize(recSlot, sizeof(recSlot));
        dropPending(); unlocked = hasRecSlot = false;
    }

    // ---- state queries -------------------------------------------------
    bool exists() { return nvsLength("data") > 0; }
    bool isLegacy() {
        std::vector<uint8_t> blob;
        return nvsRead("data", blob) && blob.size() >= 8 && memcmp(blob.data(), "CPVAULT1", 8) == 0;
    }
    bool hasPin() { return nvsLength("pin") == slotSize; }
    uint8_t failures() {
        Preferences p;
        if (!p.begin("cp-vault", true)) return 0;
        uint8_t n = p.getUChar("fails", 0); p.end(); return n;
    }

    // New PINs: 8-12 digits (older 6-digit PINs still unlock until changed).
    static bool validPin(const String &pin) {
        if (pin.length() < 8 || pin.length() > 12) return false;
        for (char c : pin) if (c < '0' || c > '9') return false;
        return true;
    }

    // ---- unlocking ------------------------------------------------------
    enum class PinResult { Ok, Wrong, LockedOut, Error };
    PinResult unlockPin(const String &pin, JsonDocument &doc) {
        lock();
        std::vector<uint8_t> slot, data, rec;
        if (!nvsRead("pin", slot) || slot.size() != slotSize) return PinResult::LockedOut;
        if (!nvsRead("data", data) || !nvsRead("rec", rec) || rec.size() != slotSize) return PinResult::Error;
        uint8_t fails = failures();
        if (fails >= maxPinFailures) { erasePinSlots(); return PinResult::LockedOut; }
        setFailures(fails + 1);
        std::vector<uint8_t> next;
        const bool hasNext = nvsRead("next", next) && next.size() == 2 * slotSize;
        if (!(unwrap(pin, "CPV2PIN_", slot.data(), key) && decryptV2(data, doc)) &&
            !(hasNext && unwrap(pin, "CPV2PIN_", next.data() + slotSize, key) && decryptV2(data, doc))) {
            lock();
            if (fails + 1 >= maxPinFailures) erasePinSlots();
            return fails + 1 >= maxPinFailures ? PinResult::LockedOut : PinResult::Wrong;
        }
        setFailures(0);
        memcpy(recSlot, rec.data(), slotSize); hasRecSlot = true;
        if (hasNext) finishNext(pin, "CPV2PIN_", next, slotSize, true);
        pinCommitted = true; unlocked = true;
        return PinResult::Ok;
    }
    // Recovery code: unlocks the internal vault; a new PIN must then be set.
    bool unlockRecovery(const String &code, JsonDocument &doc) {
        lock();
        std::vector<uint8_t> data, rec;
        if (!nvsRead("data", data) || !nvsRead("rec", rec) || rec.size() != slotSize) return false;
        const String secret = normalizeCode(code);
        std::vector<uint8_t> next;
        const bool hasNext = nvsRead("next", next) && next.size() == 2 * slotSize;
        if (!(unwrap(secret, "CPV2REC_", rec.data(), key) && decryptV2(data, doc)) &&
            !(hasNext && unwrap(secret, "CPV2REC_", next.data(), key) && decryptV2(data, doc))) { lock(); return false; }
        memcpy(recSlot, rec.data(), slotSize); hasRecSlot = true;
        if (hasNext) finishNext(secret, "CPV2REC_", next, 0, false);
        pinCommitted = false; unlocked = true;
        return true;
    }
    // Version 1 internal vault: passphrase. Converted when a PIN is set.
    bool unlockLegacy(const String &passphrase, JsonDocument &doc) {
        std::vector<uint8_t> blob;
        return nvsRead("data", blob) && unlockV1(passphrase, blob, doc);
    }
    // SD import: wake.vault may be a v1 sealed file (passphrase) or a v2
    // backup made with K (recovery code). Nothing is written until setPin().
    bool unlockImported(const String &secret, const std::vector<uint8_t> &blob, JsonDocument &doc) {
        if (exists()) return false;
        if (blob.size() >= 8 && memcmp(blob.data(), "CPVAULT1", 8) == 0) return unlockV1(secret, blob, doc);
        lock();
        if (blob.size() < backupHeaderSize || memcmp(blob.data(), "CPVBAK02", 8) != 0) return false;
        std::vector<uint8_t> data(blob.begin() + backupHeaderSize, blob.end());
        if (!unwrap(normalizeCode(secret), "CPV2REC_", blob.data() + 8, key) || !decryptV2(data, doc)) { lock(); return false; }
        memcpy(recSlot, blob.data() + 8, slotSize); hasRecSlot = true;
        pinCommitted = false; unlocked = true;
        return true;
    }
    static bool isV1Blob(const std::vector<uint8_t> &blob) {
        return blob.size() >= 8 && memcmp(blob.data(), "CPVAULT1", 8) == 0;
    }

    // ---- creating / converting -----------------------------------------
    // The recovery code for a 32-byte WebAuthn PRF output: the first 20 bytes,
    // base32-encoded (the same 32-character code a random recovery code uses).
    // The phone's passkey reproduces the same 32 bytes through the gate, so a
    // wiped device can be restored from the gate without typing the code.
    static String prfRecoveryCode(const uint8_t prf[prfBytes]) {
        return base32(prf, recoveryBytes);
    }
    // For a new vault, a v1 conversion or a v1 import: make a fresh data key
    // and recovery code. Returns the code for display; nothing is written yet.
    bool prepareFresh(String &recoveryCode) {
        uint8_t code[recoveryBytes];
        esp_fill_random(key, sizeof(key));
        esp_fill_random(code, sizeof(code));
        recoveryCode = base32(code, sizeof(code));
        mbedtls_platform_zeroize(code, sizeof(code));
        bool ok = wrap(recoveryCode, "CPV2REC_", recoveryIterations, key, recSlot);
        hasRecSlot = ok; unlocked = ok; pinCommitted = false;
        if (!ok) lock();
        return ok;
    }
    // Same, but with a recovery code derived from the gate's PRF output
    // (see prfRecoveryCode) instead of a random one.
    bool prepareFreshWithCode(const String &recoveryCode) {
        esp_fill_random(key, sizeof(key));
        bool ok = recoveryCode.length() >= 8 && recoveryCode.length() <= 128 &&
            wrap(recoveryCode, "CPV2REC_", recoveryIterations, key, recSlot);
        hasRecSlot = ok; unlocked = ok; pinCommitted = false;
        if (!ok) lock();
        return ok;
    }
    // Writes rec, then data, then pin, so an interrupted write leaves either
    // the previous vault or one the recovery code opens.
    bool setPin(const String &pin, const JsonDocument &doc) {
        if (!unlocked || !hasRecSlot || !validPin(pin)) return false;
        uint8_t slot[slotSize];
        if (!wrap(pin, "CPV2PIN_", pinIterations, key, slot)) return false;
        if (!nvsWrite("rec", recSlot, slotSize) || !save(doc)) return false;
        bool ok = nvsWrite("pin", slot, slotSize);
        if (ok) { setFailures(0); pinCommitted = true; nvsRemove("next"); }
        return ok;
    }

    // Check the PIN while unlocked (for "Change PIN"); counts as an attempt.
    bool checkPin(const String &pin) {
        std::vector<uint8_t> slot;
        if (!unlocked || !nvsRead("pin", slot) || slot.size() != slotSize) return false;
        uint8_t fails = failures();
        if (fails >= maxPinFailures) return false;
        setFailures(fails + 1);
        uint8_t candidate[32];
        bool ok = unwrap(pin, "CPV2PIN_", slot.data(), candidate) && memcmp(candidate, key, 32) == 0;
        mbedtls_platform_zeroize(candidate, sizeof(candidate));
        if (ok) setFailures(0);
        return ok;
    }
    // Replace the recovery code AND the data key, so the old code can't open this
    // vault or any later backup. Backups made earlier keep their old key: they
    // still open with the old code and must be deleted.
    // Two steps, so a code the owner has not seen never takes effect:
    // prepareRecovery() works in RAM only and returns the code to show;
    // commitRecovery() stores it once the owner has confirmed the code.
    bool prepareRecovery(const String &pin, String &code) {
        uint8_t raw[recoveryBytes];
        esp_fill_random(raw, sizeof(raw));
        code = base32(raw, sizeof(raw));
        mbedtls_platform_zeroize(raw, sizeof(raw));
        bool ok = prepareRecoveryWithCode(pin, code);
        if (!ok) code = "";
        return ok;
    }
    // Same, but with a recovery code derived from the gate's PRF output
    // (see prfRecoveryCode) instead of a random one.
    bool prepareRecoveryWithCode(const String &pin, const String &code) {
        dropPending();
        if (!unlocked || !checkPin(pin)) return false;
        if (code.length() < 8 || code.length() > 128) return false;
        esp_fill_random(pendingKey, sizeof(pendingKey));
        hasPending = wrap(code, "CPV2REC_", recoveryIterations, pendingKey, pending) &&
            wrap(pin, "CPV2PIN_", pinIterations, pendingKey, pending + slotSize);
        if (!hasPending) dropPending();
        return hasPending;
    }
    void dropPending() {
        mbedtls_platform_zeroize(pendingKey, sizeof(pendingKey));
        mbedtls_platform_zeroize(pending, sizeof(pending)); hasPending = false;
    }
    // Order: "next" (both new slots), data, pin, rec, remove "next". Cut the power
    // at any point and the PIN still unlocks; finishNext() completes the change.
    // Unfinished: the new code is in force, but restart before changing the PIN.
    enum class Commit { Failed, Done, Unfinished };
    Commit commitRecovery(const JsonDocument &doc) {
        if (!unlocked || !hasPending) return Commit::Failed;
        uint8_t oldKey[32];
        memcpy(oldKey, key, sizeof(key)); memcpy(key, pendingKey, sizeof(key));
        if (!nvsWrite("next", pending, sizeof(pending)) || !save(doc)) {
            // Keep whichever key opens what is stored now.
            std::vector<uint8_t> data; JsonDocument check;
            if (!(nvsRead("data", data) && decryptV2(data, check))) {
                memcpy(key, oldKey, sizeof(key)); nvsRemove("next");
                mbedtls_platform_zeroize(oldKey, sizeof(oldKey)); dropPending();
                return Commit::Failed;
            }
        }
        mbedtls_platform_zeroize(oldKey, sizeof(oldKey));
        memcpy(recSlot, pending, slotSize); hasRecSlot = true;
        // If either write fails twice, "next" stays and the next unlock finishes the job.
        bool done = (nvsWrite("pin", pending + slotSize, slotSize) || nvsWrite("pin", pending + slotSize, slotSize)) &&
            (nvsWrite("rec", pending, slotSize) || nvsWrite("rec", pending, slotSize));
        if (done) nvsRemove("next");
        dropPending();
        return done ? Commit::Done : Commit::Unfinished;
    }

    bool save(const JsonDocument &doc) {
        if (!unlocked) return false;
        size_t size = measureJson(doc);
        if (!size || size > maxPlaintext) return false;
        std::vector<uint8_t> plain(size + 1), blob(v2HeaderSize + size + tagSize, 0);
        if (serializeJson(doc, reinterpret_cast<char *>(plain.data()), plain.size()) != size) {
            mbedtls_platform_zeroize(plain.data(), plain.size()); return false;
        }
        memcpy(blob.data(), "CPVAULT2", 8);
        esp_fill_random(blob.data() + 8, 12);
        store32(blob.data() + 20, size);
        int rc = gcm(MBEDTLS_GCM_ENCRYPT, key, blob.data() + 8, blob.data(), v2HeaderSize,
            plain.data(), size, blob.data() + v2HeaderSize, blob.data() + v2HeaderSize + size);
        mbedtls_platform_zeroize(plain.data(), plain.size());
        if (rc) return false;
        JsonDocument check;   // verify before committing
        if (!decryptV2(blob, check)) return false;
        return nvsWrite("data", blob.data(), blob.size());
    }

    // SD backup: recovery slot + encrypted data. The PIN slot is never exported.
    bool exportEncrypted(std::vector<uint8_t> &out) {
        std::vector<uint8_t> data;
        if (!unlocked || !hasRecSlot || !nvsRead("data", data) || isV1Blob(data)) return false;
        out.assign(backupHeaderSize + data.size(), 0);
        memcpy(out.data(), "CPVBAK02", 8);
        memcpy(out.data() + 8, recSlot, slotSize);
        memcpy(out.data() + backupHeaderSize, data.data(), data.size());
        return true;
    }

    // Recovery code shown as XXXX-XXXX-... ; input ignores case, spaces, dashes.
    static String formatCode(const String &code) {
        String out;
        for (size_t i = 0; i < code.length(); ++i) { if (i && i % 4 == 0) out += '-'; out += code[i]; }
        return out;
    }
    static String normalizeCode(const String &in) {
        String out;
        for (char c : in) {
            if (c == '-' || c == ' ') continue;
            if (c >= 'a' && c <= 'z') c -= 32;
            if (c == '0') c = 'O';
            if (c == '1') c = 'I';
            out += c;
        }
        return out;
    }

private:
    uint8_t key[32] = {}, recSlot[slotSize] = {};
    uint8_t pendingKey[32] = {}, pending[2 * slotSize] = {};   // new recovery + PIN slots, not stored yet
    bool hasRecSlot = false, pinCommitted = false, hasPending = false;

    // After an unlock with "next" present: if its slots hold the key in use, the new
    // recovery code was being stored when the power went, so finish; else drop them.
    void finishNext(const String &secret, const char *label, const std::vector<uint8_t> &next, size_t at, bool withPin) {
        uint8_t candidate[32];
        const bool current = unwrap(secret, label, next.data() + at, candidate) && memcmp(candidate, key, 32) == 0;
        mbedtls_platform_zeroize(candidate, sizeof(candidate));
        if (current) {
            memcpy(recSlot, next.data(), slotSize);
            if (withPin && !nvsWrite("pin", next.data() + slotSize, slotSize)) return;
            if (!nvsWrite("rec", next.data(), slotSize)) return;
        }
        nvsRemove("next");
    }
    // Too many wrong PINs: only the recovery code may work from here.
    void erasePinSlots() {
        std::vector<uint8_t> next;
        if (nvsRead("next", next) && next.size() == 2 * slotSize) {
            memset(next.data() + slotSize, 0, slotSize); nvsWrite("next", next.data(), next.size());
        }
        nvsRemove("pin");
    }

    static String base32(const uint8_t *data, size_t len) {
        static const char *alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        String out; uint32_t buffer = 0; int bits = 0;
        for (size_t i = 0; i < len; ++i) {
            buffer = (buffer << 8) | data[i]; bits += 8;
            while (bits >= 5) { out += alphabet[(buffer >> (bits - 5)) & 31]; bits -= 5; }
        }
        if (bits) out += alphabet[(buffer << (5 - bits)) & 31];
        return out;
    }
    static void store32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = v >> (8 * i); }
    static uint32_t load32(const uint8_t *p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; }

    static int gcm(int mode, const uint8_t *k, const uint8_t *nonce, const uint8_t *aad, size_t aadLen,
                   const uint8_t *in, size_t len, uint8_t *out, uint8_t *tag) {
        mbedtls_gcm_context ctx; mbedtls_gcm_init(&ctx);
        int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, k, 256);
        if (!rc) {
            if (mode == MBEDTLS_GCM_ENCRYPT)
                rc = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, len, nonce, 12, aad, aadLen, in, out, tagSize, tag);
            else
                rc = mbedtls_gcm_auth_decrypt(&ctx, len, nonce, 12, aad, aadLen, tag, tagSize, in, out);
        }
        mbedtls_gcm_free(&ctx);
        return rc;
    }
    static bool derive(const String &secret, const uint8_t *salt, uint32_t iterations, uint8_t *out) {
        mbedtls_md_context_t md; mbedtls_md_init(&md);
        int rc = mbedtls_md_setup(&md, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
        if (!rc) rc = mbedtls_pkcs5_pbkdf2_hmac(&md,
            reinterpret_cast<const uint8_t *>(secret.c_str()), secret.length(), salt, 16, iterations, 32, out);
        mbedtls_md_free(&md);
        if (rc) mbedtls_platform_zeroize(out, 32);
        return rc == 0;
    }
    // slot: salt16 | iters4 | nonce12 | wrapped32 | tag16; AAD = label8 + salt + iters.
    static bool wrap(const String &secret, const char *label, uint32_t iterations, const uint8_t *dataKey, uint8_t *slot) {
        uint8_t kek[32], aad[28];
        esp_fill_random(slot, 16); store32(slot + 16, iterations); esp_fill_random(slot + 20, 12);
        memcpy(aad, label, 8); memcpy(aad + 8, slot, 20);
        bool ok = derive(secret, slot, iterations, kek) &&
            gcm(MBEDTLS_GCM_ENCRYPT, kek, slot + 20, aad, sizeof(aad), dataKey, 32, slot + 32, slot + 64) == 0;
        mbedtls_platform_zeroize(kek, sizeof(kek));
        return ok;
    }
    static bool unwrap(const String &secret, const char *label, const uint8_t *slot, uint8_t *dataKey) {
        uint32_t iterations = load32(slot + 16);
        if (iterations < 1000 || iterations > 1000000 || secret.length() > 128) return false;
        uint8_t kek[32], aad[28];
        memcpy(aad, label, 8); memcpy(aad + 8, slot, 20);
        bool ok = derive(secret, slot, iterations, kek) &&
            gcm(MBEDTLS_GCM_DECRYPT, kek, slot + 20, aad, sizeof(aad), slot + 32, 32, dataKey, const_cast<uint8_t *>(slot + 64)) == 0;
        mbedtls_platform_zeroize(kek, sizeof(kek));
        if (!ok) mbedtls_platform_zeroize(dataKey, 32);
        return ok;
    }
    bool decryptV2(const std::vector<uint8_t> &blob, JsonDocument &doc) {
        if (blob.size() < v2HeaderSize + tagSize || memcmp(blob.data(), "CPVAULT2", 8) != 0) return false;
        size_t size = load32(blob.data() + 20);
        if (!size || size > maxPlaintextLegacy || blob.size() != v2HeaderSize + size + tagSize) return false;
        std::vector<uint8_t> plain(size);
        int rc = gcm(MBEDTLS_GCM_DECRYPT, key, blob.data() + 8, blob.data(), v2HeaderSize,
            blob.data() + v2HeaderSize, size, plain.data(), const_cast<uint8_t *>(blob.data() + v2HeaderSize + size));
        bool ok = rc == 0;
        if (ok) {
            // Const input makes ArduinoJson copy strings before the wipe below.
            auto error = deserializeJson(doc, static_cast<const uint8_t *>(plain.data()), plain.size());
            ok = !error && doc.is<JsonObject>();
            if (!ok) doc.clear();
        }
        mbedtls_platform_zeroize(plain.data(), plain.size());
        return ok;
    }
    bool unlockV1(const String &passphrase, const std::vector<uint8_t> &blob, JsonDocument &doc) {
        lock();
        if (blob.size() < v1HeaderSize + tagSize || !isV1Blob(blob) || load32(blob.data() + 36) != v1Iterations ||
            passphrase.length() > 128) return false;
        size_t size = load32(blob.data() + 40);
        if (!size || size > maxPlaintextLegacy || blob.size() != v1HeaderSize + size + tagSize) return false;
        uint8_t v1key[32];
        if (!derive(passphrase, blob.data() + 8, v1Iterations, v1key)) return false;
        std::vector<uint8_t> plain(size);
        int rc = gcm(MBEDTLS_GCM_DECRYPT, v1key, blob.data() + 24, blob.data(), v1HeaderSize,
            blob.data() + v1HeaderSize, size, plain.data(), const_cast<uint8_t *>(blob.data() + v1HeaderSize + size));
        mbedtls_platform_zeroize(v1key, sizeof(v1key));
        bool ok = rc == 0;
        if (ok) {
            auto error = deserializeJson(doc, static_cast<const uint8_t *>(plain.data()), plain.size());
            ok = !error && doc.is<JsonObject>();
            if (!ok) doc.clear();
        }
        mbedtls_platform_zeroize(plain.data(), plain.size());
        // A v1 vault is only an input: the caller converts it with
        // prepareFresh() + setPin(), which replaces the data key.
        return ok;
    }

    void setFailures(uint8_t n) {
        Preferences p;
        if (p.begin("cp-vault", false)) { p.putUChar("fails", n); p.end(); }
    }
    static size_t nvsLength(const char *name) {
        Preferences p;
        if (!p.begin("cp-vault", true)) return 0;
        size_t n = p.isKey(name) ? p.getBytesLength(name) : 0; p.end(); return n;
    }
    static bool nvsRead(const char *name, std::vector<uint8_t> &out) {
        size_t size = nvsLength(name);
        if (!size || size > maxBlob) return false;
        Preferences p;
        if (!p.begin("cp-vault", true)) return false;
        out.resize(size);
        bool ok = p.getBytes(name, out.data(), size) == size; p.end(); return ok;
    }
    static bool nvsWrite(const char *name, const uint8_t *data, size_t len) {
        Preferences p;
        if (!p.begin("cp-vault", false)) return false;
        bool ok = p.putBytes(name, data, len) == len; p.end();
        std::vector<uint8_t> check;
        return ok && nvsRead(name, check) && check.size() == len && memcmp(check.data(), data, len) == 0;
    }
    static void nvsRemove(const char *name) {
        Preferences p;
        if (p.begin("cp-vault", false)) { p.remove(name); p.end(); }
    }
};
