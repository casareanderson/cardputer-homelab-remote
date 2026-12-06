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

// Software vault: AES-256-GCM, fresh random nonce on every write, and a key
// derived from a user passphrase. No device-ID or firmware-embedded secret.
// Header is authenticated along with the ciphertext. NVS blob updates are
// committed atomically by ESP-IDF. No eFuse or flash-encryption settings change.
class CredentialVault {
public:
    static constexpr size_t headerSize = 44, tagSize = 16, maxPlaintext = 7168;
    // Legacy/read ceiling: vaults sealed under the previous maxPlaintext=12288
    // (blob ≤ 12348 B) remain readable because the whole blob fits the 20 KiB
    // NVS partition (single write). Only the *write* path needs ~2× headroom.
    static constexpr size_t maxPlaintextLegacy = 12288;
    static constexpr uint32_t iterations = 120000;
    bool unlocked = false;
    ~CredentialVault() { lock(); }
    void lock() { mbedtls_platform_zeroize(key, sizeof(key)); unlocked = false; }
    bool exists() {
        Preferences p;
        if (!p.begin("cp-vault", true)) return false;
        bool found = p.isKey("data"); p.end(); return found;
    }
    bool exportEncrypted(std::vector<uint8_t> &blob) {
        return unlocked && read(blob) && valid(blob);
    }
    bool unlock(const String &passphrase, JsonDocument &doc) {
        std::vector<uint8_t> blob;
        if (!read(blob)) { lock(); return false; }
        return unlockBlob(passphrase, blob, doc);
    }
    bool unlockImported(const String &passphrase, const std::vector<uint8_t> &blob, JsonDocument &doc) {
        return !exists() && unlockBlob(passphrase, blob, doc);
    }
    bool commitImported(const std::vector<uint8_t> &blob) {
        return unlocked && !exists() && write(blob);
    }
    bool unlockBlob(const String &passphrase, const std::vector<uint8_t> &blob, JsonDocument &doc) {
        lock();
        if (!valid(blob) || passphrase.length() > 128) return false;
        if (!derive(passphrase, blob.data() + 8, key)) return false;
        std::vector<uint8_t> plain;
        if (!decrypt(blob, plain)) { lock(); return false; }
        // Const input forces ArduinoJson to own its strings. Mutable input
        // would leave pointers into the plaintext buffer we wipe immediately.
        auto error = deserializeJson(doc, static_cast<const uint8_t *>(plain.data()), plain.size());
        mbedtls_platform_zeroize(plain.data(), plain.size());
        if (error || !doc.is<JsonObject>()) { doc.clear(); lock(); return false; }
        memcpy(salt, blob.data() + 8, sizeof(salt));
        unlocked = true; return true;
    }
    bool create(const String &passphrase, const JsonDocument &doc) {
        // Never overwrite an existing vault through the legacy setup path.
        if (exists() || passphrase.length() < 12 || passphrase.length() > 128) return false;
        lock(); esp_fill_random(salt, sizeof(salt));
        if (!derive(passphrase, salt, key)) { lock(); return false; }
        unlocked = true;
        if (!save(doc)) { lock(); return false; }
        return true;
    }
    bool save(const JsonDocument &doc) {
        if (!unlocked) return false;
        size_t size = measureJson(doc);
        if (!size || size > maxPlaintext) return false;
        std::vector<uint8_t> plain(size + 1), blob(headerSize + size + tagSize, 0);
        if (serializeJson(doc, reinterpret_cast<char *>(plain.data()), plain.size()) != size) {
            mbedtls_platform_zeroize(plain.data(), plain.size()); return false;
        }
        memcpy(blob.data(), "CPVAULT1", 8);
        memcpy(blob.data() + 8, salt, sizeof(salt));
        esp_fill_random(blob.data() + 24, 12);
        store32(blob.data() + 36, iterations); store32(blob.data() + 40, size);
        mbedtls_gcm_context ctx; mbedtls_gcm_init(&ctx);
        int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256);
        if (!rc) rc = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, size,
            blob.data() + 24, 12, blob.data(), headerSize,
            plain.data(), blob.data() + headerSize, tagSize, blob.data() + headerSize + size);
        mbedtls_gcm_free(&ctx);
        mbedtls_platform_zeroize(plain.data(), plain.size());
        if (rc) return false;
        // Check the generated packet before committing it to NVS.
        std::vector<uint8_t> check;
        if (!decrypt(blob, check)) return false;
        mbedtls_platform_zeroize(check.data(), check.size());
        return write(blob);
    }
private:
    uint8_t key[32] = {}, salt[16] = {};
    bool write(const std::vector<uint8_t> &blob) {
        Preferences p;
        if (!p.begin("cp-vault", false)) return false;
        bool written = p.putBytes("data", blob.data(), blob.size()) == blob.size();
        p.end();
        std::vector<uint8_t> stored;
        return written && read(stored) && stored == blob;
    }
    static void store32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = v >> (8 * i); }
    static uint32_t load32(const uint8_t *p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; }
    bool read(std::vector<uint8_t> &blob) {
        Preferences p;
        if (!p.begin("cp-vault", true)) return false;
        size_t size = p.getBytesLength("data");
        if (size < headerSize + tagSize || size > headerSize + maxPlaintextLegacy + tagSize) { p.end(); return false; }
        blob.resize(size);
        bool ok = p.getBytes("data", blob.data(), size) == size;
        p.end(); return ok;
    }
    static bool valid(const std::vector<uint8_t> &blob) {
        if (blob.size() < headerSize + tagSize || memcmp(blob.data(), "CPVAULT1", 8) != 0 ||
            load32(blob.data() + 36) != iterations) return false;
        size_t size = load32(blob.data() + 40);
        return size > 0 && size <= maxPlaintextLegacy && blob.size() == headerSize + size + tagSize;
    }
    static bool derive(const String &passphrase, const uint8_t *saltValue, uint8_t *out) {
        mbedtls_md_context_t md; mbedtls_md_init(&md);
        int rc = mbedtls_md_setup(&md, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
        if (!rc) rc = mbedtls_pkcs5_pbkdf2_hmac(&md,
            reinterpret_cast<const uint8_t *>(passphrase.c_str()), passphrase.length(),
            saltValue, 16, iterations, 32, out);
        mbedtls_md_free(&md);
        if (rc) mbedtls_platform_zeroize(out, 32);
        return rc == 0;
    }
    bool decrypt(const std::vector<uint8_t> &blob, std::vector<uint8_t> &plain) {
        if (!valid(blob)) return false;
        size_t size = load32(blob.data() + 40); plain.resize(size);
        mbedtls_gcm_context ctx; mbedtls_gcm_init(&ctx);
        int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256);
        if (!rc) rc = mbedtls_gcm_auth_decrypt(&ctx, size, blob.data() + 24, 12,
            blob.data(), headerSize, blob.data() + headerSize + size, tagSize,
            blob.data() + headerSize, plain.data());
        mbedtls_gcm_free(&ctx);
        if (rc) { mbedtls_platform_zeroize(plain.data(), plain.size()); plain.clear(); }
        return rc == 0;
    }
};
