// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>

// WDCP1: one authenticated command per fresh challenge. SSH bytes are relayed
// unchanged after a signed SSH_READY response. Requests and responses have
// separate MAC domains. All frames are bounded printable ASCII lines.
namespace wdcp {
static constexpr unsigned Port = 2222;
static constexpr size_t HexSize = 64, MaxLine = 128;
static constexpr bool validCommand(const char *s) {
    return (s[0] == 'W' && s[1] == 'A' && s[2] == 'K' && s[3] == 'E' && s[4] == '_' && s[5] == 'G' && s[6] == '4' && s[7] == 0) ||
           (s[0] == 'S' && s[1] == 'S' && s[2] == 'H' && s[3] == '_' && s[4] == 'G' && s[5] == '4' && s[6] == 0) ||
           (s[0] == 'S' && s[1] == 'T' && s[2] == 'A' && s[3] == 'T' && s[4] == 'U' && s[5] == 'S' && s[6] == '_' && s[7] == 'G' && s[8] == '4' && s[9] == 0);
}
static inline int hexDigit(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; }
static inline bool validHex(const std::string &s) {
    if (s.size() != HexSize) return false;
    for (char c : s) if (hexDigit(c) < 0) return false;
    return true;
}
static inline bool parseKey(const std::string &s, uint8_t key[32]) {
    if (!validHex(s)) return false;
    unsigned any = 0;
    for (size_t i = 0; i < 32; ++i) { key[i] = hexDigit(s[i * 2]) * 16 + hexDigit(s[i * 2 + 1]); any |= key[i]; }
    return any != 0;
}
static inline std::string hex(const uint8_t *data, size_t size) {
    static const char digits[] = "0123456789abcdef";
    std::string result(size * 2, '0');
    for (size_t i = 0; i < size; ++i) { result[i * 2] = digits[data[i] >> 4]; result[i * 2 + 1] = digits[data[i] & 15]; }
    return result;
}
static inline std::string digest(const uint8_t key[32], const std::string &payload) {
    uint8_t result[32] = {};
    int rc = mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, 32,
        reinterpret_cast<const uint8_t *>(payload.data()), payload.size(), result);
    std::string value = rc == 0 ? hex(result, sizeof(result)) : "";
    mbedtls_platform_zeroize(result, sizeof(result)); return value;
}
static inline std::string signature(const uint8_t key[32], const std::string &nonce,
                                   const std::string &command, const std::string &response = "") {
    return digest(key, "WDCP1\n" + nonce + "\n" + command + "\n" +
        (response.empty() ? "request" : response + "\nresponse"));
}
static inline bool equalMac(const std::string &a, const std::string &b) {
    if (a.size() != HexSize || b.size() != HexSize) return false;
    volatile unsigned diff = 0;
    for (size_t i = 0; i < HexSize; ++i) diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    return diff == 0;
}
static inline bool split(const std::string &line, std::string &name, std::string &mac) {
    size_t at = line.find(' ');
    if (at == std::string::npos || at == 0 || at > 24 || line.size() != at + 1 + HexSize) return false;
    name = line.substr(0, at); mac = line.substr(at + 1);
    return validHex(mac);
}
}
