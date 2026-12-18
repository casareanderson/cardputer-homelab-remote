// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

// Plain helper (no Arduino) so tools/test_bridge_protocol.cpp can check it.
#pragma once
#include <cstdint>
#include <string>

namespace gatecert {

inline bool decode(const std::string &in, std::string &out) {
    uint32_t bits = 0; int n = 0; out.clear();
    for (char c : in) {
        if (c == '=') break;
        int v = c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 :
            c >= '0' && c <= '9' ? c - '0' + 52 : c == '+' ? 62 : c == '/' ? 63 : -1;
        if (v < 0) return false;
        bits = bits << 6 | uint32_t(v); n += 6;
        if (n >= 8) { n -= 8; out += char(bits >> n & 0xff); }
    }
    return true;
}
// Next length-prefixed SSH string.
inline bool take(const std::string &in, size_t &at, std::string &out) {
    if (in.size() - at < 4) return false;
    uint32_t len = 0;
    for (int i = 0; i < 4; ++i) len = len << 8 | uint8_t(in[at + i]);
    at += 4;
    if (len > in.size() - at) return false;
    out = in.substr(at, len); at += len; return true;
}
// Second word of an OpenSSH line, decoded, when the first word is `type`.
inline bool blob(const std::string &line, const std::string &type, std::string &out) {
    if (line.compare(0, type.size() + 1, type + " ") != 0) return false;
    const size_t start = type.size() + 1, end = line.find(' ', start);
    return decode(line.substr(start, end == std::string::npos ? end : end - start), out);
}
// True when an ssh-ed25519 user certificate was issued for this device's key.
inline bool carriesKey(const std::string &certLine, const std::string &publicLine) {
    const std::string certType = "ssh-ed25519-cert-v01@openssh.com", keyType = "ssh-ed25519";
    std::string cert, pub, type, nonce, inCert, mine; size_t c = 0, p = 0;
    return blob(certLine, certType, cert) && blob(publicLine, keyType, pub) &&
        take(cert, c, type) && type == certType && take(cert, c, nonce) && take(cert, c, inCert) &&
        take(pub, p, type) && type == keyType && take(pub, p, mine) &&
        mine.size() == 32 && inCert == mine;
}

}  // namespace gatecert
