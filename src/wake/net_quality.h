// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

// Plain helpers (no Arduino) so tools/test_bridge_protocol.cpp can check them.
#pragma once

namespace net {

// Wi-Fi signal in dBm as 1-4 bars and a word.
inline int signalBars(int rssi) { return rssi >= -60 ? 4 : rssi >= -67 ? 3 : rssi >= -74 ? 2 : 1; }
inline const char *signalWord(int rssi) {
    static const char *const WORD[] = {"weak", "fair", "good", "strong"};
    return WORD[signalBars(rssi) - 1];
}

// True when a failed TLS connect means the link dropped or timed out. Anything
// else, certificate errors above all, is a real TLS failure: never retry it.
// WiFiClientSecure returns -1 for its own connect and handshake timeouts.
inline bool linkFailure(int e) {
    return e == -1 ||
        (e <= -0x0042 && e >= -0x0052) ||   // MBEDTLS_ERR_NET_*
        e == -0x6800 ||                     // MBEDTLS_ERR_SSL_TIMEOUT
        e == -0x7280;                       // MBEDTLS_ERR_SSL_CONN_EOF
}

}  // namespace net
