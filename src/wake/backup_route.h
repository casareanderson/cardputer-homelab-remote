// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

#pragma once
#include <Arduino.h>
#include <ArduinoJson.h>
#include <WiFi.h>
#include <mbedtls/base64.h>
#include <mbedtls/platform_util.h>
#include <atomic>
#include <time.h>
#ifdef CARDPUTER_WIREGUARD
#include <WireGuard-ESP32.h>
extern "C" {
#include "wireguardif.h"
#include "wireguard-platform.h"
#include "wireguard.h"
}
#include <lwip/netif.h>
#endif

// Last step reached by the VPN code. RTC memory survives a crash and reboot,
// so the next boot can report where it died.
RTC_NOINIT_ATTR inline char vpnBreadcrumb[40];
inline void vpnStep(const char *step) {
    strncpy(vpnBreadcrumb, step, sizeof(vpnBreadcrumb) - 1);
    vpnBreadcrumb[sizeof(vpnBreadcrumb) - 1] = 0;
    Log.printf("vpn: %s\n", step); Serial.flush();
}

// One tunnel per boot. Never tear down a live lwIP netif that SSH may have used.
// Switching/retrying the backup route is an explicit reboot and vault unlock.
class BackupRoute {
public:
    enum State { Idle, Clock, Starting, Ready, Failed, Lost, Clash };
    std::atomic<State> state{Idle};
    String address, privateKey, publicKey, endpoint;
    unsigned int endpointPort = 0;
    uint32_t clockStarted = 0;
    uint32_t connectStarted = 0, lastHandshakeCheck = 0;
    bool handshakeLogged = false;
    bool configured = false;
    static bool compiled() {
#ifdef CARDPUTER_WIREGUARD
        return true;
#else
        return false;
#endif
    }
    bool load(JsonVariantConst config) {
        configured = false;
        if (!config.is<JsonObjectConst>()) return false;
        address = config["address"] | "";
        privateKey = config["private_key"] | "";
        publicKey = config["public_key"] | "";
        endpoint = config["endpoint"] | "";
        int port = config["port"] | 0;
        IPAddress ip;
        if (!ip.fromString(address) || ip == IPAddress(0, 0, 0, 0) ||
            port < 1 || port > 65535 || endpoint.isEmpty() || endpoint.length() > 253 ||
            !validKey(privateKey) || !validKey(publicKey)) return false;
        // This library is IPv4-only. Resolve a hostname or use a plain IPv4
        // endpoint; do not misparse host:port or IPv6 as a DNS hostname.
        for (char c : endpoint) {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '.' || c == '-')) return false;
        }
        endpointPort = port;
        configured = true; return true;
    }
    // `clash`: this Wi-Fi uses the same addresses as home, so traffic meant for
    // home would go to machines on this network instead of through the tunnel.
    void tick(bool enabled, bool connected, bool home, bool clash) {
        State current = state.load();
        if (!connected) {
            if (current == Ready || current == Starting || current == Clock) state.store(Lost);
            if (current == Clash) state.store(Idle);
            return;
        }
        if (current == Clash && (!clash || home)) { state.store(Idle); current = Idle; }
        if (!enabled || home || !compiled() || !configured) return;
        if (current == Idle && clash) { state.store(Clash); return; }
        if (current == Idle) {
            vpnStep("clock sync");
            configTime(0, 0, "pool.ntp.org", "time.cloudflare.com");
            clockStarted = millis(); state.store(Clock);
        } else if (current == Clock) {
            if (time(nullptr) >= 1704067200) {
                vpnStep("clock ok; starting task");
                state.store(Starting);
                connectStarted = millis();
                if (xTaskCreate(connectTask, "backup-vpn", 16384, this, 1, nullptr) != pdPASS) state.store(Failed);
            } else if (millis() - clockStarted >= 20000) { vpnStep("clock sync timed out"); state.store(Failed); }
        } else if (current == Starting && millis() - connectStarted >= 15000) state.store(Failed);
#ifdef CARDPUTER_WIREGUARD
        // Report whether the WireGuard handshake with the server has happened.
        if (current == Ready && millis() - lastHandshakeCheck >= 5000) {
            lastHandshakeCheck = millis();
            ip_addr_t peerIp; u16_t peerPort = 0;
            bool up = netif_default && wireguardif_peer_is_up(netif_default, 0, &peerIp, &peerPort) == ERR_OK;
            if (up != handshake || !handshakeLogged) {
                handshake = up; handshakeLogged = true;
                Log.printf("vpn: handshake %s (endpoint %s:%u, netif %c%c)\n", up ? "done" : "NOT done yet",
                    ipaddr_ntoa(&peerIp), unsigned(peerPort),
                    netif_default ? netif_default->name[0] : '-', netif_default ? netif_default->name[1] : '-');
            }
        }
#endif
    }
    bool handshake = false;
    // Before a lock restart only: the tunnel can't be used afterwards. The
    // interface itself stays up, as taking it down can crash open sockets.
    void wipe() {
#ifdef CARDPUTER_WIREGUARD
        netif *n = netif_default;
        if (n && n->state && n->name[0] == 'w' && n->name[1] == 'g') {
            auto *device = static_cast<wireguard_device *>(n->state);
            mbedtls_platform_zeroize(device->private_key, sizeof(device->private_key));
        }
#endif
        for (size_t i = 0; i < privateKey.length(); ++i) privateKey.setCharAt(i, 0);
        privateKey = ""; configured = false;
    }
    bool usable(bool enabled, bool home) const {
        return !enabled || (home && state.load() == Idle) || (compiled() && state.load() == Ready);
    }
    const char *message() const {
        switch (state.load()) {
            case Clock: return "Away VPN: syncing clock...";
            case Starting: return "Away VPN: starting...";
            case Ready: return handshake ? "Away VPN connected" : "Away VPN up; waiting for server";
            case Failed: return "Away VPN failed; L restarts to retry";
            case Clash: return "This Wi-Fi clashes with home; use another";
            case Lost: return "Wi-Fi lost; L restarts the VPN";
            default: return "Away VPN selected";
        }
    }
private:
#ifdef CARDPUTER_WIREGUARD
    WireGuard wireguard;
#endif
    static bool validKey(const String &key) {
        if (key.length() != 44 || key[43] != '=') return false;
        uint8_t raw[33] = {}; size_t size = 0;
        int result = mbedtls_base64_decode(raw, sizeof(raw), &size,
            reinterpret_cast<const uint8_t *>(key.c_str()), key.length());
        uint8_t any = 0;
        for (size_t i = 0; i < size && i < sizeof(raw); ++i) any |= raw[i];
        mbedtls_platform_zeroize(raw, sizeof(raw));
        return result == 0 && size == 32 && any != 0;
    }
    static void connectTask(void *arg) {
        auto *self = static_cast<BackupRoute *>(arg);
        bool ok = false;
#ifdef CARDPUTER_WIREGUARD
        IPAddress ip;
        // WireGuard-ESP32 0.1.5 draws random bytes in begin() before it seeds its
        // generator. Seed it first; the call does nothing the second time.
        wireguard_platform_init();
        vpnStep("wireguard.begin");
        if (ip.fromString(self->address)) ok = self->wireguard.begin(ip, self->privateKey.c_str(),
            self->endpoint.c_str(), self->publicKey.c_str(), self->endpointPort);
#endif
        vpnStep(ok ? "wireguard.begin ok" : "wireguard.begin returned false");
        // Ready means the interface was created, not that a handshake completed.
        // Only a successful pinned SSH connection establishes server identity.
        State expected = Starting;
        self->state.compare_exchange_strong(expected, ok ? Ready : Failed);
        vTaskDelete(nullptr);
    }
};
