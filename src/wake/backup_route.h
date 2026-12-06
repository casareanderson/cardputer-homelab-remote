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
#endif

// One tunnel per boot. Never tear down a live lwIP netif that SSH may have used.
// Switching/retrying the backup route is an explicit reboot and vault unlock.
class BackupRoute {
public:
    enum State { Idle, Clock, Starting, Ready, Failed, Lost };
    std::atomic<State> state{Idle};
    String address, privateKey, publicKey, endpoint;
    unsigned int endpointPort = 0;
    uint32_t clockStarted = 0;
    uint32_t connectStarted = 0;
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
    void tick(bool enabled, bool connected, bool home) {
        State current = state.load();
        if (!connected) {
            if (current == Ready || current == Starting || current == Clock) state.store(Lost);
            return;
        }
        if (!enabled || home || !compiled() || !configured) return;
        if (current == Idle) {
            configTime(0, 0, "pool.ntp.org", "time.cloudflare.com");
            clockStarted = millis(); state.store(Clock);
        } else if (current == Clock) {
            if (time(nullptr) >= 1704067200) {
                state.store(Starting);
                connectStarted = millis();
                if (xTaskCreate(connectTask, "backup-vpn", 16384, this, 1, nullptr) != pdPASS) state.store(Failed);
            } else if (millis() - clockStarted >= 20000) state.store(Failed);
        } else if (current == Starting && millis() - connectStarted >= 15000) state.store(Failed);
    }
    bool usable(bool enabled, bool home) const {
        return !enabled || (home && state.load() == Idle) || (compiled() && state.load() == Ready);
    }
    const char *message() const {
        switch (state.load()) {
            case Clock: return "Backup VPN: syncing clock...";
            case Starting: return "Backup VPN: starting...";
            case Ready: return "Backup route started; SSH verifies host";
            case Failed: return "Backup setup failed; B reboots to retry";
            case Lost: return "Backup Wi-Fi lost; B reboots to retry";
            default: return "Backup route selected";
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
        if (ip.fromString(self->address)) ok = self->wireguard.begin(ip, self->privateKey.c_str(),
            self->endpoint.c_str(), self->publicKey.c_str(), self->endpointPort);
#endif
        // Ready means the interface was created, not that a handshake completed.
        // Only a successful pinned SSH connection establishes server identity.
        State expected = Starting;
        self->state.compare_exchange_strong(expected, ok ? Ready : Failed);
        vTaskDelete(nullptr);
    }
};
