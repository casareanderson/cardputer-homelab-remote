// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

#pragma once
#include <Arduino.h>
#include <WiFi.h>
#include <ArduinoJson.h>
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#include <lwip/sockets.h>
#include <mbedtls/platform_util.h>
#include "bridge_protocol.h"

class WatchdogClient {
public:
    String homeHost, awayHost;
    unsigned int port = wdcp::Port;
    bool configured = false;
    void wipe() { mbedtls_platform_zeroize(key, sizeof(key)); configured = false; }
    struct Reply { int fd = -1; String status = "Bridge connection failed"; bool verified = false; };
    bool load(JsonDocument &config) {
        configured = false;
        homeHost = config["watchdog_bridge_host"] | "";
        awayHost = config["watchdog_bridge_away_host"] | homeHost;
        int p = config["watchdog_bridge_port"] | wdcp::Port;
        String value = config["watchdog_bridge_key"] | "";
        if (homeHost.isEmpty() || awayHost.isEmpty() || p < 1 || p > 65535 ||
            !wdcp::parseKey(std::string(value.c_str()), key)) return false;
        port = p; configured = true; return true;
    }
    Reply request(const String &host, const char *command, bool retain = false) const {
        Reply result;
        if (!configured || !wdcp::validCommand(command)) { result.status = "Bridge not configured"; return result; }
        IPAddress ip;
        if (!ip.fromString(host) && WiFi.hostByName(host.c_str(), ip) != 1) { result.status = "Bridge DNS failed"; return result; }
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0 || fd >= FD_SETSIZE) { if (fd >= 0) ::close(fd); return result; }
        int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { ::close(fd); return result; }
        do {
            sockaddr_in a = {}; a.sin_family = AF_INET; a.sin_port = htons(port);
            a.sin_addr.s_addr = static_cast<uint32_t>(ip);
            int rc = ::connect(fd, reinterpret_cast<sockaddr *>(&a), sizeof(a));
            if (rc < 0 && (errno != EINPROGRESS || !waitfd(fd, true, millis() + 3000))) break;
            int error = 0; socklen_t size = sizeof(error);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) < 0 || error) break;
            std::string line;
            if (!readLine(fd, line) || line.size() != 6 + wdcp::HexSize || line.compare(0, 6, "WDCP1 ") != 0 ||
                !wdcp::validHex(line.substr(6))) { result.status = "Invalid bridge challenge"; break; }
            std::string nonce = line.substr(6);
            std::string mac = wdcp::signature(key, nonce, command);
            if (mac.empty() || !sendAll(fd, std::string(command) + " " + mac + "\n")) break;
            std::string reply, signature;
            if (!readLine(fd, line) || !wdcp::split(line, reply, signature) ||
                !wdcp::equalMac(wdcp::signature(key, nonce, command, reply), signature)) {
                result.status = "Bridge authentication failed"; break;
            }
            result.verified = true; result.status = reply.c_str();
            if (retain && reply == "SSH_READY") { result.fd = fd; return result; }
        } while (false);
        ::close(fd); return result;
    }
private:
    uint8_t key[32] = {};
    static bool waitfd(int fd, bool write, uint32_t deadline) {
        while (WiFi.status() == WL_CONNECTED) {
            int32_t left = static_cast<int32_t>(deadline - millis());
            if (left <= 0) return false;
            fd_set set; FD_ZERO(&set); FD_SET(fd, &set);
            timeval tv = {left / 1000, (left % 1000) * 1000};
            int n = ::select(fd + 1, write ? nullptr : &set, write ? &set : nullptr, nullptr, &tv);
            if (n > 0) return true;
            if (n == 0 || errno != EINTR) return false;
        }
        return false;
    }
    static bool readLine(int fd, std::string &line) {
        uint32_t deadline = millis() + 7000; line.clear();
        while (line.size() < wdcp::MaxLine) {
            if (!waitfd(fd, false, deadline)) return false;
            char c = 0; int n = ::recv(fd, &c, 1, 0);
            if (n == 1) {
                if (c == '\n') return true;
                if (c < 32 || c > 126) return false;
                line += c;
            } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) return false;
        }
        return false;
    }
    static bool sendAll(int fd, const std::string &line) {
        uint32_t deadline = millis() + 2000; size_t sent = 0;
        while (sent < line.size()) {
            if (!waitfd(fd, true, deadline)) return false;
            int n = ::send(fd, line.data() + sent, line.size() - sent, 0);
            if (n > 0) sent += n;
            else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) return false;
        }
        return true;
    }
};
