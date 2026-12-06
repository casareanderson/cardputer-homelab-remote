// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

#pragma once
#include "bridge_protocol.h"
#include "site_config.h"
#include <atomic>
#include <new>
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#include <sys/select.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "esp_log.h"
#include "nvs.h"

namespace wdbridge {
using Check = bool (*)(const char *, uint16_t, int);
using Wake = bool (*)(const uint8_t *);
static std::atomic<bool> RUNNING{false}, SSH_ACTIVE{false};
static std::atomic<uint32_t> WAKE_REQUESTS{0}, SSH_SESSIONS{0}, AUTH_FAILURES{0};
static Check check = nullptr;
static Wake wake = nullptr;
static const uint8_t *targetMac = nullptr;
static std::atomic<bool> *network = nullptr;
static uint8_t key[32] = {};
static uint64_t boot = 0, sequence = 0;
static int64_t lastManualWake = -30000000LL;
static const char *TAG = "cardputer_bridge";

static bool nonblocking(int fd) {
    if (fd < 0 || fd >= FD_SETSIZE) return false;
    int flags = ::fcntl(fd, F_GETFL, 0);
    return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}
static bool waitfd(int fd, bool writing, int64_t deadline) {
    while (true) {
        int64_t remaining = deadline - esp_timer_get_time();
        if (remaining <= 0 || !network->load()) return false;
        fd_set set; FD_ZERO(&set); FD_SET(fd, &set);
        timeval tv = {long(remaining / 1000000), long(remaining % 1000000)};
        int rc = ::select(fd + 1, writing ? nullptr : &set, writing ? &set : nullptr, nullptr, &tv);
        if (rc > 0) return true;
        if (rc == 0 || errno != EINTR) return false;
    }
}
static bool sendAll(int fd, const std::string &text) {
    size_t sent = 0; int64_t deadline = esp_timer_get_time() + 2000000;
    while (sent < text.size()) {
        if (!waitfd(fd, true, deadline)) return false;
        int n = ::send(fd, text.data() + sent, text.size() - sent, 0);
        if (n > 0) sent += n;
        else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) return false;
    }
    return true;
}
static bool readLine(int fd, std::string &line) {
    line.clear(); int64_t deadline = esp_timer_get_time() + 5000000;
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
static bool respond(int fd, const std::string &nonce, const std::string &command, const char *result) {
    std::string mac = wdcp::signature(key, nonce, command, result);
    return !mac.empty() && sendAll(fd, std::string(result) + " " + mac + "\n");
}
static int connectServer() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (!nonblocking(fd)) { ::close(fd); return -1; }
    sockaddr_in a = {}; a.sin_family = AF_INET; a.sin_port = htons(WD_BRIDGE_SSH_PORT);
    inet_pton(AF_INET, WD_BRIDGE_TARGET_IP, &a.sin_addr);
    int rc = ::connect(fd, reinterpret_cast<sockaddr *>(&a), sizeof(a));
    if (rc < 0 && (errno != EINPROGRESS || !waitfd(fd, true, esp_timer_get_time() + 2000000))) {
        ::close(fd); return -1;
    }
    int error = 0; socklen_t size = sizeof(error);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) != 0 || error != 0) { ::close(fd); return -1; }
    return fd;
}
struct Tunnel { int client, server; };
struct Direction {
    int source, destination;
    uint8_t buffer[1024]; size_t used = 0, sent = 0;
    bool eof = false, shutdown = false;
};
static void relay(void *arg) {
    Tunnel connection = *static_cast<Tunnel *>(arg); delete static_cast<Tunnel *>(arg);
    Direction directions[2] = {};
    directions[0].source = connection.client; directions[0].destination = connection.server;
    directions[1].source = connection.server; directions[1].destination = connection.client;
    int64_t activity = esp_timer_get_time(), started = activity;
    bool failed = false;
    while (network->load() && !failed && esp_timer_get_time() - activity < 900000000LL &&
           esp_timer_get_time() - started < 21600000000LL) {
        fd_set reads, writes; FD_ZERO(&reads); FD_ZERO(&writes);
        bool done = true;
        for (auto &d : directions) {
            if (d.sent == d.used) d.sent = d.used = 0;
            if (d.eof && d.used == 0 && !d.shutdown) { ::shutdown(d.destination, SHUT_WR); d.shutdown = true; }
            if (!d.eof && d.used == 0) FD_SET(d.source, &reads);
            if (d.used > d.sent) FD_SET(d.destination, &writes);
            if (!d.eof || d.used) done = false;
        }
        if (done) break;
        timeval tv = {1, 0};
        int high = connection.client > connection.server ? connection.client : connection.server;
        int rc = ::select(high + 1, &reads, &writes, nullptr, &tv);
        if (rc < 0) { if (errno == EINTR) continue; break; }
        for (auto &d : directions) {
            if (FD_ISSET(d.source, &reads)) {
                int n = ::recv(d.source, d.buffer, sizeof(d.buffer), 0);
                if (n > 0) { d.used = n; d.sent = 0; activity = esp_timer_get_time(); }
                else if (n == 0) d.eof = true;
                else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) failed = true;
            }
            if (FD_ISSET(d.destination, &writes) && d.used > d.sent) {
                int n = ::send(d.destination, d.buffer + d.sent, d.used - d.sent, 0);
                if (n > 0) { d.sent += n; activity = esp_timer_get_time(); }
                else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) failed = true;
            }
        }
        // Interactive SSH gets a bounded share of CPU even during bulk output.
        vTaskDelay(1);
    }
    ::close(connection.client); ::close(connection.server);
    SSH_ACTIVE.store(false); vTaskDelete(nullptr);
}
static bool handle(int fd) {
    uint8_t entropy[32]; esp_fill_random(entropy, sizeof(entropy));
    // Persisted boot count + monotonic request count ensure challenge uniqueness;
    // HMAC makes it unpredictable even without a continuously active RF RNG.
    std::string nonce = wdcp::digest(key, "nonce\n" + std::to_string(boot) + "\n" +
        std::to_string(++sequence) + "\n" + wdcp::hex(entropy, sizeof(entropy)));
    if (nonce.empty() || !sendAll(fd, "WDCP1 " + nonce + "\n")) return false;
    std::string line, command, mac;
    if (!readLine(fd, line) || !wdcp::split(line, command, mac) || !wdcp::validCommand(command.c_str()) ||
        !wdcp::equalMac(wdcp::signature(key, nonce, command), mac)) {
        ++AUTH_FAILURES;
        return false;
    }
    if (command == "STATUS_G4") {
        respond(fd, nonce, command, check(WD_BRIDGE_TARGET_IP, WD_BRIDGE_SSH_PORT, 1000) ? "UP" : "DOWN");
    } else if (command == "WAKE_G4") {
        ++WAKE_REQUESTS;
        const char *result;
        if (check(WD_BRIDGE_TARGET_IP, WD_BRIDGE_SSH_PORT, 1000) || check(WD_BRIDGE_TARGET_IP, WD_BRIDGE_HEALTH_PORT, 1000)) result = "ALREADY_AWAKE";
        else if (esp_timer_get_time() - lastManualWake < 30000000LL) result = "RATE_LIMITED";
        else if (!check(WD_GATEWAY_IP, 80, 1000) && !check(WD_GATEWAY_IP, 443, 1000)) result = "GATEWAY_DOWN";
        else { lastManualWake = esp_timer_get_time(); result = wake(targetMac) ? "WAKE_SENT" : "WAKE_FAILED"; }
        respond(fd, nonce, command, result);
    } else {
        bool expected = false;
        if (!SSH_ACTIVE.compare_exchange_strong(expected, true)) { respond(fd, nonce, command, "BUSY"); return false; }
        int server = connectServer();
        if (server < 0) { SSH_ACTIVE.store(false); respond(fd, nonce, command, "OFFLINE"); return false; }
        Tunnel *connection = new (std::nothrow) Tunnel{fd, server};
        if (!connection) { ::close(server); SSH_ACTIVE.store(false); respond(fd, nonce, command, "BUSY"); return false; }
        // Transfer ownership only after acknowledging authenticated readiness.
        if (!respond(fd, nonce, command, "SSH_READY") ||
            xTaskCreate(relay, "cardputer_ssh", 8192, connection, 2, nullptr) != pdPASS) {
            delete connection; ::close(server); SSH_ACTIVE.store(false); return false;
        }
        ++SSH_SESSIONS; return true;
    }
    return false;
}
static void task(void *) {
    while (true) {
        if (!network->load()) { vTaskDelay(pdMS_TO_TICKS(1000)); continue; }
        int listener = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listener < 0) { vTaskDelay(pdMS_TO_TICKS(1000)); continue; }
        int yes = 1; ::setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in a = {}; a.sin_family = AF_INET; a.sin_port = htons(wdcp::Port); a.sin_addr.s_addr = INADDR_ANY;
        if (!nonblocking(listener) || ::bind(listener, reinterpret_cast<sockaddr *>(&a), sizeof(a)) != 0 || ::listen(listener, 2) != 0) {
            ::close(listener); vTaskDelay(pdMS_TO_TICKS(2000)); continue;
        }
        ESP_LOGI(TAG, "Authenticated single-target bridge listening on TCP %u", wdcp::Port);
        while (network->load()) {
            if (!waitfd(listener, false, esp_timer_get_time() + 1000000)) continue;
            int fd = ::accept(listener, nullptr, nullptr);
            if (fd < 0) continue;
            if (!nonblocking(fd) || !handle(fd)) ::close(fd);
            // Bound unauthenticated connection churn and yield to monitoring.
            vTaskDelay(pdMS_TO_TICKS(100));
        }
        ::close(listener);
    }
}
static bool start(const std::string &secret, Check checkFn, Wake wakeFn, const uint8_t *mac,
                  std::atomic<bool> *netUp) {
    if (RUNNING.load()) return true;
    if (!checkFn || !wakeFn || !mac || !netUp || !wdcp::parseKey(secret, key)) {
        ESP_LOGE(TAG, "Bridge disabled: invalid configuration"); return false;
    }
    nvs_handle_t handle;
    if (nvs_open("wdcp", NVS_READWRITE, &handle) != ESP_OK) return false;
    esp_err_t error = nvs_get_u64(handle, "boot", &boot);
    if (error != ESP_OK && error != ESP_ERR_NVS_NOT_FOUND) { nvs_close(handle); return false; }
    if (boot == UINT64_MAX || nvs_set_u64(handle, "boot", ++boot) != ESP_OK || nvs_commit(handle) != ESP_OK) {
        nvs_close(handle); return false;
    }
    nvs_close(handle);
    check = checkFn; wake = wakeFn; targetMac = mac; network = netUp;
    RUNNING.store(true);
    if (xTaskCreate(task, "cardputer_bridge", 8192, nullptr, 2, nullptr) != pdPASS) { RUNNING.store(false); return false; }
    return true;
}
}
