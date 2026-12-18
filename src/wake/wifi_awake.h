// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

#pragma once
#include <WiFi.h>
#include <atomic>

// Wi-Fi modem sleep (the Arduino default) drops incoming frames on long
// transfers: the server then resends the same packet with growing gaps and the
// transfer stalls. Keep the radio awake while one of these exists. Counted, as
// the updater task and a gate request can overlap.
class WifiAwake {
public:
    WifiAwake() { if (users()++ == 0) WiFi.setSleep(false); }
    ~WifiAwake() { if (--users() == 0) WiFi.setSleep(true); }
    WifiAwake(const WifiAwake &) = delete;
    WifiAwake &operator=(const WifiAwake &) = delete;
private:
    static std::atomic<int> &users() { static std::atomic<int> n{0}; return n; }
};
