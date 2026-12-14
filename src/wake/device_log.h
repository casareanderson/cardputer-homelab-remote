// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT
//
// Device log: everything printed through `Log` goes to USB serial as before
// AND into a small in-memory ring, so Settings -> Log can show what happened
// without a laptop. RAM only: cleared on restart, never written to SD.
// Keystrokes are deliberately NOT sent here (they stay on Serial only).
#pragma once
#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <vector>

class DeviceLog : public Print {
public:
    static constexpr int LINES = 40, WIDTH = 120;

    size_t write(uint8_t c) override { return write(&c, 1); }
    size_t write(const uint8_t *buf, size_t len) override {
        Serial.write(buf, len);
        portENTER_CRITICAL(&lock);
        for (size_t i = 0; i < len; ++i) {
            char c = char(buf[i]);
            if (c == '\r') continue;
            if (c == '\n') { endLine(); continue; }
            if (c < 32 || c > 126) c = '?';
            if (partLen < WIDTH - 1) part[partLen++] = c;
        }
        portEXIT_CRITICAL(&lock);
        return len;
    }
    // Finished lines, oldest first, then the unfinished one if any.
    std::vector<String> lines() {
        std::vector<String> out;
        // Static: only the UI task reads the log, and 5 KB is too much for its stack.
        static char copy[LINES][WIDTH]; static uint32_t stamp[LINES]; static char tail[WIDTH]; int n, first;
        portENTER_CRITICAL(&lock);
        n = count; first = (head + LINES - count) % LINES;
        for (int i = 0; i < n; ++i) {
            int k = (first + i) % LINES;
            memcpy(copy[i], ring[k], WIDTH); stamp[i] = when[k];
        }
        memcpy(tail, part, partLen); tail[partLen] = 0;
        portEXIT_CRITICAL(&lock);
        out.reserve(n + 1);
        for (int i = 0; i < n; ++i) out.push_back(age(stamp[i]) + copy[i]);
        if (tail[0]) out.push_back(age(millis()) + tail);
        return out;
    }
    void clear() {
        portENTER_CRITICAL(&lock);
        count = head = partLen = 0;
        portEXIT_CRITICAL(&lock);
    }

private:
    char ring[LINES][WIDTH] = {};
    uint32_t when[LINES] = {};
    char part[WIDTH] = {};
    int head = 0, count = 0, partLen = 0;
    portMUX_TYPE lock = portMUX_INITIALIZER_UNLOCKED;

    void endLine() {   // called with the lock held
        part[partLen] = 0;
        memcpy(ring[head], part, WIDTH);
        when[head] = millis();
        head = (head + 1) % LINES;
        if (count < LINES) ++count;
        partLen = 0;
    }
    // "mm:ss " since boot, so lines can be matched to what you did.
    static String age(uint32_t ms) {
        uint32_t s = ms / 1000, m = s / 60;
        char b[12]; snprintf(b, sizeof b, "%02lu:%02lu ", (unsigned long)(m % 100), (unsigned long)(s % 60));
        return b;
    }
};

static DeviceLog Log;
