#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <vector>
struct PowerCut {};
// Flash that survives "reboots". Every write costs one; at zero the power goes.
struct Flash {
    static std::map<std::string, std::vector<uint8_t>> &data() { static std::map<std::string, std::vector<uint8_t>> d; return d; }
    static int &left() { static int n = -1; return n; }
    // After skip() more byte writes, the next fail() of them return an error.
    static int &skip() { static int n = 0; return n; }
    static int &fail() { static int n = 0; return n; }
    static bool broken() { if (!fail()) return false; if (skip() > 0) { --skip(); return false; } --fail(); return true; }
    static void spend() { if (left() == 0) throw PowerCut(); if (left() > 0) --left(); }
};
struct Preferences {
    bool begin(const char *, bool) { return true; }
    void end() {}
    bool isKey(const char *k) { return Flash::data().count(k); }
    size_t getBytesLength(const char *k) { return isKey(k) ? Flash::data()[k].size() : 0; }
    size_t getBytes(const char *k, void *out, size_t n) {
        auto &v = Flash::data()[k]; if (v.size() > n) return 0;
        std::copy(v.begin(), v.end(), static_cast<uint8_t *>(out)); return v.size();
    }
    size_t putBytes(const char *k, const void *in, size_t n) {
        Flash::spend(); if (Flash::broken()) return 0;
        auto *p = static_cast<const uint8_t *>(in); Flash::data()[k].assign(p, p + n); return n;
    }
    uint8_t getUChar(const char *k, uint8_t d) { return isKey(k) ? Flash::data()[k][0] : d; }
    void putUChar(const char *k, uint8_t v) { Flash::spend(); Flash::data()[k] = {v}; }
    void remove(const char *k) { Flash::spend(); Flash::data().erase(k); }
};
