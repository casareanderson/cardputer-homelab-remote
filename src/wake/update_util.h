// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

#pragma once

// Pure helpers for the updater's UI and SD backup housekeeping, kept free of
// Arduino so they can be exercised by the native tests in tools/.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace update_util {

// Numeric compare of "2026.12.10.1"-style versions: <0, 0, >0.
inline int compareVersions(const char *a, const char *b) {
    int i = 0, j = 0;
    while (a[i] || b[j]) {
        long x = 0, y = 0;
        while (a[i] && a[i] != '.') x = x * 10 + (a[i++] - '0');
        while (b[j] && b[j] != '.') y = y * 10 + (b[j++] - '0');
        if (x != y) return x < y ? -1 : 1;
        if (a[i]) ++i;
        if (b[j]) ++j;
    }
    return 0;
}

// Human-readable size with one decimal place, dropping a trailing ".0".
inline std::string formatSize(uint32_t bytes) {
    auto one = [](double value, const char *unit) {
        int tenths = int(value * 10 + 0.5);
        char buf[24];
        if (tenths % 10) snprintf(buf, sizeof(buf), "%d.%d%s", tenths / 10, tenths % 10, unit);
        else snprintf(buf, sizeof(buf), "%d%s", tenths / 10, unit);
        return std::string(buf);
    };
    if (bytes >= 1024u * 1024u) return one(bytes / (1024.0 * 1024.0), "MB");
    if (bytes >= 1024u) return one(bytes / 1024.0, "KB");
    return std::to_string(bytes) + "B";
}

// Version embedded in a backup file name, or "" if it is not one. Accepts an
// optional leading directory so SD listings ("/bkp/LabLink-v.bin") parse too.
inline std::string backupVersion(const char *name) {
    const char *base = strrchr(name, '/');
    base = base ? base + 1 : name;
    const char *prefix = "LabLink-", *suffix = ".bin";
    size_t plen = strlen(prefix), slen = strlen(suffix), len = strlen(base);
    if (len <= plen + slen || strncmp(base, prefix, plen) != 0 || strcmp(base + len - slen, suffix) != 0) return "";
    return std::string(base + plen, len - plen - slen);
}

// Which of `versions` to delete so that only the two newest survive.
inline std::vector<bool> deleteOldest(const std::vector<std::string> &versions) {
    std::vector<bool> remove(versions.size(), false);
    if (versions.size() <= 2) return remove;
    int best1 = -1, best2 = -1;
    for (size_t i = 0; i < versions.size(); ++i) {
        if (best1 < 0 || compareVersions(versions[i].c_str(), versions[best1].c_str()) > 0) {
            best2 = best1; best1 = int(i);
        } else if (best2 < 0 || compareVersions(versions[i].c_str(), versions[best2].c_str()) > 0) {
            best2 = int(i);
        }
    }
    for (size_t i = 0; i < versions.size(); ++i)
        remove[i] = int(i) != best1 && int(i) != best2;
    return remove;
}

}  // namespace update_util
