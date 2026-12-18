// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

// Plain parser (no Arduino) so tools/test_bridge_protocol.cpp can check it.
#pragma once
#include <string>
#include <vector>

namespace monitors {

enum State { Down, Up, Pending, Maintenance };
struct Entry { std::string label; int state; long minutes; };

// "MONITORS 1" / "M state minutes label" / "A state minutes label" / "END".
// All or nothing: a cut-off or odd reply must never look like "all up".
inline bool parse(const std::string &text, std::vector<Entry> &list, std::vector<Entry> &alerts) {
    list.clear(); alerts.clear();
    bool header = false;
    for (size_t start = 0; start < text.size();) {
        size_t nl = text.find('\n', start);
        if (nl == std::string::npos) nl = text.size();
        std::string line = text.substr(start, nl - start);
        start = nl + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!header) { if (line != "MONITORS 1") return false; header = true; continue; }
        if (line == "END") return true;
        std::vector<Entry> &out = !line.empty() && line[0] == 'A' ? alerts : list;
        const size_t space = line.size() > 4 ? line.find(' ', 4) : std::string::npos;
        bool ok = space != std::string::npos && (line[0] == 'M' || line[0] == 'A') && line[1] == ' ' &&
            line[2] >= '0' && line[2] <= '3' && line[3] == ' ' && space > 4 && space <= 9 &&
            line.size() > space + 1 && line.size() - space - 1 <= 24 && out.size() < 64;
        long minutes = 0;
        for (size_t i = 4; ok && i < space; ++i) {
            ok = line[i] >= '0' && line[i] <= '9';
            minutes = minutes * 10 + (line[i] - '0');
        }
        for (size_t i = space + 1; ok && i < line.size(); ++i) ok = line[i] >= 32 && line[i] <= 126;
        if (!ok) break;
        out.push_back({line.substr(space + 1), line[2] - '0', minutes});
    }
    list.clear(); alerts.clear();
    return false;
}
inline int countDown(const std::vector<Entry> &list) {
    int n = 0;
    for (auto &m : list) n += m.state == Down;
    return n;
}
// True when something is down now that wasn't down before.
inline bool newlyDown(const std::vector<Entry> &before, const std::vector<Entry> &now) {
    for (auto &m : now) {
        if (m.state != Down) continue;
        bool known = false;
        for (auto &b : before) known |= b.state == Down && b.label == m.label;
        if (!known) return true;
    }
    return false;
}
inline std::string age(long minutes) {
    if (minutes < 60) return std::to_string(minutes) + "m";
    if (minutes < 48 * 60) return std::to_string(minutes / 60) + "h";
    return std::to_string(minutes / 1440) + "d";
}

}  // namespace monitors
