// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

// Plain parser (no Arduino) so tools/test_bridge_protocol.cpp can check it.
#pragma once
#include <string>
#include <vector>

namespace monitors {

enum State { Down, Up, Pending, Maintenance };
struct Box { std::string name, label; bool reboot, wake; };
struct Entry { std::string label; int state; long minutes; int box; };   // box: index, or -1
struct Report { std::vector<Box> boxes; std::vector<Entry> list, alerts; };

inline bool printable(const std::string &s) {
    if (s.empty() || s.size() > 24) return false;
    for (char c : s) if (c < 32 || c > 126) return false;
    return true;
}
inline bool number(const std::string &s, size_t digits, long &out) {
    if (s.empty() || s.size() > digits) return false;
    out = 0;
    for (char c : s) { if (c < '0' || c > '9') return false; out = out * 10 + (c - '0'); }
    return true;
}
// The next word; the rest stays in s.
inline std::string word(std::string &s) {
    const size_t sp = s.find(' ');
    std::string w = s.substr(0, sp);
    s = sp == std::string::npos ? std::string() : s.substr(sp + 1);
    return w;
}
inline bool parseLine(std::string rest, Report &r) {
    const std::string kind = word(rest);
    if (kind == "T") {
        const std::string can = word(rest), name = word(rest);
        if (can.size() != 2 || (can[0] != 'r' && can[0] != '-') || (can[1] != 'w' && can[1] != '-')) return false;
        if (name.empty() || name.size() > 32 || !printable(rest) || r.boxes.size() >= 16) return false;
        for (char c : name) if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
        r.boxes.push_back({name, rest, can[0] == 'r', can[1] == 'w'});
        return true;
    }
    if (kind != "M" && kind != "A") return false;
    auto &out = kind == "A" ? r.alerts : r.list;
    long state, minutes, box = -1;
    if (!number(word(rest), 1, state) || state > 3 || !number(word(rest), 5, minutes)) return false;
    const std::string ref = word(rest);
    if (ref != "-" && (!number(ref, 2, box) || box >= long(r.boxes.size()))) return false;
    if (!printable(rest) || out.size() >= 64) return false;
    out.push_back({rest, int(state), minutes, int(box)});
    return true;
}
// "MONITORS 1", then "T rw name label" (boxes), "M state minutes box label"
// (checks), "A ..." (alerts, same fields), "END".
// All or nothing: a cut-off or odd reply must never look like "all up".
inline bool parse(const std::string &text, Report &out) {
    Report r;
    out = Report();
    bool header = false;
    for (size_t start = 0; start < text.size();) {
        size_t nl = text.find('\n', start);
        if (nl == std::string::npos) nl = text.size();
        std::string line = text.substr(start, nl - start);
        start = nl + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!header) { if (line != "MONITORS 1") return false; header = true; continue; }
        if (line == "END") { out = r; return true; }
        if (!parseLine(line, r)) return false;
    }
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
