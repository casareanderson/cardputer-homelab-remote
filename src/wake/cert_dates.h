// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

// Plain helper (no Arduino) so tools/test_bridge_protocol.cpp can check it.
// The framework's TLS library is built without date checks, so do it here.
#pragma once
#include <cstdint>

namespace certdates {

// No certificate that ended before this build is good, whatever the clock says.
static constexpr int64_t FLOOR = 1797552000;   // 2026-12-18 00:00 UTC

inline int64_t epoch(int year, int month, int day, int hour, int minute, int second) {
    year -= month <= 2;
    const int era = year / 400, yoe = year - era * 400;
    const int doy = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
    const int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (int64_t(era) * 146097 + doe - 719468) * 86400 + hour * 3600 + minute * 60 + second;
}
// A clock that is unset, or set back, counts as the build date.
inline bool expired(int64_t notAfter, int64_t clock) {
    return notAfter < (clock > FLOOR ? clock : FLOOR);
}

}  // namespace certdates
