#pragma once
#include <cstdint>
#include <random>
inline void esp_fill_random(void *out, size_t n) {
    static std::random_device rd; auto *p = static_cast<uint8_t *>(out);
    while (n--) *p++ = rd();
}
