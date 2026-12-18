// Host stand-ins so tools/test_vault.cpp can run the real credential_vault.h.
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
struct String : std::string {
    using std::string::string;
    String() {}
    String(const std::string &s) : std::string(s) {}
};
