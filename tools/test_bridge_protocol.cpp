#include "../src/wake/bridge_protocol.h"
#include <cassert>
int main() {
    uint8_t key[32];
    assert(wdcp::parseKey("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key));
    const std::string nonce(64, 'a');
    const std::string request = wdcp::signature(key, nonce, "WAKE_G4");
    assert(request == "3d7e8079a897b3e81acdb5fe49feabcf37ddb153fc8e5f665e9260b2ed896a88");
    assert(wdcp::signature(key, nonce, "WAKE_G4", "WAKE_SENT") == "bdfde2625180b700787dd4c5b9751844933a7138222420851ff6d31cb66f5f4b");
    assert(request != wdcp::signature(key, nonce, "SSH_G4"));
    assert(request != wdcp::signature(key, std::string(64, 'b'), "WAKE_G4"));
    assert(!wdcp::equalMac(request, wdcp::signature(key, nonce, "WAKE_G4", "WAKE_SENT")));
    assert(wdcp::equalMac(request, request));
    assert(!wdcp::equalMac(request, ""));
    std::string name, mac;
    assert(wdcp::split("WAKE_G4 " + request, name, mac));
    assert(name == "WAKE_G4" && mac == request && wdcp::validCommand(name.c_str()));
    assert(!wdcp::split("WAKE_G4  " + request, name, mac));
    assert(!wdcp::split("WAKE_G4 " + request + "x", name, mac));
    assert(!wdcp::validCommand("SSH_G4 192.0.2.1"));
    assert(!wdcp::validCommand(""));
    assert(!wdcp::validCommand("S"));
    assert(!wdcp::parseKey(std::string(64, '0'), key));
    assert(!wdcp::parseKey(std::string(64, 'g'), key));
}
