#include "../src/wake/bridge_protocol.h"
#include "../src/wake/net_quality.h"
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
    // Only a dropped or timed-out link may be retried, never a certificate error.
    assert(net::linkFailure(-1) && net::linkFailure(-0x004C) && net::linkFailure(-0x0050));
    assert(net::linkFailure(-0x6800) && net::linkFailure(-0x7280));
    assert(!net::linkFailure(-0x2700));   // X509 certificate verify failed
    assert(!net::linkFailure(-0x7780) && !net::linkFailure(-0x7A00));   // fatal alert, bad certificate
    assert(!net::linkFailure(0) && !net::linkFailure(1));
    assert(net::signalBars(-50) == 4 && net::signalBars(-65) == 3 && net::signalBars(-70) == 2 && net::signalBars(-78) == 1);
    assert(std::string(net::signalWord(-78)) == "weak" && std::string(net::signalWord(-50)) == "strong");
}
