#include "../src/wake/bridge_protocol.h"
#include "../src/wake/cert_dates.h"
#include "../src/wake/monitors.h"
#include "../src/wake/gate_cert.h"
#include "../src/wake/net_quality.h"
#include <cassert>
int main() {
    {   // Uptime Kuma list: all or nothing
        monitors::Report r;
        const std::string good = "MONITORS 1\nT r- docker Docker box\nT -w nas NAS\nM 0 12 0 Vault\nM 1 99999 - Web: photos\nA 0 12 - Vault\nEND";
        assert(monitors::parse(good, r) && r.boxes.size() == 2 && r.list.size() == 2 && r.alerts.size() == 1);
        assert(r.boxes[0].name == "docker" && r.boxes[0].label == "Docker box" && r.boxes[0].reboot && !r.boxes[0].wake);
        assert(!r.boxes[1].reboot && r.boxes[1].wake);
        assert(r.list[0].label == "Vault" && r.list[0].minutes == 12 && r.list[0].box == 0 && r.list[1].box == -1);
        assert(monitors::countDown(r.list) == 1 && monitors::newlyDown({}, r.list) && !monitors::newlyDown(r.list, r.list));
        for (size_t n = 0; n < good.size(); ++n) { monitors::Report cut; assert(!monitors::parse(good.substr(0, n), cut) && cut.list.empty()); }
        for (const char *bad : {"M 4 1 - x", "M 0 x - y", "M 0 123456 - y", "M 0  - y", "M 0 1 - ", "M 0 1 -", "Z 0 1 - y", "M 0 1 - \x1b[2J", "",
                                "M 0 1 - 1234567890123456789012345", "M 0 1 0 y", "M 0 1 -1 y", "T r- Docker x", "T r- a;b x", "T x- a x", "T r- a"})
            assert(!monitors::parse(std::string("MONITORS 1\n") + bad + "\nEND", r));
        assert(monitors::age(59) == "59m" && monitors::age(60) == "1h" && monitors::age(2880) == "2d");
    }
    {   // certificate end dates
        using namespace certdates;
        assert(epoch(1970, 1, 1, 0, 0, 0) == 0 && epoch(2026, 12, 18, 0, 0, 0) == FLOOR);
        assert(epoch(2028, 2, 29, 23, 59, 59) == 1835481599);
        assert(!expired(FLOOR + 10, 0) && expired(FLOOR - 1, 0));          // clock unset
        assert(expired(FLOOR + 10, FLOOR + 11) && !expired(FLOOR + 10, FLOOR + 10));
    }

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
    // The gate's certificate must be for this device's key (throwaway test keys).
    const std::string cert = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIHGbHYJ4a/C6zOKEv3dQWC0x8oaL2WgvVB98pn8omUzBAAAAIL6xsjRd6Wqqhoz4hM/pEPc6U4ACy8FNNHpjtlfhofsPAAAAAAAAAAAAAAABAAAABHRlc3QAAAAIAAAABHRlc3QAAAAAAAAAAP//////////AAAAAAAAAIIAAAAVcGVybWl0LVgxMS1mb3J3YXJkaW5nAAAAAAAAABdwZXJtaXQtYWdlbnQtZm9yd2FyZGluZwAAAAAAAAAWcGVybWl0LXBvcnQtZm9yd2FyZGluZwAAAAAAAAAKcGVybWl0LXB0eQAAAAAAAAAOcGVybWl0LXVzZXItcmMAAAAAAAAAAAAAADMAAAALc3NoLWVkMjU1MTkAAAAgAXrozfBjeHsn3a4XOJCqb4KiEuPiTyCx8LAd74KhttgAAABTAAAAC3NzaC1lZDI1NTE5AAAAQIALwUXwBnH2FrCLjBw6A7tJx2+xnZvxt0rVcFfMuuPTQ/qMnVOum5ZPXty8muF8Hss2vgmPD1y/rLpT4vpgrgM=";
    const std::string mine = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL6xsjRd6Wqqhoz4hM/pEPc6U4ACy8FNNHpjtlfhofsP";
    const std::string other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGQNUzpxnMKr1FGrdiLn797AclVjqCJi3JgNmCC8Z3QB";
    assert(gatecert::carriesKey(cert, mine) && gatecert::carriesKey(cert + " comment", mine));
    assert(!gatecert::carriesKey(cert, other) && !gatecert::carriesKey(mine, mine));
    assert(!gatecert::carriesKey("ssh-ed25519-cert-v01@openssh.com junk", mine));
    assert(!gatecert::carriesKey("", mine) && !gatecert::carriesKey(cert, ""));
    for (size_t n = 0; n < 130; ++n) assert(!gatecert::carriesKey(cert.substr(0, n), mine));
}
