// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT
//
// Runs the real vault code on a computer, cutting the power at every flash write
// while a new recovery code is stored. The PIN must always open the vault.
#include <algorithm>
#include <Arduino.h>
#include "../src/wake/credential_vault.h"
#undef NDEBUG
#include <cassert>
#include <cstdio>

using Result = CredentialVault::PinResult;
static const String PIN = "12345678";
static String fresh(JsonDocument &doc) {
    Flash::data().clear(); Flash::left() = -1;
    CredentialVault v; String code;
    doc.clear(); doc["wifi_ssid"] = "home"; doc["n"] = 7;
    assert(v.prepareFresh(code) && v.setPin(PIN, doc));
    return code;
}
static bool opensPin(const String &pin = PIN) {
    CredentialVault v; JsonDocument d;
    return v.unlockPin(pin, d) == Result::Ok && d["n"] == 7;
}
static bool opensCode(const String &code) {
    CredentialVault v; JsonDocument d;
    return !code.empty() && v.unlockRecovery(code, d) && d["n"] == 7;
}
static std::vector<uint8_t> backup() {
    CredentialVault v; JsonDocument d; std::vector<uint8_t> out;
    assert(v.unlockPin(PIN, d) == Result::Ok && v.exportEncrypted(out)); return out;
}
static bool backupOpens(const std::vector<uint8_t> &blob, const String &code) {
    auto saved = Flash::data(); Flash::data().clear();
    CredentialVault v; JsonDocument d;
    bool ok = v.unlockImported(code, blob, d) && d["n"] == 7;
    Flash::data() = saved; return ok;
}

int main() {
    JsonDocument doc;
    {   // normal change
        const String oldCode = fresh(doc); const auto oldBackup = backup();
        CredentialVault v; JsonDocument d; String code;
        assert(v.unlockPin(PIN, d) == Result::Ok);
        assert(!v.newRecovery("99999999", d, code));   // wrong PIN changes nothing
        assert(opensCode(oldCode));
        assert(v.newRecovery(PIN, d, code) && code != oldCode);
        d["later"] = true; assert(v.save(d));
        assert(opensPin() && opensCode(code) && !opensCode(oldCode));
        assert(!Flash::data().count("next"));
        const auto newBackup = backup();
        assert(backupOpens(newBackup, code) && !backupOpens(newBackup, oldCode));
        assert(backupOpens(oldBackup, oldCode));       // why old copies must be deleted
    }
    int cuts = 0;
    for (int cut = 0;; ++cut) {
        const String oldCode = fresh(doc); String code; bool finished = false;
        CredentialVault v; JsonDocument d;
        assert(v.unlockPin(PIN, d) == Result::Ok);
        Flash::left() = cut;
        try { finished = v.newRecovery(PIN, d, code); } catch (PowerCut &) {}
        const auto atCut = Flash::data();
        Flash::left() = -1;
        // straight to the recovery code: one of the two opens it, never both
        const bool viaOld = opensCode(oldCode); Flash::data() = atCut;
        const bool viaNew = opensCode(code); Flash::data() = atCut;
        assert(viaOld != viaNew);
        // ten wrong PINs, then the recovery code still works and the PIN does not
        for (int i = 0; i < 10; ++i) assert(!opensPin("00000000"));
        assert(!opensPin() && (opensCode(oldCode) || opensCode(code)));
        // the normal case: the PIN works, finishes or drops the change, and a second
        // power cut at any write while finishing is harmless too
        for (int again = 0; again < 8; ++again) {
            Flash::data() = atCut; Flash::left() = again;
            try { opensPin(); } catch (PowerCut &) {}
            Flash::left() = -1;
            assert(opensPin());
            assert(!Flash::data().count("next"));
            assert(opensPin() && opensCode(oldCode) != opensCode(code));
            const auto b = backup();
            assert(backupOpens(b, oldCode) != backupOpens(b, code));
        }
        ++cuts;
        if (finished) break;
    }
    assert(cuts > 5);
    printf("vault: ok, %d power-cut points\n", cuts);
}
