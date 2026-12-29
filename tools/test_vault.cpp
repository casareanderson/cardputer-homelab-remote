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
        assert(!v.prepareRecovery("99999999", code));   // wrong PIN changes nothing
        assert(v.commitRecovery(d) == CredentialVault::Commit::Failed && opensCode(oldCode));
        // shown but not confirmed (power cut, auto-lock or cancel): the old code stays
        assert(v.prepareRecovery(PIN, code) && code != oldCode);
        assert(opensCode(oldCode) && !opensCode(code) && opensPin());
        v.dropPending();
        assert(v.commitRecovery(d) == CredentialVault::Commit::Failed && opensCode(oldCode));
        assert(v.prepareRecovery(PIN, code) && v.commitRecovery(d) == CredentialVault::Commit::Done);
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
        assert(v.unlockPin(PIN, d) == Result::Ok && v.prepareRecovery(PIN, code));
        Flash::left() = cut;
        try { finished = v.commitRecovery(d) == CredentialVault::Commit::Done; } catch (PowerCut &) {}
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
    assert(cuts > 4);
    // a write that fails without a power cut: whatever is reported must be true
    for (int bad = 0; bad < 6; ++bad) for (int times : {1, 2}) {
        const String oldCode = fresh(doc); String code;
        CredentialVault v; JsonDocument d;
        assert(v.unlockPin(PIN, d) == Result::Ok && v.prepareRecovery(PIN, code));
        Flash::skip() = bad; Flash::fail() = times;
        const auto result = v.commitRecovery(d);
        Flash::fail() = 0;
        const auto now = Flash::data();
        assert(opensCode(result == CredentialVault::Commit::Failed ? oldCode : code)); Flash::data() = now;
        assert(!opensCode(result == CredentialVault::Commit::Failed ? code : oldCode)); Flash::data() = now;
        assert(opensPin() && !Flash::data().count("next"));
    }
    {   // passkey (PRF) recovery: a code derived from the 32-byte PRF output
        Flash::data().clear(); Flash::left() = -1;
        uint8_t prf[32];
        for (int i = 0; i < 32; ++i) prf[i] = uint8_t(i * 7 + 1);
        const String code = CredentialVault::prfRecoveryCode(prf);
        assert(code.length() == 32);
        CredentialVault v; JsonDocument d;
        d.clear(); d["wifi_ssid"] = "home"; d["n"] = 7;
        assert(v.prepareFreshWithCode(code) && v.setPin(PIN, d));
        assert(opensCode(code));
        assert(!opensCode("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
        assert(backupOpens(backup(), code));   // a wiped device restores from the backup
        // rotate to another passkey-derived code: the old code stops working
        CredentialVault w; JsonDocument wd;
        assert(w.unlockPin(PIN, wd) == Result::Ok);
        uint8_t prf2[32];
        for (int i = 0; i < 32; ++i) prf2[i] = uint8_t(i * 5 + 3);
        const String code2 = CredentialVault::prfRecoveryCode(prf2);
        assert(code2 != code && w.prepareRecoveryWithCode(PIN, code2));
        assert(w.commitRecovery(wd) == CredentialVault::Commit::Done);
        assert(opensCode(code2) && !opensCode(code) && opensPin());
    }
    printf("vault: ok, %d power-cut points\n", cuts);
}
