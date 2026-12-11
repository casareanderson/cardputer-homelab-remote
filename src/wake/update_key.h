// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

#pragma once
// Public half of the LabLink update-signing key (ECDSA P-256, PEM).
// Written by tools/sign_update.sh --init. Empty means updates are switched off.
// The private half stays on the owner's computer, never in CI or this repo.
static const char UPDATE_PUBLIC_KEY[] =
"-----BEGIN PUBLIC KEY-----\n"
"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAERe5E4tiYsaDn5fwA+uWYesQk1U/f\n"
"mXyXJPVrsBAJ+O/MNtF+8rLWwoZCqfaWt1T1VXDSflJJZ4wE6bD7Sd8OEg==\n"
"-----END PUBLIC KEY-----\n"
;
