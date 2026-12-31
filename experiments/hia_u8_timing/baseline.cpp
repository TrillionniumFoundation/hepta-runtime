// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include <cstdint>
using U = uint8_t;

extern "C" U cpp0(U x) {
    U a = U(x + x);
    U b = U(a + a);
    return U(b - x);
}
extern "C" U cpp1(U x) {
    U square = U(x * x);
    U j = U(square + 255);
    return U(j + 1);
}
extern "C" U cpp2(U x) {
    U a = U(x - x);
    return U(x + a);
}
