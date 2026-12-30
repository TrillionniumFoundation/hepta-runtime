// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include <cstdint>
extern "C" uint32_t cpp_sat(uint32_t a, uint32_t b) {
    uint32_t sum = a+b;
    return sum < a ? UINT32_MAX : sum;
}
