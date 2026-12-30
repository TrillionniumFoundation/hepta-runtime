// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
using U = std::uint32_t;
using W = std::uint64_t;
struct Input { U x,y; };
using Zero = U();
using One = U(U);
using Two = U(U,U);
using Runner = W(const Input*,U);
template<class F> using Dynamic = W(const Input*,U,F*);
template<class F> struct Item {
    F* body;
    Runner* batch;
    Runner* chain;
};
constexpr U N=8192;
constexpr U INIT=0x810270e1u;
