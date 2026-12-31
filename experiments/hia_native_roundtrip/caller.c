// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Freestanding Linux AArch64 harness for three fixed u8 lessons.
typedef unsigned char u8;
extern u8 inc(u8);
extern u8 dec_sat(u8);
extern u8 double_plus_one(u8);

__attribute__((noreturn)) void _start(void) {
    unsigned failures = 0;
    for (unsigned n = 0; n < 256; ++n) {
        const u8 a = inc((u8)n);
        const u8 b = dec_sat((u8)n);
        const u8 c = double_plus_one((u8)n);
        failures |= (a != ((n + 1u) & 255u)) ? 1u : 0u;
        failures |= (b != (n ? n - 1u : 0u)) ? 2u : 0u;
        failures |= (c != ((2u * n + 1u) & 255u)) ? 4u : 0u;
    }
    register unsigned long code __asm__("x0") = failures;
    register unsigned long exit_nr __asm__("x8") = 93;
    __asm__ volatile("svc 0" : : "r"(code), "r"(exit_nr) : "memory");
    __builtin_unreachable();
}
