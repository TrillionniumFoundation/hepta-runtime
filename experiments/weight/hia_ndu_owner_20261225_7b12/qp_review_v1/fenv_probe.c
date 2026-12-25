/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#if !defined(__x86_64__)
#error This read-only metadata observer requires x86-64.
#endif
uint64_t hepta_review_fenv(void) {
    uint32_t mxcsr;
    uint16_t cw;
    __asm__ volatile ("stmxcsr %0" : "=m" (mxcsr));
    __asm__ volatile ("fnstcw %0" : "=m" (cw));
    return ((uint64_t)cw << 32) | (uint64_t)mxcsr;
}
