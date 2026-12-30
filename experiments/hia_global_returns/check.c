// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Fixed, known arithmetic fixture. Link only to the reviewed pair object.
#include <stdint.h>
#ifndef BARE_TEST
#include <stdio.h>
#endif

extern uint32_t pair(uint32_t, uint32_t);

static uint32_t adjust(uint32_t n) {
    return 3u * n + 5u;
}

int test_pair(void) {
    uint32_t state = 34591u;
    uint64_t sum = 0;
    static const uint32_t edge[] = {0,1,2,3,5,UINT32_MAX,0x80000000u,0x7fffffffu};
    for (uint32_t i = 0; i < 65536u; ++i) {
        state = state * 1664525u + 1013904223u;
        uint32_t a = i < 64u ? edge[i/8] : state;
        state = state * 1664525u + 1013904223u;
        uint32_t b = i < 64u ? edge[i%8] : state;
        uint32_t value = pair(a, b);
        if (value != adjust(a)+adjust(b)) return 1;
        sum += value;
    }
#ifndef BARE_TEST
    printf("65536 %llu\n", (unsigned long long)sum);
#endif
    return sum != 141070731849712ULL;
}

#ifndef BARE_TEST
int main(void) {
    return test_pair();
}
#endif
