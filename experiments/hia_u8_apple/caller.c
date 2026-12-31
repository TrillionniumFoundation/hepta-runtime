// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include <stdint.h>
#include <stdio.h>

extern uint8_t calc(uint8_t);

int main(void) {
    uint8_t answers[256];
    for (unsigned i = 0; i < 256; ++i)
        answers[i] = calc((uint8_t)i);
    return fwrite(answers, 1, sizeof answers, stdout) == sizeof answers ? 0 : 1;
}
