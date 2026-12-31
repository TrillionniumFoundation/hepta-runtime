// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include <stdint.h>
#include <stdio.h>

extern uint32_t hia_gate(const uint8_t *, uint64_t, uint8_t *, uint64_t,
                         uint8_t *, uint64_t);
int main(void) {
    uint8_t input[4097], output[1024] = {0}, work[4096] = {0};
    size_t n = fread(input, 1, sizeof input, stdin);
    if (n > 4096 || ferror(stdin) || !feof(stdin)) return 75;
    uint32_t result = hia_gate(input, n, output, sizeof output, work, sizeof work);
    if (result > sizeof output || result < 256) return 75;
    return fwrite(output, 1, result, stdout) == result && !fflush(stdout) ? 0 : 74;
}
