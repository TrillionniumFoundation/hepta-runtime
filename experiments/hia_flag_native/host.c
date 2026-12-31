/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Fixed, single-request host for the self-assembled HIA admission function.
 */
#include <stdint.h>
#include <stdio.h>
#include "hia_f0.h"

extern hia_f0_fn hia_admission;

static _Alignas(16) uint8_t input[1048576];
static _Alignas(16) uint8_t output[8388608];
static _Alignas(16) uint8_t work[4194304];

int main(void) {
    size_t n = fread(input, 1, sizeof input, stdin);
    if (!n || n >= sizeof input || ferror(stdin) || !feof(stdin)) return 2;
    uint32_t status = hia_admission(input, n, output, sizeof output, work, sizeof work);
    if (fwrite(&status, 1, sizeof status, stdout) != sizeof status || fflush(stdout)) return 3;
    return 0;
}
