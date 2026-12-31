// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Batch transport for the reviewed HIA emitter only. Results are data.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
extern uint32_t hia_gate(const uint8_t *, uint64_t, uint8_t *, uint64_t,
                         uint8_t *, uint64_t);
int main(void) {
    uint8_t input[16], out[528], saved[16], work[64] = {0};
    for (unsigned i = 0; i <= 4096; ++i) {
        size_t n = fread(input, 1, 16, stdin);
        if (!n && !ferror(stdin) && feof(stdin)) return fflush(stdout) ? 74 : 0;
        if (n != 16 || i == 4096) return 75;
        memcpy(saved, input, 16);
        memset(out, 0xa5, sizeof out);
        uint32_t size = hia_gate(input, n, out + 8, 512, work, sizeof work);
        if (size == UINT32_MAX) {
            for (unsigned j = 8; j < 520; ++j) if (out[j] != 0xa5) return 76;
            size = 0;
        } else if ((size < 94 || size > 106) && (size < 352 || size > 496)) return 77;
        if (memcmp(saved, input, 16)) return 78;
        for (int j = 0; j < 8; ++j) if (out[j] != 0xa5 || out[520+j] != 0xa5) return 79;
        if (fwrite(&size, 4, 1, stdout) != 1 || fwrite(out+8, 1, size, stdout) != size) return 74;
    }
    return 80;
}
