// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// AArch64 transport. The HIA function fills a byte buffer. Its x64 output remains data.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern uint32_t emit_x64(const uint8_t *, uint64_t, uint8_t *, uint64_t, uint8_t *, uint64_t);
static int uniform(const uint8_t *p, size_t n, uint8_t value) {
    for (size_t i = 0; i < n; ++i) if (p[i] != value) return 0;
    return 1;
}
int main(void) {
    uint8_t packet[20], saved[20], buffer[552], work[64];
    for (int i = 0; i <= 4096; ++i) {
        size_t n = fread(packet, 1, sizeof packet, stdin);
        if (n == 0 && feof(stdin) && !ferror(stdin)) return fflush(stdout) ? 1 : 0;
        if (i == 4096 || n != sizeof packet) return 2;
        size_t count = packet[17], capacity = packet[18] + 256u*packet[19];
        if (count > 17 || capacity > 528) return 3;
        memcpy(saved, packet, sizeof packet);
        memset(buffer, 165, sizeof buffer);
        memset(work, 90, sizeof work);
        uint32_t used = emit_x64(packet, count, buffer+8, capacity, work, sizeof work);
        if (memcmp(saved, packet, sizeof packet) || !uniform(work, sizeof work, 90)) return 4;
        if (!uniform(buffer, 8, 165) || !uniform(buffer+520, sizeof buffer-520, 165)) return 5;
        if (used == UINT32_MAX) {
            if (!uniform(buffer, sizeof buffer, 165)) return 6;
            used = 0;
        } else {
            if (capacity < 512 || (used != 94 && used != 102 && used != 480 && used != 488)) return 7;
            if (!uniform(buffer+8+used, 512-used, 0)) return 8;
        }
        if (fwrite(&used, 4, 1, stdout) != 1 || fwrite(buffer+8, 1, used, stdout) != used) return 9;
    }
    return 10;
}
