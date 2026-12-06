// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_ENTROPY_NATIVE_BRIDGE_H
#define HIA_POOL_ENTROPY_NATIVE_BRIDGE_H
#include <stdint.h>

typedef uint64_t (*pool_entropy_image)(const void *, uint64_t, void *, uint64_t, void *, uint64_t);

/* One process-owned, 8-aligned capability. Initialize once, before publication.
 * It must outlive every borrower and every fallback read. Repeated init of the
 * same valid capability does not reset either original atomic cache. Startup
 * must lend this exact object to all users of this getrandom dependency domain.
 * The successful fallback descriptor has the original process lifetime: no
 * free/reset/close operation exists. The header check does not read the two
 * atomic cache values, so it cannot replace or add an original relaxed load. */
struct pool_entropy_anchor {
    uint64_t self, magic, has_getrandom, fallback_fd;
    uint32_t mutex;
    unsigned char reserved[28];
};

uint64_t runtime_pool_entropy_anchor_init_native(struct pool_entropy_anchor *);
uint64_t runtime_pool_entropy_anchor_validate_native(const struct pool_entropy_anchor *);

/* Synchronous private byte transport for the original zero-initialized 16-byte
 * PrivateRoot input; 0..4096 bytes are also admitted for the original generic
 * fill boundary. initial[bytes] and anchor are borrowed. HPERNR01 is 64+bytes:
 * magic,status(0/1),original getrandom Error.code or zero,bytes,4 zero words,
 * then all bytes including the original partially filled buffer on failure.
 * A successful frame has no implication for PrivateRoot/public pool startup.
 * Full-u64 INVALID/SHORT/RESOURCE are returned without modifying output. */
uint64_t runtime_pool_entropy_native(pool_entropy_image,
    struct pool_entropy_anchor *, const void *initial, uint64_t bytes,
    void *output, uint64_t capacity);

#endif
