// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_STD_ENTROPY_NATIVE_BRIDGE_H
#define HIA_POOL_STD_ENTROPY_NATIVE_BRIDGE_H
#include <stdint.h>

typedef uint64_t (*pool_std_entropy_image)(const void *,uint64_t,void *,uint64_t,void *,uint64_t);

/* One process-owned capability for Rust 1.95's Linux std random domain.
 * Initialize exactly once before publication. It is independent of ring's
 * getrandom 0.2 cache and must outlive every borrowed call. The two availability
 * cells have the original Relaxed ordering. once_state uses the original Linux
 * Once COMPLETE=0/RUNNING=1/POISONED=2/INCOMPLETE=3/QUEUED=4 protocol.
 * Successful device_fd has process lifetime; no reset/free/close exists.
 * The public wire never grants this address or a file descriptor. */
struct pool_std_entropy_anchor {
    uint64_t self,magic;
    uint32_t getrandom_available,grnd_insecure_available,once_state;
    int32_t device_fd;
    unsigned char reserved[32];
};
uint64_t runtime_pool_std_entropy_anchor_init_native(struct pool_std_entropy_anchor *);
uint64_t runtime_pool_std_entropy_anchor_validate_native(const struct pool_std_entropy_anchor *);

/* Actual fixed HashMap entropy acquisition: a zeroed 16-byte buffer with
 * insecure=true. HPRSER01 is 80 bytes: magic,status(0 success/1 panic transport),
 * panic-kind,errno,filled,16,aux,zero,then all 16 bytes (including partial fill).
 * kind 1 is the literal getrandom panic; kind 2 is expect(io::Error::Os(errno));
 * kind 3 is expect(READ_EXACT_EOF); kind 4 is the original slice-range panic,
 * whose start is aux and whose remaining length is 16-filled.
 * A panic frame is not a recoverable Result<_,io::Error>. The caller must retain
 * the original panic boundary; this carrier does not grant Rust unwinding or
 * invent a process abort. Generic secure fill_bytes is outside this interface.
 * Full-u64 INVALID/SHORT/RESOURCE leave output unchanged; protocol failure
 * retires only unpublished per-call state, never the committed process FD. */
uint64_t runtime_pool_std_entropy_native(pool_std_entropy_image,
    struct pool_std_entropy_anchor *,void *output,uint64_t capacity);
#endif
