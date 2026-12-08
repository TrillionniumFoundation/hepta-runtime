/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_ORIGINAL_CANCELLATION_H
#define HIA_ORIGINAL_CANCELLATION_H
#include <stddef.h>
#include <stdint.h>
enum hia_original_cancellation_phase {
    HIA_ORIGINAL_QUEUED = 0,
    HIA_ORIGINAL_CANCELLED = 1,
    HIA_ORIGINAL_COMMITTED = 2
};

/* The existing 64-byte submit options retain their original first six words.
 * new requires words 6/7 zero; submit_with_cancellation requires cap/generation.
 * Every method holds a caller-owned capability reference throughout the call.
 * Release drops a reference, not a CancelOnDrop operation. The caller's future
 * owner separately performs cancel exactly as its original contract requires.
 * A successful bind is permanent even after the request becomes terminal;
 * the reported bound pointer is a tombstone, never authority to dereference it.
 */
intptr_t ssh_direct_cancellation_new(void *context, const uint64_t options[8]);
intptr_t ssh_direct_cancellation_retain(void *cancellation);
intptr_t ssh_direct_cancellation_cancel(void *cancellation);
intptr_t ssh_direct_cancellation_release(void *cancellation);
intptr_t ssh_direct_cancellation_view(void *cancellation, uint64_t view[12]);
intptr_t ssh_direct_submit_with_cancellation(void *context,
    const void *command, size_t command_size, const void *input, size_t input_size,
    const uint64_t options[8]);

/* HSCNCR01: magic, generation, context, self, permanent bound-request address,
 * held references, actual Admission phase, actual cancellation token,
 * original deadline low/high, original Entry presence, zero.
 * Methods return 0 on success or a negative original system/argument error.
 * new/submit return a positive capability or a negative error. A positive
 * submit result owns its original terminal reply and Entry even when admission
 * already failed. On a negative result the caller retains the unused Entry.
 */
#endif
