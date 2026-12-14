/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_SSH_MASTER_ROOT_CONTINUATION_H
#define HIA_SSH_MASTER_ROOT_CONTINUATION_H
#include <stdint.h>
#include <stddef.h>

/* Trusted native addresses, never fields accepted from a public request.
 * Keep state and admitted HIA code alive until retirement succeeds. Each
 * step applies at most one original filesystem effect. A filesystem syscall
 * can block: the public embedding must use its owned filesystem worker.
 */
struct hia_root_continuation { _Alignas(16) unsigned char bytes[57344]; };
struct hia_root_observer {
    void (*call)(void *, const void *, size_t);
    void *opaque;
};
struct hia_root_view {
    uint64_t magic, state, status, result, error, calls, syscall_attempts, sequence;
    unsigned char output[4224];
};
/* 0 terminal, 2 another continuation, -16 concurrent operation, -22 invalid
 * argument/request, -71 physical/protocol fault with original custody retained.
 * A refused initial HIA request restores a zero state only after proving its
 * complete workspace and output remained zero and no effect was attempted.
 */
intptr_t ssh_root_async_start(struct hia_root_continuation *, size_t,
    void *, const void *, size_t, const struct hia_root_observer *);
intptr_t ssh_root_async_step(struct hia_root_continuation *, size_t);
intptr_t ssh_root_async_advance(struct hia_root_continuation *, size_t, const void *, size_t);
intptr_t ssh_root_async_view(struct hia_root_continuation *, size_t, struct hia_root_view *, size_t);
/* Retires only a terminal root with no retained directory or parent fd.
 * Failure never deletes an unrecognized entry or resets an owned workspace.
 */
intptr_t ssh_root_async_retire(struct hia_root_continuation *, size_t);
#endif
