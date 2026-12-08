/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Trusted embedding ABI; JSON must never supply a capability pointer.
 */
#ifndef HIA_SSH_GROUP_ASYNC_H
#define HIA_SSH_GROUP_ASYNC_H
#include <stddef.h>
#include <stdint.h>

/* The first 80 bytes preserve the exact master physical-child object.
 * The new trailer belongs to this generation and can never be reset while
 * that original child is retained. Keep state/child/code alive together.
 */
struct hia_group_child {
    uint64_t pid, self, owner, reaped, released, pgid, stderr_fd, pidfd;
    uint64_t raw_status, spawn_errno, group_owner, generation;
};
struct hia_group_observer {
    void (*call)(void *, const void *, size_t);
    void *opaque;
};
struct hia_group_async_state { _Alignas(16) unsigned char bytes[2048]; };
struct hia_group_async_view {
    uint64_t magic, state, child, generation, status, timer_fd, sequence, error;
    unsigned char original_hia_output[160];
};

/* 0 terminal, 1 wait the original timer_fd, 2 immediately runnable.
 * -EBUSY means another operation owns that same state/physical child.
 * Other negative values retain the original custody; they never authorize
 * freeing the original child or substituting another process/owner.
 * Every input request is exactly 128 bytes. View output is exactly 224.
 */
intptr_t ssh_group_async_start(struct hia_group_async_state *, size_t,
    struct hia_group_child *, const void *, void *, const struct hia_group_observer *);
intptr_t ssh_group_async_step(struct hia_group_async_state *, size_t, struct hia_group_child *);
intptr_t ssh_group_async_restart(struct hia_group_async_state *, size_t, struct hia_group_child *, const void *);
intptr_t ssh_group_async_view(struct hia_group_async_state *, size_t, struct hia_group_child *, struct hia_group_async_view *);
#endif
