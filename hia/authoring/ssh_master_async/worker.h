/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_ROOT_OWNED_WORKER_H
#define HIA_ROOT_OWNED_WORKER_H
#include "root.h"
/* Internal admitted addresses. Keep worker, root and code alive until join
 * returns zero. The root is exclusively owned by this worker after new.
 * A non-null observer executes on a native thread without libc/TLS; production
 * passes NULL. Qualification uses an explicitly native observer only. */
struct hia_root_worker { _Alignas(16) unsigned char bytes[16384]; };
struct hia_root_worker_reply {
    uint64_t magic, worker, ticket, command;
    int64_t result, view_result;
    uint64_t original_tid, notification_errno;
    struct hia_root_view root;
};
struct hia_root_worker_view {
    uint64_t magic, worker, root;
    int64_t eventfd;
    uint64_t original_tid, accepting, pending, requested, completed, received;
    uint64_t stopping, joined, diagnostic_errno;
    int64_t view_result;
    uint64_t stack, stack_bytes;
};
enum { HIA_ROOT_START = 0, HIA_ROOT_STEP = 1, HIA_ROOT_ADVANCE = 2 };
/* No filesystem effect and no HIA invocation. Failure before clone leaves
 * both buffers zero and no owned kernel resources. Once cloned, new succeeds
 * and subsequent startup faults remain observable until close and join. */
intptr_t ssh_root_worker_new(struct hia_root_worker *, size_t,
    struct hia_root_continuation *, size_t, void *,
    const struct hia_root_observer *);
/* Positive original ticket after acceptance, negative errno before acceptance.
 * STEP requires a NULL/zero request; the other commands copy complete bytes.
 * Accepted work is never discarded on close, caller drop or wake failure. */
intptr_t ssh_root_worker_queue(struct hia_root_worker *, size_t,
    uint64_t, const void *, size_t);
/* 2 pending, 0 delivered exactly once, negative errno otherwise. One complete
 * terminal reply must be received before another command or close is accepted. */
intptr_t ssh_root_worker_poll(struct hia_root_worker *, size_t,
    uint64_t, struct hia_root_worker_reply *, size_t);
intptr_t ssh_root_worker_view(struct hia_root_worker *, size_t,
    struct hia_root_worker_view *, size_t);
/* -16 for any unreceived ticket or retained root. Successful close returns 2
 * after root retirement and requests native thread exit. join is nonblocking:
 * 2 while original clear-TID is nonzero, 0 only after stack/fd retirement. */
intptr_t ssh_root_worker_close(struct hia_root_worker *, size_t);
intptr_t ssh_root_worker_join(struct hia_root_worker *, size_t);
#endif
