/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_MASTER_ROOT_ASYNC_H
#define HIA_MASTER_ROOT_ASYNC_H
#include "worker.h"
/* Trusted embedding only. Retain code, parent, root and worker through join.
 * These are admitted internal capabilities, never public request fields. */
struct hia_master_root_parent { _Alignas(16) unsigned char bytes[1179648]; };
struct hia_master_root_binding {
    struct hia_root_worker *worker;
    struct hia_root_continuation *root;
    struct hia_root_observer observer;
};
struct hia_master_root_view {
    uint64_t magic, self, status, hia_result, error, original_sequence, effect, flags;
    uint64_t worker, root, ticket, span, worker_closed, serial, reserved[2];
    unsigned char output[83200];
};
/* Pure parent HIA invocation: creates no root effect or accepted worker ticket.
 * A successful claim remains owned even if HIA rejects the initial request. */
intptr_t ssh_master_root_start(struct hia_master_root_parent *,size_t,void *,
    const void *,size_t,const struct hia_master_root_binding *);
/* 0 parent response, 1 root work pending, 2 external original effect,
 * 3 retained fault, 4 clear-TID join pending, 5 retired.
 * One poll accepts at most one original worker ticket; filesystem effects
 * execute only on the original worker, never in this caller. */
intptr_t ssh_master_root_poll(struct hia_master_root_parent *,size_t);
intptr_t ssh_master_root_flags(struct hia_master_root_parent *,size_t,uint64_t);
/* Internal physical effect completion. op1 cannot be supplied here. The parent
 * HIA validates its original sequence, generation and bound child receipt. */
intptr_t ssh_master_root_ack(struct hia_master_root_parent *,size_t,int64_t,
    const void *,size_t);
intptr_t ssh_master_root_advance(struct hia_master_root_parent *,size_t,
    const void *,size_t);
intptr_t ssh_master_root_view(struct hia_master_root_parent *,size_t,
    struct hia_master_root_view *,size_t);
/* Retains every accepted ticket; requires terminal parent, retired/unused root
 * and original child cleanup before requesting worker close and clear-TID join.
 * -EBUSY is not permission to discard the original parent or worker. */
intptr_t ssh_master_root_retire(struct hia_master_root_parent *,size_t);
#endif
