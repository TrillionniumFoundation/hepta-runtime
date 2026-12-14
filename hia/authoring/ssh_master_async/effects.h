/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_MASTER_EFFECTS_ASYNC_H
#define HIA_MASTER_EFFECTS_ASYNC_H
#include "parent.h"
struct hia_master_effects { _Alignas(16) unsigned char bytes[1048576]; };
struct hia_master_effect_binding {
    struct hia_root_worker *worker;
    struct hia_master_root_parent *parent;
    void *wire_hia, *control_hia, *group_hia;
    struct hia_root_observer observer, group_observer;
};
struct hia_master_effect_view {
    uint64_t magic, self, worker, parent, status, effect, generation, sequence;
    int64_t value;
    uint64_t payload_bytes;
    int64_t wait_fd;
    uint64_t error, hia_calls, ticket, delivered, worker_steps;
    unsigned char receipt[83200];
};
/* Initialization and preparation have no physical effect. Bind the single
 * actor before the parent's first persistent worker claim. Input/code pointers
 * are admitted internal capabilities and must never come from public JSON. */
intptr_t ssh_master_effects_init(struct hia_master_effects *,size_t,
    const struct hia_master_effect_binding *);
intptr_t ssh_root_worker_bind_effects(struct hia_root_worker *,size_t,
    struct hia_master_effects *,size_t);
intptr_t ssh_master_effects_prepare(struct hia_master_effects *,size_t);
/* This entry is executable only on the original bound worker TID. It performs
 * at most one original selected effect; group cleanup uses the original
 * nonblocking signal/wait/timer continuation, preserving its first deadline. */
intptr_t ssh_master_effects_step(struct hia_master_effects *,size_t);
/* Poll root or master work through the one original accepted ticket.
 * 1 pending; other nonnegative results are the original parent status.
 * Negative means retained custody, never permission to free an object. */
intptr_t ssh_master_async_poll(struct hia_master_effects *,size_t);
intptr_t ssh_master_effects_view(struct hia_master_effects *,size_t,
    struct hia_master_effect_view *,size_t);
intptr_t ssh_master_effects_retireable(struct hia_master_effects *,size_t);
/* Original parent ack semantics plus atomic complete effect-frame binding. */
intptr_t ssh_master_root_bound_ack(struct hia_master_root_parent *,size_t,int64_t,
    const void *,size_t,const void *);
#endif
