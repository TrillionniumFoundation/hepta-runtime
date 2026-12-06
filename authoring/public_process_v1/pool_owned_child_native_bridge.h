// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_OWNED_CHILD_NATIVE_BRIDGE_H
#define HIA_POOL_OWNED_CHILD_NATIVE_BRIDGE_H
#include "pool_process_identity_native_bridge.h"
#include <stdatomic.h>

struct pool_owned_child_images {
    pool_image methods;
    struct pool_process_identity_images identity;
};

/* PRIVATE authority granted only by the actual Child producer/registry.
 * context owns this exact unreaped process, cached ExitStatus, original child
 * pipes, original internal pidfd/SignalReaper, FIFO mutex and scheduler.
 * pid is that producer's actual child id; no wire accepts a pid, FD or callback.
 * Every callback returns a complete u64. Transport failures use the private
 * HIA error domain; they are not forged Rust io::Error or successful results.
 * All callbacks and this descriptor remain immutable until the wrapper is free.
 */
struct pool_owned_child_capability {
    void *context;
    uint64_t pid;
    /* lock_poll: 0 acquired, 1 actual Pending. Exactly the original FIFO lock
     * and cooperative budget. cancel_lock retires this request's queued waiter
     * or releases its acquired guard; it never closes or signals the Child. */
    uint64_t (*lock_poll)(void *,const void *request_key);
    uint64_t (*cancel_lock)(void *,const void *request_key);
    /* out[4] = kind(0 live/Pending,1 cached complete,2 io error), raw signed
     * i32 ExitStatus sign-extended to u64, positive errno, reserved zero.
     * try_wait preserves original waitpid(WNOHANG), with NO EINTR retry.
     * poll_wait closes owned stdin on its first actual poll, then invokes the
     * original Child Future/reaper/budget; successful status is cached.
     * No callback may replace actual readiness with fabricated Pending. */
    uint64_t (*try_wait)(void *,const void *,uint64_t out[4]);
    uint64_t (*poll_wait)(void *,const void *,uint64_t out[4]);
    /* Child::start_kill uses the real still-unreaped Child. Return zero or raw
     * Linux negative errno; this is independent of the signal pidfd below. */
    uint64_t (*start_kill)(void *,const void *);
    uint64_t (*has_budget)(void *);
    /* timer_new is the exact timeout(duration,wait) construction point,
     * including checked Instant addition and original far-future fallback.
     * timer_poll returns 0 real Pending / 1 elapsed. unconstrained is only the
     * original had-budget-before && !has-budget-after case, never public input.
     * timer_drop is synchronous and retires only this request's sleep. */
    uint64_t (*timer_new)(void *,const void *,uint64_t seconds,uint64_t nanos);
    uint64_t (*timer_poll)(void *,const void *,uint64_t unconstrained);
    uint64_t (*timer_drop)(void *,const void *);
};

struct pool_owned_child_native;
struct pool_owned_child_native_request;

/* Constructor skips pidfd_open when the original Child id is unavailable
 * (pid == 0); otherwise it executes independent pidfd_open(pid,0) exactly once
 * without EINTR retry. Failure is retained as None, not retried or
 * replaced with the Child reaper's different PIDFD_NONBLOCK descriptor.
 * The caller must register this owner before any fallible admission/await.
 * The shared metadata anchor is borrowed, never reset or privately copied. */
uint64_t runtime_pool_owned_child_new_native(const struct pool_owned_child_images *,
    struct hia_runtime_statx_native_anchor *,const struct pool_owned_child_capability *,
    struct pool_owned_child_native **);

/* Producer-only OnceLock publication of a complete, actually observed
 * ProcessIdentity result. This private span is not public request data.
 * original Core chooses which actual postspawn observation to publish.
 * Binding is once-only; approval is a separate original Release store.
 * Both calls are serialized by the private registry owner. */
uint64_t runtime_pool_owned_child_bind_native(struct pool_owned_child_native *,const struct pool_native_result *);
uint64_t runtime_pool_owned_child_approve_native(struct pool_owned_child_native *,uint64_t approved);

/* HPOCQ001 is exactly 64 bytes: magic, operation(1 signal/2 wait/3 terminal/
 * 4 verify_live/5 stop), sign-extended i32 signal, duration seconds, nanos,
 * three zero words. Only stop accepts Duration; only signal accepts a signal.
 * start is an unpolled future. poll returns WAIT only for actual Child lock,
 * wait or timer Pending. HPOCR001 is 96+diagnostic: magic, operation, kind
 * 0 success/1 ordinary error, value-kind 0 unit/1 raw ExitStatus/2 bool, value,
 * positive errno or zero, diagnostic length, final sequence, four zero words.
 * Error has unit value-kind and zero value. Full u64 lengths and returns apply.
 */
uint64_t runtime_pool_owned_child_start_native(struct pool_owned_child_native *,const void *,uint64_t,struct pool_owned_child_native_request **);
uint64_t runtime_pool_owned_child_poll_native(struct pool_owned_child_native_request *);
uint64_t runtime_pool_owned_child_result_native(const struct pool_owned_child_native_request *,const void **,uint64_t *);
uint64_t runtime_pool_owned_child_drop_native(struct pool_owned_child_native_request *);
uint64_t runtime_pool_owned_child_free_request_native(struct pool_owned_child_native_request *);

/* Quiescent owner teardown requires no outstanding method futures and an
 * actual successful try_wait/wait observation proving this child reaped.
 * It closes only its independent signal pidfd and its immutable identity copy;
 * the underlying producer/registry, Child, and activity leases remain borrowed.
 * This wrapper never claims their disposal or Core::release has occurred.
 * free must not race new/start/free_request. Pending cancellation never kills,
 * retries, removes the registry entry or releases its activity leases. */
uint64_t runtime_pool_owned_child_free_native(struct pool_owned_child_native *);
uint64_t runtime_pool_owned_child_view_native(const struct pool_owned_child_native *,uint64_t *pid,uint64_t *signal_fd_present,uint64_t *reaped);
#endif
