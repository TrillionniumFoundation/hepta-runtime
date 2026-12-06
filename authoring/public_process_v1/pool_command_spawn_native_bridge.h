// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_COMMAND_SPAWN_NATIVE_H
#define HIA_POOL_COMMAND_SPAWN_NATIVE_H
#include "pool_profile_native_support.h"

/* Private Command::spawn producer, Linux AMD64, fixed /usr/bin/ssh.
 * No wire caller can create a transfer. Only a successful run may create it.
 * args is the original Vec<String> encoded as repeated LE u64 length + bytes.
 * argc includes args[0], which Core::command ignores when forming exec argv.
 * agent is the actual immutable Profile agent OsStr byte string.
 * mode 1: piped stdin/stdout/stderr; mode 2: null stdin/stdout, piped stderr.
 * Constructor captures the real controller pid, before admission can await.
 * NUL errors are deferred to run, matching std Command::spawn.
 *
 * run is synchronous like the original std spawn under the registry lock.
 * Its only effects are the original stdio/fork/exec-error protocol. No signal
 * pidfd, internal reaper, nonblocking pipe registration, identity or registry
 * policy is performed here. All HIA returns are checked at full width.
 *
 * Result HPCSR001, 128 bytes, LE u64:
 * magic, outcome(0 success/1 NUL/2 errno/3 original panic domain),
 * errno, successful pid, stdin fd+1, stdout fd+1, stderr fd+1,
 * cached-status-present=0, std-pidfd-present=0, sequence, panic-category,
 * child-reaped, four zero words. FD tokens are observations, not public caps.
 * Panic categories are 1 bad footer, 2 short receive, 3 receive error,
 * 4 wait error. This transport does not pretend these are ordinary IO errors.
 *
 * After success take transfers all three optional owned pipes exactly once.
 * consume gives them to the Tokio build_child producer (stdin, stdout, stderr
 * registration order). Failure there has the original StdChild Drop behavior.
 * drop before consume closes pipes but does not signal or wait the StdChild.
 * This is deliberately before Tokio's kill-on-drop/reaper wrapper.
 * No concurrent run/take/free/transfer operation is admitted. A caller must
 * stop all use before free; counters are not Arc's last-reference protocol.
 */
struct pool_command_spawn;
struct pool_std_spawn_transfer;
struct pool_std_spawn_handoff {
    uint64_t pid;
    int64_t stdin_fd,stdout_fd,stderr_fd;
    uint64_t cached_present,std_pidfd_present,reserved[2];
};
uint64_t runtime_pool_command_spawn_new_native(
    pool_image policy,uint64_t mode,const void *args,uint64_t args_bytes,
    uint64_t argc,const void *agent,uint64_t agent_bytes,
    struct pool_command_spawn **out);
uint64_t runtime_pool_command_spawn_run_native(struct pool_command_spawn *);
uint64_t runtime_pool_command_spawn_result_native(
    const struct pool_command_spawn *,const void **out,uint64_t *bytes);
uint64_t runtime_pool_command_spawn_take_native(
    struct pool_command_spawn *,struct pool_std_spawn_transfer **out);
uint64_t runtime_pool_command_spawn_free_native(struct pool_command_spawn *);
uint64_t runtime_pool_std_spawn_consume_native(
    struct pool_std_spawn_transfer *,struct pool_std_spawn_handoff *out);
uint64_t runtime_pool_std_spawn_drop_native(struct pool_std_spawn_transfer *);
#endif
