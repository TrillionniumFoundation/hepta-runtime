/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_OBSERVATION_PROCESS_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_PROCESS_NATIVE_BRIDGE_H
#include <stdint.h>

/* Private process composition. These capabilities are supplied only by the
 * actual native entry point. engine is the existing installed extra-engine,
 * and environment is the original kernel envp followed by its actual auxv.
 * No configuration snapshot or pointer can be supplied in a public request.
 *
 * bind publishes an owned process capability into the original pump cell.
 * It initializes one shared metadata anchor, executes the complete controller
 * startup transaction once, and retains the published mapping and sealed FDs.
 * Every per-request owner borrows these same resources. A repeated bind is
 * accepted only for the identical live process/cell/engine/environment tuple.
 *
 * request_new returns a private owned bundle whose first word is its actual
 * body request. An allocation failure never loses partially created children:
 * any unresolved cleanup remains on the process list for close to observe.
 * request_free retires each child only after its original free succeeds. It
 * never resets another caller, frees shared workers, or interprets a drop as
 * a thread join.
 *
 * close runs on the process owner thread after public callers retire. Return
 * 1 means retained ownership still exists; zero means the cell was cleared.
 * An invariant/cleanup failure preserves its owning capability and returns a
 * nonzero error. The original helper three-second shutdown is executed at
 * most once; the audit service and immutable startup image leases outlive all
 * retained workers. The shared direct transport remains owned by the original
 * pump, which performs its own original shutdown.
 */
int64_t runtime_observation_process_bind(void **cell,void *engine,
    const char *const *environment);
void *runtime_observation_process_request_new(void *engine);
int64_t runtime_observation_process_request_free(void *bundle);
int64_t runtime_observation_process_close(void **cell);

/* Normal source-bound construction supplies these two readonly link records.
 * They are private fixed composition, not an image loader or public selector.
 * All 57 image addresses must be present. The catalog is the exact original
 * src/mcp/hia_tool_catalog.json byte string admitted by controller startup.
 */
uint32_t runtime_observation_link_images(void **images,uint64_t count);
const unsigned char *runtime_observation_link_catalog(uint64_t *bytes);
#endif
