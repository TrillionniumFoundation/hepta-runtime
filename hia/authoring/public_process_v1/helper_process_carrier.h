/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_HELPER_PROCESS_CARRIER_H
#define HIA_HELPER_PROCESS_CARRIER_H
#include <stddef.h>
#include <stdint.h>

typedef uint64_t (*hia_helper_image)(const void *,uint64_t,void *,uint64_t,void *,uint64_t);
struct hia_helper_images { hia_helper_image owner,registry,shutdown,diagnostic; };
struct hia_helper_limits {
    uint64_t stdout_limit,stderr_present,stderr_limit,timeout_seconds,timeout_nanos;
};
struct hia_helper_view {
    const unsigned char *header;
    uint64_t header_bytes;
    const unsigned char *stdout_bytes;
    uint64_t stdout_size;
    const unsigned char *stderr_bytes;
    uint64_t stderr_size;
};
struct hia_helper_snapshot { uint64_t accepting,active,uncertain,next_identity; };
struct hia_helper_registry;
struct hia_helper_request;

/* These are private installed-image capabilities, never caller JSON handles.
 * A successful start returns zero. An immediate original start error returns
 * 64 with an owned result. Both cases return one caller reference in request.
 * A pending poll is 0xffffffdf. Dropping a request only requests cancellation;
 * the independent actual thread retains all ownership through confirmed reap.
 * Each view remains borrowed until drop. Copying a short result never consumes
 * it or repeats any process operation. */
struct hia_helper_registry *runtime_helper_registry_new(const struct hia_helper_images *);
uint32_t runtime_helper_registry_free(struct hia_helper_registry *);
uint32_t runtime_helper_snapshot(struct hia_helper_registry *,struct hia_helper_snapshot *);
uint32_t runtime_helper_freeze(struct hia_helper_registry *);
uint32_t runtime_helper_start(struct hia_helper_registry *,int,const void *,uint64_t,
    const struct hia_helper_limits *,struct hia_helper_request **,struct hia_helper_view *);
uint32_t runtime_helper_poll(struct hia_helper_request *,struct hia_helper_view *);
uint32_t runtime_helper_result(struct hia_helper_request *,void *,uint64_t,uint64_t *);
uint32_t runtime_helper_cancel(struct hia_helper_request *);
uint32_t runtime_helper_drop(struct hia_helper_request *);
/* Shutdown runs the original three-second freeze/drain continuation. It can
 * run on a service-owned thread; it must not be used as an executor poll. */
uint32_t runtime_helper_shutdown(struct hia_helper_registry *,void *,uint64_t,uint64_t *);

#ifdef HIA_HELPER_OBSERVED
struct hia_helper_effect {
    uint64_t kind,sequence,arg[6],error,value[3];
    const unsigned char *work;
    uint64_t work_bytes;
};
typedef int (*hia_helper_observer)(void *,struct hia_helper_effect *);
uint32_t runtime_helper_observe(struct hia_helper_registry *,hia_helper_observer,void *);
#endif
#endif
