// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Linux LP64 loans of the installed startup cell and read-only capture mappings.
// All release selection, identity, seal, extent and cache decisions are HIA.
#define _GNU_SOURCE
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef uint64_t (*hia_image)(const void *, uint64_t, void *, uint64_t, void *, uint64_t);

struct hia_release_images {
	hia_image project, capture, sha256, error;
};
struct hia_release_mapping {
	void *start;
	size_t mapped;
	unsigned char *bytes;
	size_t capacity;
};
struct hia_release_slot {
	pthread_mutex_t mutex;
	struct hia_release_mapping work;
};
struct hia_release_cache {
	void **cell;
	struct hia_release_slot slots[8];
};
struct hia_release_view {
	const void *bytes;
	uint64_t count, epoch, role;
};
struct hia_release_trace {
	uint64_t sequence, action, code, extra;
};

extern uint32_t runtime_observation_capture_effect(void *, uint64_t, int64_t, hia_image, hia_image);

static const uint64_t hia_call = 0xfffffff0, hia_grow = 0xffffffd0;
static const uint64_t hia_short = 0xfffffffe, hia_invalid = 0xffffffff;
static const uint64_t query_tag = 0x313030514c524348;   // HCRLQ001
static const uint64_t project_tag = 0x313030524c524348; // HCRLR001
static const uint64_t capture_tag = 0x3130305143534a50; // PJSCQ001
static const uint64_t result_tag = 0x31303052524e4a50;  // PJNRR001
static const uint64_t effect_tag = 0x3130305843534a50;  // PJSCX001
static const uint64_t grow_tag = 0x3230305357524748;    // HGRWS002

static uint64_t word(const void *bytes, size_t offset)
{
	uint64_t value;
	memcpy(&value, (const unsigned char *)bytes + offset, sizeof(value));
	return value;
}

static int map_work(uint64_t requested, struct hia_release_mapping *out)
{
	long native_page = sysconf(_SC_PAGESIZE);
	if (native_page <= 0 || requested == 0 || requested > SIZE_MAX)
		return -1;
	size_t page = (size_t)native_page;
	size_t size = (size_t)requested;
	if (size > SIZE_MAX - 3 * page)
		return -1;
	size_t usable = (size + page - 1) / page * page;
	size_t total = usable + 2 * page;
	unsigned char *start = mmap(NULL, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (start == MAP_FAILED)
		return -1;
	if (mprotect(start + page, usable, PROT_READ | PROT_WRITE)) {
		munmap(start, total);
		return -1;
	}
	*out = (struct hia_release_mapping){start, total, start + page, size};
	return 0;
}

// The cell address and its successful publication live until process shutdown.
// No query may overlap retirement of that installed release or this cache.
struct hia_release_cache *runtime_controller_release_cache_new(void **cell)
{
	if (!cell)
		return NULL;
	struct hia_release_cache *cache = calloc(1, sizeof(*cache));
	if (!cache)
		return NULL;
	cache->cell = cell;
	for (size_t i = 0; i < 8; i++) {
		if (pthread_mutex_init(&cache->slots[i].mutex, NULL)) {
			while (i)
				pthread_mutex_destroy(&cache->slots[--i].mutex);
			free(cache);
			return NULL;
		}
	}
	return cache;
}

void runtime_controller_release_cache_free(struct hia_release_cache *cache)
{
	if (!cache)
		return;
	for (size_t i = 0; i < 8; i++) {
		struct hia_release_mapping *work = &cache->slots[i].work;
		if (work->start)
			munmap(work->start, work->mapped);
		pthread_mutex_destroy(&cache->slots[i].mutex);
	}
	free(cache);
}

// The returned view borrows the immutable role cache until cache retirement.
// There are no caller-supplied release pins, protocols, descriptors or epochs.
uint32_t runtime_controller_release_native(const struct hia_release_images *images,
	struct hia_release_cache *cache, uint64_t action, uint64_t role, const void *expected,
	void *result, uint64_t capacity, struct hia_release_view *view,
	struct hia_release_trace *trace, uint64_t trace_capacity, uint64_t *trace_used)
{
	unsigned char query[1760] = {0};
	uint64_t projected[24] = {0};
	unsigned char reply[4224];
	uint64_t small = 0, code = hia_invalid, steps = 0;
	if (!images || !images->project || !images->capture || !images->sha256 ||
	    !images->error || !cache || !cache->cell || !result || !view || !trace_used)
		return hia_invalid;
	*view = (struct hia_release_view){0};
	*trace_used = 0;
	uint64_t header[6] = {query_tag, action, role, 0, 0, 0};
	const unsigned char *installed = __atomic_load_n(cache->cell, __ATOMIC_ACQUIRE);
	if (installed) {
		header[3] = (uintptr_t)installed;
		header[4] = 1648;
		// These windows are complete before publication and never written after.
		// In particular, startup's post-publication phase at offset 8 is excluded.
		memcpy(query + 112, installed, 8);
		memcpy(query + 120, installed + 88, 40);
		memcpy(query + 160, installed + 512, 1600);
	}
	memcpy(query, header, sizeof(header));
	if (expected)
		memcpy(query + 48, expected, 64);
	code = images->project(query, sizeof(query), projected, sizeof(projected), &small, sizeof(small));
	if (code != sizeof(projected))
		return code == hia_short ? hia_short : hia_invalid;
	if (projected[0] != project_tag || projected[2] != capture_tag || projected[4] >= 8 ||
	    (projected[1] != UINT64_MAX && projected[1] > INT_MAX))
		return hia_invalid;
	struct hia_release_slot *slot = &cache->slots[projected[4]];
	if (pthread_mutex_lock(&slot->mutex))
		return hia_invalid;
	uint64_t local_capacity = capacity < sizeof(reply) ? capacity : sizeof(reply);
	for (;;) {
		struct hia_release_mapping *work = &slot->work;
		void *scratch = work->bytes ? (void *)work->bytes : (void *)&small;
		size_t scratch_size = work->bytes ? work->capacity : sizeof(small);
		code = images->capture(projected + 2, 176, reply, local_capacity, scratch, scratch_size);
		if (code == hia_grow) {
			if (work->bytes || local_capacity < 32 || word(reply, 0) != grow_tag ||
			    word(reply, 8) != 1 || word(reply, 24) != 0 ||
			    word(reply, 16) <= sizeof(small) || map_work(word(reply, 16), work)) {
				code = hia_invalid;
				break;
			}
			continue;
		}
		if (code != hia_call)
			break;
		if (!work->bytes || work->capacity < 344 || word(work->bytes, 256) != effect_tag ||
		    steps == UINT64_MAX) {
			code = hia_invalid;
			break;
		}
		uint64_t sequence = word(work->bytes, 264), effect = word(work->bytes, 272);
		int64_t descriptor = projected[1] == UINT64_MAX ? -1 : (int64_t)projected[1];
		if (runtime_observation_capture_effect(work->bytes, work->capacity, descriptor,
		    images->sha256, images->error)) {
			code = hia_invalid;
			break;
		}
		if (trace && steps < trace_capacity)
			trace[steps] = (struct hia_release_trace){sequence, effect,
				word(work->bytes, 320), word(work->bytes, 328)};
		steps++;
	}
	*trace_used = steps;
	if (code <= local_capacity) {
		if (code < 40 || word(reply, 0) != result_tag ||
		    word(reply, 32) != code - 40 || word(reply, 16) != action ||
		    word(reply, 24) != role || word(reply, 8) > 1) {
			code = hia_invalid;
		} else if (word(reply, 8) == 0 && action == 3) {
			struct hia_release_mapping *work = &slot->work;
			uint64_t extent = work->bytes ? word(work->bytes, 32) : 0;
			if (!work->bytes || work->capacity < 8192 || word(work->bytes, 24) != 7 ||
			    extent == 0 || extent > work->capacity - 8192) {
				code = hia_invalid;
			} else {
				*view = (struct hia_release_view){work->bytes + 8192, extent,
					projected[6], projected[4]};
			}
		}
		if (code <= local_capacity)
			memcpy(result, reply, code);
	}
	pthread_mutex_unlock(&slot->mutex);
	return (uint32_t)code;
}
