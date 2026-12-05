// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Linux LP64 borrowed-buffer and descriptor custody for compiled HIA startup.
// Roles, error precedence, and the decision to publish or roll back are HIA.
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef uint64_t (*hia_image)(const void *, uint64_t, void *, uint64_t, void *, uint64_t);
struct hia_startup_images {
	hia_image startup, role, manifest, sha256, manifest_error;
};

struct hia_startup_mapping {
	void *mapping;
	size_t mapped_bytes;
	unsigned char *bytes;
	size_t capacity;
};

struct hia_startup_effect {
	uint64_t magic, sequence, phase, ordinal;
	uint64_t input_at, input_bytes, output_at, output_cap;
	uint64_t auxiliary, argument, code, output_bytes;
};

struct hia_startup_trace {
	uint64_t phase, ordinal, code, output_bytes;
};

struct hia_fd_custody {
	int staged[20];
	size_t count;
};

extern uint32_t runtime_controller_startup_effect(void *, uint64_t, void **,
	char *(*)(const char *), char *(*)(const char *, char *), int *(*)(void));
extern uint32_t runtime_controller_role_file_effect(void *, uint64_t, const char *, hia_image);

static const uint64_t hia_call = 0xfffffff0, hia_grow = 0xffffffd0;
static const uint64_t hia_short = 0xfffffffe, hia_invalid = 0xffffffff;
static const uint64_t grow_tag = 0x3230305357524748;       // HGRWS002
static const uint64_t startup_effect = 0x3130305852534348; // HCSRX001
static const uint64_t startup_ack = 0x3130304152534348;    // HCSRA001
static const uint64_t startup_result = 0x3130305252534348; // HCSRR001
static const uint64_t role_result = 0x3130305246524348;    // HCRFR001

void runtime_controller_startup_unmap(struct hia_startup_mapping *map)
{
	if (map->mapping)
		munmap(map->mapping, map->mapped_bytes);
	*map = (struct hia_startup_mapping){0};
}

static int guarded_mapping(size_t size, struct hia_startup_mapping *out)
{
	long native_page = sysconf(_SC_PAGESIZE);
	if (native_page <= 0 || size == 0)
		return -1;
	size_t page = (size_t)native_page;
	if (size > SIZE_MAX - 4 * page)
		return -1;
	size = (size + 7) & ~(size_t)7;
	size_t usable = ((size + page - 1) / page) * page;
	size_t total = usable + 2 * page;
	unsigned char *base = mmap(NULL, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (base == MAP_FAILED)
		return -1;
	if (mprotect(base + page, usable, PROT_READ | PROT_WRITE)) {
		munmap(base, total);
		return -1;
	}
	*out = (struct hia_startup_mapping){base, total, base + page + usable - size, size};
	return 0;
}

static unsigned char *window(const struct hia_startup_mapping *map, uint64_t start, uint64_t size)
{
	if (start > map->capacity || size > map->capacity - start)
		return NULL;
	return map->bytes + start;
}

static int initial_workspace(hia_image image, const void *input, uint64_t size,
	void *result, uint64_t capacity, struct hia_startup_mapping *map)
{
	uint64_t small = 0;
	if (image(input, size, result, capacity, &small, sizeof(small)) != hia_grow)
		return -1;
	uint64_t growth[4];
	memcpy(growth, result, sizeof(growth));
	if (growth[0] != grow_tag || growth[1] != 1 || growth[3] || growth[2] <= sizeof(small))
		return -1;
	return guarded_mapping(growth[2], map);
}

static void forget(struct hia_fd_custody *held, int fd)
{
	for (size_t i = 0; i < held->count; i++) {
		if (held->staged[i] == fd) {
			held->staged[i] = held->staged[--held->count];
			return;
		}
	}
}

static void close_remaining(struct hia_fd_custody *held)
{
	for (size_t i = 0; i < held->count; i++)
		close(held->staged[i]);
}

static uint64_t role_file(const struct hia_startup_images *images, const void *input,
	uint64_t size, const char *path, void *result, uint64_t cap, struct hia_fd_custody *held)
{
	uint64_t header[5];
	struct hia_startup_mapping work = {0};
	uint64_t used = 0;
	int retained = -1;
	if (cap < sizeof(header) || !path ||
	    initial_workspace(images->role, input, size, header, sizeof(header), &work))
		return 0;
	uint64_t code;
	while ((code = images->role(input, size, header, sizeof(header), work.bytes, work.capacity)) == hia_call) {
		unsigned char *frame = window(&work, 256, 88);
		if (!frame || runtime_controller_role_file_effect(work.bytes, work.capacity, path, images->sha256))
			goto done;
		uint64_t effect[11];
		memcpy(effect, frame, sizeof(effect));
		if ((effect[2] == 1 || effect[2] == 7) && effect[8] <= INT_MAX) {
			if (retained >= 0) {
				close((int)effect[8]);
				goto done;
			}
			retained = (int)effect[8];
		} else if ((effect[2] == 5 || effect[2] == 12) && effect[3] == (uint64_t)retained) {
			retained = -1;
		}
	}
	if (code != sizeof(header) || header[0] != role_result)
		goto done;
	uint64_t descriptor = header[3];
	uint64_t extent = header[4];
	unsigned char *bytes = window(&work, 8192, extent);
	if (descriptor != UINT64_MAX) {
		if (descriptor > INT_MAX || (int)descriptor != retained)
			goto done;
		if (!bytes || extent > cap - sizeof(header) || held->count == 20)
			goto done;
		held->staged[held->count++] = retained;
		retained = -1;
	}
	if (!bytes || extent > cap - sizeof(header))
		goto done;
	memcpy(result, header, sizeof(header));
	memcpy((unsigned char *)result + sizeof(header), bytes, extent);
	used = sizeof(header) + extent;
done:
	if (retained >= 0)
		close(retained);
	runtime_controller_startup_unmap(&work);
	return used;
}

static void call_child(const struct hia_startup_images *images, struct hia_startup_mapping *work,
	struct hia_startup_effect *effect, struct hia_fd_custody *held)
{
	unsigned char *in = window(work, effect->input_at, effect->input_bytes);
	unsigned char *out = window(work, effect->output_at, effect->output_cap);
	effect->code = hia_short;
	effect->output_bytes = 0;
	if (in && out && effect->phase == 3) {
		unsigned char *path = NULL;
		if (effect->argument < SIZE_MAX)
			path = window(work, effect->auxiliary, effect->argument + 1);
		if (path && !path[effect->argument]) {
			uint64_t used = role_file(images, in, effect->input_bytes, (const char *)path,
				out, effect->output_cap, held);
			if (used) {
				effect->code = 0;
				effect->output_bytes = used;
			}
		}
	} else if (in && out) {
		struct hia_startup_mapping scratch = {0};
		// The typed 16 KiB manifest and its <=1 MiB arena fit the child's
		// declared parser-work capacity; this allocates no policy state.
		size_t scratch_bytes = effect->phase == 8 ? (1 << 20) + 32776 : (1 << 20);
		hia_image child = effect->phase == 8 ? images->manifest_error : images->manifest;
		if (!guarded_mapping(scratch_bytes, &scratch)) {
			uint64_t code = child(in, effect->input_bytes, out,
				effect->output_cap, scratch.bytes, scratch.capacity);
			effect->code = code;
			if (code <= effect->output_cap)
				effect->output_bytes = code;
			runtime_controller_startup_unmap(&scratch);
		}
	}
	effect->magic = startup_ack;
}

// Only a successful HIA publication transfers the mapping out of this call.
// An optional trace records machine effects without supplying any results.
uint32_t runtime_controller_startup_native(const struct hia_startup_images *images,
	const void *input, uint64_t bytes, void *result, uint64_t capacity, void **cell,
	struct hia_startup_mapping *published, struct hia_startup_trace *trace, uint64_t trace_capacity,
	uint64_t *trace_used)
{
	struct hia_startup_mapping work = {0};
	struct hia_fd_custody held = {0};
	uint64_t code = hia_invalid, steps = 0;
	uint64_t growth[10];
	int handed_off = 0;
	if (!published || !trace_used)
		return hia_invalid;
	*published = (struct hia_startup_mapping){0};
	*trace_used = 0;
	if (!images || !images->startup || !images->role || !images->manifest ||
	    !images->sha256 || !images->manifest_error || !cell || !input || !result || capacity < 80 ||
	    initial_workspace(images->startup, input, bytes, growth, sizeof(growth), &work))
		return hia_invalid;
	for (;;) {
		code = images->startup(input, bytes, result, capacity, work.bytes, work.capacity);
		if (code != hia_call)
			break;
		struct hia_startup_effect *effect = (void *)window(&work, 256, sizeof(*effect));
		if (!effect || effect->magic != startup_effect || effect->sequence != steps + 1)
			break;
		if ((effect->phase >= 3 && effect->phase <= 5) || effect->phase == 8) {
			call_child(images, &work, effect, &held);
		} else {
			if (runtime_controller_startup_effect(work.bytes, work.capacity, cell,
			    getenv, realpath, __errno_location))
				break;
			if (effect->phase == 6)
				forget(&held, (int)effect->auxiliary);
			if (effect->phase == 7 && effect->code == 0) {
				handed_off = 1;
				*published = work;
			}
		}
		if (trace && steps < trace_capacity)
			trace[steps] = (struct hia_startup_trace){
				effect->phase, effect->ordinal, effect->code, effect->output_bytes};
		steps++;
	}
	*trace_used = steps;
	uint64_t header[2];
	memcpy(header, result, sizeof(header));
	if (!handed_off) {
		close_remaining(&held);
		runtime_controller_startup_unmap(&work);
	}
	if (code == hia_short && !handed_off)
		return hia_short;
	if (code < 80 || code > capacity || header[0] != startup_result ||
	    (header[1] == 0) != handed_off || (handed_off && code != 80))
		return hia_invalid;
	return (uint32_t)code;
}
