// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Mechanical child dispatch for one owned native observation preparation.
// HIA decides admission order, role selection and complete envelope bytes.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef uint64_t (*hia_image)(const void *, uint64_t, void *, uint64_t, void *, uint64_t);
struct hia_release_images { hia_image project, capture, sha256, error; };
struct hia_release_cache;
struct hia_release_view { const void *bytes; uint64_t count, epoch, role; };
struct hia_release_trace { uint64_t sequence, action, code, extra; };
struct hia_prepare_images {
	hia_image prepare, admission, wire;
	struct hia_release_images release;
};
struct hia_prepare_trace { uint64_t sequence, child, code, file_effects; };
struct hia_prepare_mapping { void *start; size_t mapped; unsigned char *bytes; size_t capacity; };

extern uint32_t runtime_controller_release_native(const struct hia_release_images *,
	struct hia_release_cache *, uint64_t, uint64_t, const void *, void *, uint64_t,
	struct hia_release_view *, struct hia_release_trace *, uint64_t, uint64_t *);

static const uint64_t call_code = 0xfffffff0, grow_code = 0xffffffd0;
static const uint64_t short_code = 0xfffffffe, invalid_code = 0xffffffff;
static const uint64_t grow_tag = 0x3230305357524748;    // HGRWS002
static const uint64_t effect_tag = 0x31303058504e4a50;  // PJNPX001
static const uint64_t ack_tag = 0x31303041504e4a50;     // PJNPA001
static const uint64_t result_tag = 0x31303052504e4a50;  // PJNPR001
static const uint64_t release_tag = 0x31303051434e4a50; // PJNCQ001

static uint64_t word(const void *data, size_t at)
{
	uint64_t value;
	memcpy(&value, (const unsigned char *)data + at, sizeof(value));
	return value;
}
static unsigned char *window(struct hia_prepare_mapping *work, uint64_t at, uint64_t count)
{
	if (at > work->capacity || count > work->capacity - at)
		return NULL;
	return work->bytes + at;
}
static int allocate(uint64_t requested, struct hia_prepare_mapping *map)
{
	long native_page = sysconf(_SC_PAGESIZE);
	if (native_page <= 0 || requested == 0 || requested > SIZE_MAX)
		return -1;
	size_t page = (size_t)native_page, size = (size_t)requested;
	if (size > SIZE_MAX - 3 * page)
		return -1;
	size_t usable = (size + page - 1) / page * page, total = usable + 2 * page;
	unsigned char *start = mmap(NULL, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (start == MAP_FAILED)
		return -1;
	if (mprotect(start + page, usable, PROT_READ | PROT_WRITE)) {
		munmap(start, total);
		return -1;
	}
	*map = (struct hia_prepare_mapping){start, total, start + page, size};
	return 0;
}

// The enclosing transport retains its original absolute deadline throughout
// this call and subsequent I/O. This carrier neither creates nor resets it.
// The successful image view borrows the installed cache, never a pathname.
uint32_t runtime_observation_prepare_native(const struct hia_prepare_images *images,
	struct hia_release_cache *cache, const void *input, uint64_t bytes,
	void *result, uint64_t capacity, struct hia_release_view *image,
	struct hia_prepare_trace *trace, uint64_t trace_capacity, uint64_t *trace_used)
{
	struct hia_prepare_mapping work = {0};
	struct hia_release_view loans[8] = {0};
	unsigned char output[131072];
	uint64_t small = 0, steps = 0;
	if (!images || !images->prepare || !images->admission || !images->wire ||
	    !cache || !input || !result || !image || !trace_used)
		return invalid_code;
	*image = (struct hia_release_view){0};
	*trace_used = 0;
	uint64_t local_capacity = capacity < sizeof(output) ? capacity : sizeof(output);
	uint64_t code = images->prepare(input, bytes, output, local_capacity, &small, sizeof(small));
	if (code != grow_code)
		return code == short_code ? short_code : invalid_code;
	if (local_capacity < 32 || word(output, 0) != grow_tag || word(output, 8) != 1 ||
	    word(output, 24) || word(output, 16) <= sizeof(small) || allocate(word(output, 16), &work))
		return invalid_code;
	for (;;) {
		code = images->prepare(input, bytes, output, local_capacity, work.bytes, work.capacity);
		if (code != call_code)
			break;
		uint64_t *frame = (void *)window(&work, 256, 96);
		if (!frame || frame[0] != effect_tag || frame[1] != steps + 1 ||
		    frame[7] || frame[8] || frame[9] || frame[10] || frame[11]) {
			code = invalid_code;
			break;
		}
		unsigned char *in = window(&work, frame[3], frame[4]);
		unsigned char *out = window(&work, frame[5], frame[6]);
		if (!in || !out) {
			code = invalid_code;
			break;
		}
		uint64_t child = frame[2], effects = 0, used = 0, scratch[16] = {0};
		struct hia_release_view view = {0};
		if (child == 1 || child == 3) {
			hia_image target = child == 1 ? images->admission : images->wire;
			used = target(in, frame[4], out, frame[6], scratch, sizeof(scratch));
		} else if (child == 2 && frame[4] == 88 && word(in, 0) == release_tag) {
			used = runtime_controller_release_native(&images->release, cache,
				word(in, 8), word(in, 16), in + 24, out, frame[6],
				&view, NULL, 0, &effects);
			if (view.bytes) {
				if (view.role >= 8) {
					code = invalid_code;
					break;
				}
				loans[view.role] = view;
			}
		} else {
			code = invalid_code;
			break;
		}
		frame[8] = used;
		frame[9] = used <= frame[6] ? used : 0;
		frame[10] = view.count;
		frame[11] = view.epoch;
		frame[0] = ack_tag;
		if (trace && steps < trace_capacity)
			trace[steps] = (struct hia_prepare_trace){frame[1], child, used, effects};
		steps++;
	}
	*trace_used = steps;
	if (code <= local_capacity) {
		if (code < 64 || word(output, 0) != result_tag || word(output, 8) > 1) {
			code = invalid_code;
		} else if (word(output, 8) == 0) {
			uint64_t role = word(output, 56);
			if (role >= 8 || !loans[role].bytes || loans[role].count != word(output, 40) ||
			    loans[role].epoch != word(output, 48)) {
				code = invalid_code;
			} else {
				*image = loans[role];
			}
		}
		if (code <= local_capacity)
			memcpy(result, output, code);
	}
	munmap(work.start, work.mapped);
	return (uint32_t)code;
}
