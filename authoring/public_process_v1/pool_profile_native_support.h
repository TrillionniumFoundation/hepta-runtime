// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_PROFILE_NATIVE_SUPPORT_H
#define HIA_POOL_PROFILE_NATIVE_SUPPORT_H
#include <stdint.h>
#include <stddef.h>

/* Linux x86-64 transport only. No libc, TLS, writable static data or process
 * singleton is introduced. Startup lends the one existing metadata anchor. */
typedef uint64_t (*pool_image)(const void *, uint64_t, void *, uint64_t, void *, uint64_t);
struct hia_runtime_statx_native_anchor;
extern __attribute__((visibility("hidden"))) int hia_runtime_statx_native_validate(struct hia_runtime_statx_native_anchor *);
/* Observe the full return register, including a malformed upper half. */
extern __attribute__((visibility("hidden"))) uint64_t runtime_statx_metadata_native(pool_image,
    struct hia_runtime_statx_native_anchor *, uint64_t, int,
    const void *, uint64_t, void *, uint64_t);

struct pool_map { unsigned char *base, *data; uint64_t mapped, capacity; };
struct pool_native_result {
    unsigned char *bytes;
    uint64_t extent;
    uint64_t effects, reads, bytes_read, sha_calls, current_calls, live_handles_at_terminal;
    struct pool_map allocation;
    uint64_t self, magic;
};

#define POOL_INVALID UINT64_C(0xffffffff)
#define POOL_GROW UINT64_C(0xffffffd0)
#define POOL_CALL UINT64_C(0xfffffff0)
#define POOL_ERROR_MIN (UINT64_MAX - UINT64_C(4094))

static inline long pc_syscall(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long result;
    __asm__ volatile("syscall" : "=a"(result)
        : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return result;
}
static void pc_copy(void *destination, const void *source, uint64_t n) {
    unsigned char *d = destination;
    const unsigned char *s = source;
    for (uint64_t i = 0; i < n; ++i) d[i] = s[i];
}
static void pc_zero(void *destination, uint64_t n) {
    unsigned char *d = destination;
    for (uint64_t i = 0; i < n; ++i) d[i] = 0;
}
static int pc_equal(const void *left, const void *right, uint64_t n) {
    const unsigned char *a = left, *b = right;
    for (uint64_t i = 0; i < n; ++i) if (a[i] != b[i]) return 0;
    return 1;
}
static uint64_t pc_word(const void *raw) {
    uint64_t result;
    __builtin_memcpy(&result, raw, 8);
    return result;
}
static void pc_put(void *raw, uint64_t value) { __builtin_memcpy(raw, &value, 8); }
static int pc_span(uint64_t capacity, uint64_t at, uint64_t n) {
    return at <= capacity && n <= capacity - at;
}
static int pc_cstring(const void *raw, uint64_t n) {
    const unsigned char *s = raw;
    if (n == 0 || s[n - 1] != 0) return 0;
    for (uint64_t i = 0; i + 1 < n; ++i) if (s[i] == 0) return 0;
    return 1;
}
static void pc_map_drop(struct pool_map *m) {
    if (m->base != NULL) (void)pc_syscall(11, (long)m->base, (long)m->mapped, 0, 0, 0, 0);
    pc_zero(m, sizeof(*m));
}
static long pc_map_grow(struct pool_map *m, uint64_t need, uint64_t maximum) {
    if (need <= m->capacity || need > maximum || need > UINT64_MAX - 12287) return -22;
    uint64_t usable = (need + 4095) & ~UINT64_C(4095);
    uint64_t mapped = usable + 8192;
    long p = pc_syscall(9, 0, (long)mapped, 0, 0x22, -1, 0);
    if ((uint64_t)p >= POOL_ERROR_MIN) return p;
    unsigned char *base = (void *)p;
    long rc = pc_syscall(10, p + 4096, (long)usable, 3, 0, 0, 0);
    if (rc != 0) {
        (void)pc_syscall(11, p, (long)mapped, 0, 0, 0, 0);
        return rc;
    }
    unsigned char *data = base + 4096 + usable - need;
    if (m->data != NULL) pc_copy(data, m->data, m->capacity);
    pc_map_drop(m);
    *m = (struct pool_map){base, data, mapped, need};
    return 0;
}
static long pc_map_readonly(const struct pool_map *m) {
    return pc_syscall(10, (long)m->base + 4096, (long)m->mapped - 8192, 1, 0, 0, 0);
}
static long pc_clock(uint64_t *low, uint64_t *high) {
    int64_t ts[2];
    long rc = pc_syscall(228, 1, (long)ts, 0, 0, 0, 0);
    if (rc != 0) return rc;
    if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000) return -75;
    __uint128_t n = (__uint128_t)(uint64_t)ts[0] * UINT64_C(1000000000) + (uint64_t)ts[1];
    *low = (uint64_t)n;
    *high = (uint64_t)(n >> 64);
    return 0;
}
/* Complete representation invariants of statx_metadata.pseudo::output.
 * The fallback stat64 is retained as an opaque original syscall observation;
 * only statx construction promises zero GNU padding and narrowed fields. */
static int pc_metadata_frame(const uint64_t *raw, uint64_t code) {
    if (code != 224 || raw[0] != UINT64_C(0x3130524d53524a50) || raw[1] > 1 || raw[3] > 1 ||
        raw[25] || raw[26] || raw[27]) return 0;
    if (raw[1] == 1) {
        if (raw[2] == 0 || raw[2] > 4095) return 0;
        for (unsigned i = 3; i < 25; ++i) if (raw[i]) return 0;
        return 1;
    }
    if (raw[2]) return 0;
    if (raw[3] == 0) return raw[22] == 0 && raw[23] == 0 && raw[24] == 0;
    if ((raw[7] & UINT64_C(0xffff0000)) || (raw[8] >> 32) || raw[19] || raw[20] || raw[21]) return 0;
    return (raw[6] >> 32) == 0 && (raw[11] >> 32) == 0 && (raw[14] >> 32) == 0 &&
        (raw[16] >> 32) == 0 && (raw[18] >> 32) == 0 && (raw[22] >> 32) == 0 && (raw[24] >> 32) == 0;
}
static uint64_t pc_metadata_stamp(pool_image image,
    struct hia_runtime_statx_native_anchor *anchor, int fd, void *stamp) {
    uint64_t raw[28];
    pc_zero(raw, sizeof(raw));
    uint64_t code = runtime_statx_metadata_native(image, anchor, 0, fd, NULL, 0, raw, sizeof(raw));
    if (!pc_metadata_frame(raw, code)) return POOL_INVALID;
    if (raw[1] == 1) return (uint64_t)-(int64_t)raw[2];
    /* Stamp::of field representation only: the metadata HIA already chose
     * statx/fallback and produced the original GNU FileAttr. */
    uint64_t values[10] = {raw[4], raw[5], raw[7] >> 32, raw[7] & UINT64_C(0xffffffff),
        raw[6], raw[10], raw[15], raw[16], raw[17], raw[18]};
    pc_copy(stamp, values, sizeof(values));
    return 0;
}
static void pc_result_take(struct pool_native_result *out, struct pool_map *map) {
    out->bytes = map->data;
    out->allocation = *map;
    out->self = (uint64_t)(uintptr_t)out;
    out->magic = UINT64_C(0x313053524f504348); /* HCPORS01 */
    pc_zero(map, sizeof(*map));
}
static uint64_t pc_result_free(struct pool_native_result *out) {
    if (out == NULL) return POOL_INVALID;
    if (out->self == 0 && out->magic == 0 && out->bytes == NULL && out->allocation.base == NULL) return 0;
    struct pool_map *m = &out->allocation;
    if (out->self != (uint64_t)(uintptr_t)out || out->magic != UINT64_C(0x313053524f504348) ||
        m->base == NULL || (uintptr_t)m->base % 4096 != 0 || m->mapped < 12288 ||
        m->mapped % 4096 != 0 || (uintptr_t)m->base > UINTPTR_MAX - m->mapped ||
        m->capacity > m->mapped - 8192 ||
        m->data != m->base + m->mapped - 4096 - m->capacity || out->bytes != m->data ||
        out->extent > m->capacity) return POOL_INVALID;
    pc_map_drop(m);
    pc_zero(out, sizeof(*out));
    return 0;
}
#endif
