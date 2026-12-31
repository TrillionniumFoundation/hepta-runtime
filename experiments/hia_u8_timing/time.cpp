// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Each wrapper is a separately inspectable direct call site. No LTO.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

using U = uint8_t;
using V = uint64_t;
constexpr size_t N = 524288;
using Kernel = void (*)(const U*, U*);
using Scalar = U (*)(U);

#define KERNEL(F, MODE, CHAIN)                                          \
    extern "C" __attribute__((noinline))                                \
    void MODE##F(const U* input, U* output) {                           \
        U last = 0;                                                     \
        for (size_t i = 0; i < N; ++i) {                                \
            last = F(CHAIN ? U(input[i] ^ last) : input[i]);            \
            output[i] = last;                                          \
        }                                                              \
    }

#define EACH(G, I) G(org##I) G(alt##I) G(cpp##I) G(rst##I)
#define DEFINE(F) extern "C" U F(U); KERNEL(F, map_, false) KERNEL(F, dep_, true)
#define MAP(F) map_##F,
#define DEP(F) dep_##F,
#define CALL(F) F,
EACH(DEFINE, 0)
EACH(DEFINE, 1)
EACH(DEFINE, 2)
constexpr Kernel loops[3][2][4] = {
    {{EACH(MAP, 0)}, {EACH(DEP, 0)}},
    {{EACH(MAP, 1)}, {EACH(DEP, 1)}},
    {{EACH(MAP, 2)}, {EACH(DEP, 2)}}
};
constexpr Scalar scalars[3][4] = {{EACH(CALL, 0)}, {EACH(CALL, 1)}, {EACH(CALL, 2)}};

alignas(64) static U input[N], copy_in[N], expected[N], padded[N+128];
static U* const out = padded + 64;

static U answer(int task, U x) {
    return task == 0 ? U(3 * x) : task == 1 ? U(x * x) : x;
}

static void need(bool check) {
    if (!check) std::abort();
}

static V tick() {
    timespec t;
    need(clock_gettime(CLOCK_MONOTONIC_RAW, &t) == 0);
    return V(t.tv_sec) * 1000000000u + t.tv_nsec;
}

static V sum_words(const U* p) {
    V sum = 0;
    for (size_t i = 0; i < N; i += 8) {
        V word;
        std::memcpy(&word, p + i, 8);
        sum += word;
    }
    return sum;
}

static void series(int phase, V state) {
    for (int group = -1; group < 8; ++group) {
        for (int order = 0; order < 6; ++order) {
            const int profile = (order + group + 1 + phase) % 6;
            const int task = profile / 2, mode = profile % 2;
            for (size_t i = 0; i < N; i += 8) {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                V sample = state * UINT64_C(2685821657736338717);
                std::memcpy(input + i, &sample, 8);
            }
            for (int i = 0; i < 256; ++i) input[i] = U(i);
            std::memcpy(copy_in, input, N);
            U last = 0;
            for (size_t i = 0; i < N; ++i) {
                last = answer(task, mode ? U(input[i] ^ last) : input[i]);
                expected[i] = last;
            }
            if (group >= 0) std::printf("%d,%d,%d,%d,%016llx,%016llx",
                                        phase, group, task, mode, sum_words(input), sum_words(expected));
            const int base[4] = {0, 1, 3, 2};
            for (int row = 0; row < (group < 0 ? 1 : 4); ++row) {
                for (int j = 0; j < 4; ++j) {
                    const int method = (base[j] + row + group + profile + phase + 4) % 4;
                    Kernel loop = loops[task][mode][method];
                    std::memset(padded, 0xa5, sizeof padded);
                    for (size_t i = 0; i < N; ++i) out[i] = U(~expected[i]);
                    auto start = tick();
                    loop(input, out);
                    auto end = tick();
                    need(end > start && std::memcmp(out, expected, N) == 0);
                    need(std::memcmp(copy_in, input, N) == 0);
                    for (int i = 0; i < 64; ++i)
                        need(padded[i] == 0xa5 && out[N+i] == 0xa5);
                    if (group >= 0) std::printf(",%d:%llu", method, end - start);
                }
            }
            if (group >= 0) std::puts("");
        }
    }
}

int main() {
    V seed[2];
    need(std::fread(seed, sizeof(V), 2, stdin) == 2 && seed[0] && seed[1] &&
         seed[0] != seed[1] && std::getc(stdin) == EOF);
    for (int task = 0; task < 3; ++task)
        for (Scalar f : scalars[task])
            for (int x = 0; x < 256; ++x)
                need(f(U(x)) == answer(task, U(x)));
    V step = UINT64_MAX;
    for (int i = 0; i < 2048; ++i) {
        V a = tick(), b = tick();
        if (b > a && b - a < step) step = b - a;
    }
    need(step > 0 && step < 10000);
    std::printf("u8.1,%zu,%016llx,%016llx,%llu\n", N, seed[0], seed[1], step);
    series(0, seed[0]);
    series(1, seed[1]);
    return 0;
}
