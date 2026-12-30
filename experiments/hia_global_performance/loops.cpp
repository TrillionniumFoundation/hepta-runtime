// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// One isolated caller translation unit. Each direct call is checked after linking.
#include "kernel.hpp"
#define LOOP_ARGS const Input* data,U it
#define RUN(body) { \
    W sum=0; \
    do { \
        [[maybe_unused]] U prev=INIT; \
        for (U j=0;j<N;++j) { \
            const U value=(body); \
            prev=value; \
            sum+=value; \
        } \
    } while (--it); \
    return sum; \
}
#define ZERO(name) \
    extern "C" Zero name; \
    extern "C" W batch_##name([[maybe_unused]] LOOP_ARGS) RUN(name())
#define SINGLE(name) \
    extern "C" One name; \
    extern "C" W batch_##name(LOOP_ARGS) RUN(name(data[j].x)) \
    extern "C" W chain_##name(LOOP_ARGS) RUN(name(data[j].x^prev))
#define DOUBLE(name) \
    extern "C" Two name; \
    extern "C" W batch_##name(LOOP_ARGS) RUN(name(data[j].x,data[j].y)) \
    extern "C" W chain_##name(LOOP_ARGS) RUN(name(data[j].x^prev,data[j].y))
#include "functions.inc"
extern "C" W indirect_batch0([[maybe_unused]] LOOP_ARGS,Zero* fn) RUN(fn())
extern "C" W indirect_batch1(LOOP_ARGS,One* fn) RUN(fn(data[j].x))
extern "C" W indirect_chain1(LOOP_ARGS,One* fn) RUN(fn(data[j].x^prev))
extern "C" W indirect_batch2(LOOP_ARGS,Two* fn) RUN(fn(data[j].x,data[j].y))
extern "C" W indirect_chain2(LOOP_ARGS,Two* fn) RUN(fn(data[j].x^prev,data[j].y))
