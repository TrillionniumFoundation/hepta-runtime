// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Bounded steady-state loop for the two known text_result_constructor objects.
#include <stdint.h>
#include <time.h>

typedef uint64_t U;
extern U f0(const void*,U,void*,U,void*,U);

static U now_ns(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC_RAW,&t)) return 0;
    return (U)t.tv_sec*1000000000+t.tv_nsec;
}

U sample(const void* s,U n,void* d,U cap,void* w,U size,U count,U expected) {
    if(!count || count>65536) return 0;
    U sum=0;
    U start=now_ns();
    for(U i=0;i<count;++i) sum+=f0(s,n,d,cap,w,size);
    U end=now_ns();
    if(!start || end<=start || sum!=expected*count) return 0;
    return end-start;
}
