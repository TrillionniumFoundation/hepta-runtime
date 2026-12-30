// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Freestanding AAPCS64 conformance or native SysV timing, for pinned objects only.
#if BITS == 8
using U = unsigned char;
#else
using U = unsigned int;
#endif
#if ARITY == 2
using Func = U(U,bool);
static inline bool condition(unsigned x) { return ((x*0x9e3779b1u)>>31)!=0; }
static inline U apply(Func *f,unsigned word) { return f(word,condition(word)); }
#elif ARITY == 1
using Func = U(U);
static inline U apply(Func *f,unsigned word) { return f(static_cast<U>(word)); }
#else
using Func = U();
static inline U apply(Func *f,unsigned) { return f(); }
#endif
static_assert(sizeof(U)*8==BITS);
extern "C" {
    Func folded;
#if ARITY > 0
    Func reg;
#endif
#ifndef ARM_STATIC
    Func original,flat;
#endif
}

static unsigned input(unsigned i) {
#if BITS == 32
    if (i<4) return i;
    if (i<8) return ~i+4;
    return i*0x5851f42du+12345;
#else
    return i;
#endif
}

static U expected(unsigned i) {
#if ARITY == 2
    unsigned x = input(i);
    return condition(x) ? x+1u : x+x+2u;
#else
    return static_cast<U>((ARITY ? input(i) : 0u)+DELTA);
#endif
}

#ifdef ARM_STATIC
extern "C" int check() {
    for (unsigned i=0;i<4096;++i) {
        if (apply(folded,input(i))!=expected(i)) return 10;
#if ARITY > 0
        if (apply(reg,input(i))!=expected(i)) return 11;
#endif
    }
    return 0;
}
#else
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <time.h>

using W=unsigned long long;
constexpr int N=4096, REPEAT=128, V=3+(ARITY!=0);
alignas(64) static unsigned data[N];
static Func *subjects[V]={original,flat,folded
#if ARITY > 0
    ,reg
#endif
};

__attribute__((noipa)) static W batch(Func *f,int n) {
    W sum=0;
    for (int i=0;i<n;++i) for(unsigned x:data) sum+=apply(f,x);
    return sum;
}

static W ns(clockid_t id) {
    timespec t;
    if (clock_gettime(id,&t)) std::abort();
    return W(t.tv_sec)*1000000000+t.tv_nsec;
}

int main() {
    W sum=0;
    for (int i=0;i<N;++i) {
        data[i]=input(i);
        for (auto f:subjects) if (apply(f,data[i])!=expected(i)) return 1;
        sum+=expected(i);
    }
    for (auto f:subjects) if (batch(f,8)!=sum*8) return 2;
    std::mt19937 generator(318511);
    int order[V];
    for(int i=0;i<V;++i) order[i]=i;
    for(int round=0;round<36;++round) {
        if (round%V==0) std::shuffle(order,order+V,generator);
        W cpu[V],wall[V];
        int perm=0;
        for(int i=0;i<V;++i) {
            int id=order[(i+round)%V];
            Func *f=subjects[id];
            perm=perm*10+id+1;
            if (batch(f,2)!=2*sum) return 3;
            W w=ns(CLOCK_MONOTONIC_RAW);
            W t=ns(CLOCK_THREAD_CPUTIME_ID);
            W measured=batch(f,REPEAT);
            cpu[id]=ns(CLOCK_THREAD_CPUTIME_ID)-t;
            wall[id]=ns(CLOCK_MONOTONIC_RAW)-w;
            if (measured!=sum*REPEAT) return 4;
        }
        std::printf("%d,%d,%llu",round,perm,sum);
        for(W x:cpu) std::printf(",%llu",x);
        for(W x:wall) std::printf(",%llu",x);
        std::putchar('\n');
    }
}
#endif
