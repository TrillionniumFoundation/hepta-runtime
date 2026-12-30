// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <time.h>
#include <type_traits>

using U=uint32_t;
using W=uint64_t;
using F1=U(U);
using F2=U(U,U);
using F3=U(U,U,U);
#define DECLARE(tag) extern "C" { F1 tag##_work; F2 tag##_bias,tag##_unmask; F3 tag##_credit,tag##_cancel,tag##_sweep,tag##_polynomial; }
DECLARE(original)
DECLARE(local)
DECLARE(flat)
DECLARE(context)
DECLARE(flatreg)
DECLARE(contextreg)

struct Input { U a,b,c; };
constexpr int N=4096, REPS=128, V=6;
alignas(64) static Input data[N];

static void need(bool ok) {
    if (!ok) std::abort();
}

template<class F>
static inline U apply(F *fn,Input x) {
    if constexpr (std::is_same_v<F,F1>) return fn(x.a);
    else if constexpr (std::is_same_v<F,F2>) return fn(x.a,x.b);
    else return fn(x.a,x.b,x.c);
}

template<class F>
__attribute__((noipa)) static W batch(F *fn,int rounds) {
    W sum=0;
    for(int i=0;i<rounds;++i) for(const auto &x:data) sum+=apply(fn,x);
    return sum;
}

static W ns(clockid_t id) {
    timespec t;
    need(clock_gettime(id,&t)==0);
    return W(t.tv_sec)*1000000000+t.tv_nsec;
}

template<class F,class Oracle>
static void measure(const char *name,F *(&fn)[V],Oracle oracle) {
    U edge[]={0,1,2,3,7,13,31,63,255,65535,65536,0x7fffffff,0x80000000,0xaaaaaaaa,0xfffffffe,0xffffffff};
    for (U a:edge) for(U b:edge) for(U c:edge)
        for(F *f:fn) need(apply(f,{a,b,c})==oracle(a,b,c));
    W sum=0;
    for(auto x:data) {
        U expected=oracle(x.a,x.b,x.c);
        for(F *f:fn) need(apply(f,x)==expected);
        sum+=expected;
    }
    for(F *f:fn) need(batch(f,8)==8*sum);
    std::mt19937 rng(924715);
    int order[V]={0,1,2,3,4,5};
    for(int r=0;r<36;++r) {
        if(r%V==0) std::shuffle(order,order+V,rng);
        W cpu[V],wall[V];
        int sequence=0;
        for(int slot=0;slot<V;++slot) {
            int id=order[(slot+r)%V];
            sequence=sequence*10+id+1;
            F *f=fn[id];
            need(batch(f,2)==2*sum);
            W w=ns(CLOCK_MONOTONIC_RAW);
            W t=ns(CLOCK_THREAD_CPUTIME_ID);
            W actual=batch(f,REPS);
            cpu[id]=ns(CLOCK_THREAD_CPUTIME_ID)-t;
            wall[id]=ns(CLOCK_MONOTONIC_RAW)-w;
            need(actual==REPS*sum);
        }
        std::printf("%s,%d,%d,%llu",name,r,sequence,(unsigned long long)sum);
        for(W value:cpu) std::printf(",%llu",(unsigned long long)value);
        for(W value:wall) std::printf(",%llu",(unsigned long long)value);
        std::putchar('\n');
    }
}

#define RUN(name,expression) do { \
    decltype(&original_##name) variants[V]={original_##name,local_##name,flat_##name,\
        context_##name,flatreg_##name,contextreg_##name}; \
    measure(#name,variants,[](U a,U b,U c)->U { (void)a;(void)b;(void)c;return expression; }); \
} while(0)

int main() {
    std::mt19937 rng(0xba519eba);
    for(auto &x:data) x={U(rng()),U(rng()),U(rng())};
    std::puts("name,round,order,sum,original,local,flat,context,flatreg,contextreg,"
              "w_original,w_local,w_flat,w_context,w_flatreg,w_contextreg");
    RUN(work,a+1);
    RUN(unmask,a+b);
    RUN(credit,a^c);
    RUN(bias,b+13);
    RUN(cancel,c);
    RUN(sweep,a|b);
    RUN(polynomial,b^c);
}
