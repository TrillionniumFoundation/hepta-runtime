// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include "kernel.hpp"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <numeric>
#include <random>
#include <vector>
#include <type_traits>
#define ZERO(name) extern "C" Zero name; extern "C" Runner batch_##name;
#define SINGLE(name) extern "C" One name; extern "C" Runner batch_##name,chain_##name;
#define DOUBLE(name) extern "C" Two name; extern "C" Runner batch_##name,chain_##name;
#include "functions.inc"
extern "C" Dynamic<Zero> indirect_batch0;
extern "C" Dynamic<One> indirect_batch1,indirect_chain1;
extern "C" Dynamic<Two> indirect_batch2,indirect_chain2;

static void check(bool ok) {
    if(!ok) std::abort();
}

static W nanos(clockid_t id) {
    timespec t;
    check(clock_gettime(id,&t)==0);
    return W(t.tv_sec)*1000000000+t.tv_nsec;
}

static U oracle(U index,U x,U y) {
    switch(index) {
    case 0: case 3: return U((W(x)+253)&255);
    case 1: case 4: return U(W(x)+2);
    case 2: return U(W(x)+4294967293u);
    case 5: return U((W(x)+2)&255);
    case 6: return 254;
    case 7: return 255;
    case 8: return U((W(x)+1)&255);
    case 9: return U((W(x)+1)*(2-(y&1)));
    case 10: return U(W(x)*3+W(y)*3+10);
    default: std::abort();
    }
}

template<class F> static U checked(F* f,U x,U y) {
    if constexpr(std::is_same_v<F,Zero>) return f();
    else if constexpr(std::is_same_v<F,One>) return f(x);
    else return f(x,y);
}

template<class F> static W run(const Item<F>& fn,const Input* data,U cycles,bool chain,bool indirect) {
    if(!indirect) return (chain?fn.chain:fn.batch)(data,cycles);
    if constexpr(std::is_same_v<F,Zero>) return indirect_batch0(data,cycles,fn.body);
    else if constexpr(std::is_same_v<F,One>)
        return (chain?indirect_chain1:indirect_batch1)(data,cycles,fn.body);
    else return (chain?indirect_chain2:indirect_batch2)(data,cycles,fn.body);
}

template<class F,std::size_t M> static void group(U index,const Item<F> (&fns)[M],
                                                  U rate,U seed,U rounds) {
    std::array<Input,N> data;
    std::mt19937 rng(seed);
    const U edge[]={0,1,2,3,4,127,128,253,254,255,256,257,0x7fffffff,0x80000000,0xfffffffe,~0u};
    for (auto& fn:fns) {
        for(auto a:edge) for(auto b:edge) check(checked(fn.body,a,b)==oracle(index,a,b));
        for(U i=0;i<256;++i) check(checked(fn.body,i,0)==oracle(index,i,0));
    }
    U odd=0;
    W identity=0;
    for (auto& row:data) {
        row.x=rng();
        row.y=rng();
        if (rate) {
            row.y=(row.y&~1u)|(rng()%100<rate);
            odd+=row.y&1;
        }
        identity=identity*521+row.x;
        identity=identity*521+row.y;
    }
    const U modes=std::is_same_v<F,Zero>?1:2;
    std::array<W,2> expected{};
    for (U chain=0;chain<modes;++chain) {
        U last=INIT;
        for(const auto& row:data) {
            U x=chain?(row.x^last):row.x;
            last=oracle(index,x,row.y);
            for (auto& fn:fns) check(checked(fn.body,x,row.y)==last);
            expected[chain]+=last;
        }
    }
    std::printf("case %u %u %u %u %llu %llu %llu\n",index,rate,seed,odd,
                (unsigned long long)identity,(unsigned long long)expected[0],(unsigned long long)expected[1]);
    struct Job { U chain,indirect,index; };
    std::vector<Job> order;
    U cycles[2][2][M]{};
    // All methods in a group receive exactly the same number of calls.
    for(U chain=0;chain<modes;++chain) {
        for(U indirect=0;indirect<2;++indirect) {
            for(U k=0;k<M;++k) order.push_back({chain,indirect,k});
        }
    }
    for(U r=0;r<=rounds;++r) {
        std::shuffle(order.begin(),order.end(),rng);
        std::printf("row %u",r);
        for (auto [chain,indirect,k]:order) {
            U& n=cycles[chain][indirect][k];
            if(!r) n=32;
            W wall=nanos(CLOCK_MONOTONIC_RAW);
            W cpu=nanos(CLOCK_THREAD_CPUTIME_ID);
            W sum=run(fns[k],data.data(),n,chain,indirect);
            cpu=nanos(CLOCK_THREAD_CPUTIME_ID)-cpu;
            wall=nanos(CLOCK_MONOTONIC_RAW)-wall;
            check(sum==expected[chain]*n && wall && cpu);
            std::printf(" %u:%u:%u:%u:%llu:%llu",chain,indirect,k,n,
                        (unsigned long long)wall,(unsigned long long)cpu);
        }
        std::puts("");
    }
}

int main() {
    U seed,rounds;
    check(std::scanf("%u%u",&seed,&rounds)==2 && (rounds==0 || rounds==21));
    std::mt19937 g(seed);
#include "groups.inc"
    return 0;
}
