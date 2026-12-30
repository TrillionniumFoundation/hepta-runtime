// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <time.h>

using U = uint32_t;
using Wide = uint64_t;
using Func = U(*)(U,U,U);
constexpr unsigned N=4096, REPEAT=128, V=5;
struct Row { U a,b,c; };
alignas(64) static Row rows[N];
struct Case { const char *name; Func functions[V]; };
#define FUNCTIONS(X) X(madd) X(mask) X(affine) X(median) X(dist) X(credit) X(route) X(defer)
#define DECLARE(x) extern "C" U base_##x(U,U,U),reg_##x(U,U,U),rust_##x(U,U,U),gcc_##x(U,U,U),clang_##x(U,U,U);
FUNCTIONS(DECLARE)
#define ENTRY(x) {#x,{base_##x,reg_##x,rust_##x,gcc_##x,clang_##x}},
extern "C" U rust_blend(U,U,U),gcc_blend(U,U,U),clang_blend(U,U,U);
// Same inputs and HIA functions as route. Only the strong controls change syntax.
static const Case cases[]={ FUNCTIONS(ENTRY)
    {"blend",{base_route,reg_route,rust_blend,gcc_blend,clang_blend}}
};

static void check(bool ok) {
    if (!ok) { std::fputs("benchmark check failed\n",stderr); std::abort(); }
}

static U reference(unsigned k,U a,U b,U c) {
    // Separate scalar oracle. The narrowing conversions are modulo 2^32.
    switch (k) {
        case 0: return U(Wide(a)*b+c);
        case 1: return b^((a^b)&c);
        case 2: return U(2ull*a+3ull*b+5ull*c);
        case 3: {
            U tmp[3]={a,b,c};
            std::sort(tmp,tmp+3);
            return tmp[1];
        }
        case 4: return U(Wide(std::max(a,b))-std::min(a,b)+c);
        case 5: return (Wide(a)+b)>UINT32_MAX ? c : a+b;
        case 8:
        case 6: return a<b ? U(Wide(a^c)+(a&b)) : U((Wide(1)<<32)+b-c)^(c|a);
        default:
            if (a>=b) for(int n=8;n;--n) c=U(Wide(c)*1664525+a)^b;
            return c;
    }
}

// Neither the caller nor the code under test is inlined across the ABI.
__attribute__((noipa)) static Wide batch(Func fn,bool chain,unsigned repeat) {
    Wide sum=0;
    for (unsigned iter=0;iter<repeat;++iter) {
        if (chain) {
            U carry=rows[0].c;
            for (auto &x:rows) {
                carry=fn(x.a,x.b,carry);
                sum+=carry;
            }
        } else {
            for (auto &x:rows) sum+=fn(x.a,x.b,x.c);
        }
    }
    return sum;
}

static Wide nanos(clockid_t clock) {
    struct timespec t;
    check(clock_gettime(clock,&t)==0);
    return Wide(t.tv_sec)*1000000000+t.tv_nsec;
}

static void edges() {
    U values[]={0,1,2,3,7,31,255,65535,65536,0x7fffffff,0x80000000,0xaaaaaaaa,
                0x55555555,0xfffffffd,0xfffffffe,0xffffffff};
    for(unsigned k=0;k<9;++k)
        for(U a:values) for(U b:values) for(U c:values) {
            U out=reference(k,a,b,c);
            for(Func fn:cases[k].functions) check(fn(a,b,c)==out);
        }
}

static void fill(unsigned k,unsigned pct,U seed) {
    std::mt19937 rng(seed);
    for(unsigned i=0;i<N;++i) {
        auto &v=rows[i];
        do {
            v={U(rng()),U(rng()),U(rng())};
        } while(k>=3 && ((k==5 ? Wide(v.a)+v.b>UINT32_MAX : v.a<v.b)!=(i<N*pct/100)));
    }
    std::shuffle(rows,rows+N,rng);
}

static Wide verify(unsigned k,bool chain) {
    U carry=rows[0].c;
    Wide sum=0;
    for(Row v:rows) {
        U c=chain ? carry : v.c;
        carry=reference(k,v.a,v.b,c);
        for(Func fn:cases[k].functions) check(fn(v.a,v.b,c)==carry);
        sum+=carry;
    }
    return sum;
}

static void trial(unsigned k,unsigned pct,bool chain,unsigned split,U seed) {
    fill(k,pct,seed);
    Wide expected=verify(k,chain);
    for(Func fn:cases[k].functions) check(batch(fn,chain,8)==8*expected);
    std::mt19937 rng(seed^0x7197f15u);
    int order[V]={0,1,2,3,4};
    unsigned rounds=split==0 ? 10 : 30;
    for(unsigned r=0;r<rounds;++r) {
        // Each implementation occupies each position exactly once per block.
        if (r%V==0) std::shuffle(order,order+V,rng);
        Wide cpu[V],wall[V];
        int sequence=0;
        for(unsigned i=0;i<V;++i) {
            unsigned id=order[(i+r)%V];
            Func fn=cases[k].functions[id];
            sequence=sequence*10+int(id+1);
            check(batch(fn,chain,2)==2*expected);
            Wide w=nanos(CLOCK_MONOTONIC_RAW);
            Wide t=nanos(CLOCK_THREAD_CPUTIME_ID);
            Wide sum=batch(fn,chain,REPEAT);
            cpu[id]=nanos(CLOCK_THREAD_CPUTIME_ID)-t;
            wall[id]=nanos(CLOCK_MONOTONIC_RAW)-w;
            check(sum==REPEAT*expected);
        }
        std::printf("%s,%u,%u,%u,%u,%d,%llu",cases[k].name,pct,unsigned(chain),split,r,sequence,
                    (unsigned long long)expected);
        for(Wide x:cpu) std::printf(",%llu",(unsigned long long)x);
        for(Wide x:wall) std::printf(",%llu",(unsigned long long)x);
        std::putchar('\n');
    }
}

int main(int argc,char **argv) {
    check(argc==2 && argv[1][1]=='\0' && (argv[1][0]=='0'||argv[1][0]=='1'));
    const unsigned split=unsigned(argv[1][0]-'0');
    edges();
    std::puts("task,pct,chain,split,round,order,sum,base,reg,rust,gcc,clang,w_base,w_reg,w_rust,w_gcc,w_clang");
    {
#ifdef SECOND_CORPUS
        U seed=split==0 ? 0x4a79c86du : 0x781f23b9u;
#else
        U seed=split==0 ? 0xd92af389u : 0x296165a3u;
#endif
        for(unsigned k=0;k<9;++k) for(unsigned pct:{0u,50u,100u}) {
            if(k<3 && pct!=50) continue;
            for(bool chain:{false,true}) trial(k,pct,chain,split,seed+101*(k==8?6:k)+pct);
        }
    }
}
