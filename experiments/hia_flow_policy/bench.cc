// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <random>
using U = uint32_t;
using Fn = U (*)(U,U);
extern "C" U flow_saturate(U,U);
extern "C" U hia_select(U,U);
extern "C" U cpp_sat(U,U);
extern "C" U rust_sat(U,U);

constexpr unsigned count = 10000, repeat = 100;
struct Pair { U x, y; };
std::array<Pair,count> inputs;
static uint64_t now(clockid_t clk) {
    timespec t;
    if (clock_gettime(clk,&t)) std::abort();
    return t.tv_sec*1000000000ull + t.tv_nsec;
}
__attribute__((noinline,noclone)) uint64_t run(Fn f) {
    uint64_t sum = 0;
    for (unsigned k=0; k<repeat; k++)
        for (const auto &p : inputs) sum += f(p.x,p.y);
    return sum;
}
int main() {
    const Fn f[] = {flow_saturate, hia_select, cpp_sat, rust_sat};
#ifndef SAMPLE_SEED
#define SAMPLE_SEED 89173
#endif
    std::mt19937 rand(SAMPLE_SEED);
    std::puts("percent,round,index,kind,wall_ns,cpu_ns,checksum");
    for (unsigned pc : {0,10,50,75,90,100}) {
        uint64_t expected = 0;
        for (unsigned i=0;i<count;i++) {
            U bit = (i < pc*100) ? (U(1)<<31) : 0;
            U a = (rand()>>1)|bit, b=(rand()>>1)|bit;
            inputs[i] = {a,b};
            expected += std::min<uint64_t>(uint64_t(a)+b,UINT32_MAX);
        }
        std::shuffle(inputs.begin(), inputs.end(),rand);
        for (Fn kernel : f) {
            for (const auto &p : inputs)
                if (kernel(p.x,p.y) != std::min<uint64_t>(uint64_t(p.x)+p.y,UINT32_MAX)) return 2;
            if (run(kernel)!=expected*repeat) return 3;
        }
        std::array<unsigned,4> order={0,1,2,3};
        for (unsigned r=0;r<32;r++) {
            if (r%4==0) std::shuffle(order.begin(),order.end(),rand);
            for (unsigned pos=0;pos<4;pos++) {
                unsigned k=order[(pos+r)%4];
                auto wall=now(CLOCK_MONOTONIC_RAW), cpu=now(CLOCK_THREAD_CPUTIME_ID);
                auto check=run(f[k]);
                cpu=now(CLOCK_THREAD_CPUTIME_ID)-cpu;
                wall=now(CLOCK_MONOTONIC_RAW)-wall;
                if (check!=expected*repeat) return 4;
                std::printf("%u,%u,%u,%u,%llu,%llu,%llu\n",pc,r,pos,k,
                            (unsigned long long)wall,(unsigned long long)cpu,(unsigned long long)check);
            }
        }
    }
}
