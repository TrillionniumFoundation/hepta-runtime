/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

typedef uint32_t word;
typedef word (*loop)(word, word);
enum { COUNT = 262144, WARM = 8192 };
static word ys[COUNT];

static word next_word(word x) {
    x ^= x << 13;
    x ^= x >> 17;
    return x ^ (x << 5);
}

#define CASE(label, rate, bias, amount) \
    extern word label(word,word); \
    __attribute__((noinline)) static word loop_##label(word x, word n) { \
        for (word i=0;i<n;i++) x=label(x,ys[i]); \
        return x; \
    }
#include "cases.h"
#undef CASE

struct entry { const char *name; word mul,add,step; loop run,call; };
#define CASE(label, rate, bias, amount) { #label, rate, bias, amount, loop_##label, label },
static const struct entry table[] = {
#include "cases.h"
};
#undef CASE

static word reference(const struct entry *item,word x,word y) {
    if (item->step) {
        word v=x+item->step;
        return y & 1u ? v : v+v;
    }
    return (x*item->mul+item->add)+(y*item->mul+item->add);
}

int main(int argc,char **argv) {
    if (argc!=2 || sizeof(table)/sizeof(table[0])!=16) return 2;
    word seed=(word)strtoul(argv[1],NULL,10);
    word y=seed;
    for (word i=0;i<COUNT;i++) ys[i]=(y=next_word(y));
    const word edge[]={0,1,2,3,31,0x7fffffff,0x80000000,0x80000001,0xfffffffe,0xffffffff};
    for (word j=0;j<16;j++) {
        const struct entry *item=table+((j+(seed&15u))%16);
        word x=seed;
        for (word a=0;a<10;a++) for(word b=0;b<10;b++) {
            if (item->call(edge[a],edge[b])!=reference(item,edge[a],edge[b])) return 3;
        }
        for (word i=0;i<4096;i++) {
            if (item->call(x,ys[i])!=reference(item,x,ys[i])) return 4;
            x=next_word(x^0x9e3779b9u);
        }
        word expect=seed,warm=seed;
        for (word i=0;i<COUNT;i++) {
            expect=reference(item,expect,ys[i]);
            if (i+1==WARM) warm=expect;
        }
        if (item->run(seed,WARM)!=warm) return 5;
        uint64_t t=clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        word result=item->run(seed,COUNT);
        uint64_t dt=clock_gettime_nsec_np(CLOCK_UPTIME_RAW)-t;
        if (!dt || result!=expect) return 6;
        printf("%s %" PRIu64 " %" PRIu32 "\n",item->name,dt,result);
    }
    return 0;
}
