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

#define RUN(method,fn) \
    extern word fn(word,word); \
    __attribute__((noinline,aligned(64))) static word loop_##method##_##fn(word x, word n) { \
        for (word i=0;i<n;i++) x=fn(x,ys[i]); \
        return x; \
    }
#define CASE(label, rate, bias, amount) RUN(h,label) RUN(c,cpp_##label) RUN(r,rs_##label) RUN(p,old_##label)
#include "cases.h"
#undef CASE
#undef RUN

struct entry { const char *name; word mul,add,step; loop run[4],call[4]; };
#define CASE(label, rate, bias, amount) { #label, rate, bias, amount, \
    {loop_h_##label,loop_c_cpp_##label,loop_r_rs_##label,loop_p_old_##label}, \
    {label,cpp_##label,rs_##label,old_##label} },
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
    if (argc!=3 || sizeof(table)/sizeof(table[0])!=16) return 2;
    word seed=(word)strtoul(argv[1],NULL,10);
    word y=seed;
    for (word i=0;i<COUNT;i++) ys[i]=(y=next_word(y));
    const word edge[]={0,1,2,3,31,0x7fffffff,0x80000000,0x80000001,0xfffffffe,0xffffffff};
    for (word j=0;j<16;j++) {
        const struct entry *item=table+((j+(seed&15u))%16);
        word expect=seed,warm=seed;
        for (word i=0;i<COUNT;i++) {
            expect=reference(item,expect,ys[i]);
            if (i+1==WARM) warm=expect;
        }
        const int perms[24][4]={{0,1,2,3},{0,1,3,2},{0,2,1,3},{0,2,3,1},{0,3,1,2},{0,3,2,1},{1,0,2,3},{1,0,3,2},{1,2,0,3},{1,2,3,0},{1,3,0,2},{1,3,2,0},{2,0,1,3},{2,0,3,1},{2,1,0,3},{2,1,3,0},{2,3,0,1},{2,3,1,0},{3,0,1,2},{3,0,2,1},{3,1,0,2},{3,1,2,0},{3,2,0,1},{3,2,1,0}};
        word which=((word)strtoul(argv[2],NULL,10)+(word)(item-table))%24u;
        uint64_t delta[4];
        for (word r=0;r<4;r++) {
            int k=perms[which][r];
            word x=seed;
            for (word a=0;a<10;a++) for(word b=0;b<10;b++) {
                if (item->call[k](edge[a],edge[b])!=reference(item,edge[a],edge[b])) return 3;
            }
            for (word i=0;i<4096;i++) {
                if (item->call[k](x,ys[i])!=reference(item,x,ys[i])) return 4;
                x=next_word(x^0x9e3779b9u);
            }
            if (item->run[k](seed,WARM)!=warm) return 5;
            uint64_t t=clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
            word result=item->run[k](seed,COUNT);
            delta[k]=clock_gettime_nsec_np(CLOCK_UPTIME_RAW)-t;
            if (!delta[k] || result!=expect) return 6;
        }
        printf("%s %" PRIu32 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu32 "\n",
               item->name,which,delta[0],delta[1],delta[2],delta[3],expect);
    }
    return 0;
}
