// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
/* Test-only libc-normalized scripted IO and event callbacks. */
#include <stdint.h>
struct en_reply {uint64_t value,error,extent;};
typedef int (*io_callback)(uint64_t,uint64_t,void*,uint64_t,struct en_reply*);
typedef void (*action_callback)(uint64_t,uint64_t,uint64_t,uint64_t);
static io_callback io;
static action_callback action;
void hia_pool_entropy_test_callbacks(io_callback a,action_callback b) {io=a;action=b;}
int hia_pool_entropy_observe_io(uint64_t k,uint64_t a,void *p,uint64_t n,struct en_reply *r) {
    return io?io(k,a,p,n,r):0;
}
void hia_pool_entropy_observe_action(uint64_t k,uint64_t s,uint64_t a,uint64_t b) {
    if(action)action(k,s,a,b);
}
