// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_CORE_NATIVE_THREADS_H
#define HIA_POOL_CORE_NATIVE_THREADS_H
#include "pool_profile_native_support.h"
#include <stdatomic.h>
#include <stdbool.h>
#include <limits.h>

/* Mechanical Linux x86-64 transport. All thread entry points and callbacks
 * must be freestanding: raw clone deliberately creates no libc/TLS context.
 * Joining waits for the kernel's CHILD_CLEARTID before releasing its stack.
 * No asynchronous pthread cancellation or foreign-language unwind is admitted.
 */
typedef struct { _Atomic uint32_t value; } pthread_mutex_t;
typedef struct { _Atomic uint32_t sequence; } pthread_cond_t;
typedef struct { int clock; } pthread_condattr_t;
typedef struct { struct pool_map stack; _Atomic int tid; } pthread_t;
struct timespec { int64_t tv_sec, tv_nsec; };
typedef int64_t time_t;
typedef int64_t ssize_t;
#define EINVAL 22
#define ENOMEM 12
#define EOVERFLOW 75
#define EPROTO 71
#define EBUSY 16
#define ENOENT 2
#define ESHUTDOWN 108
#define CLOCK_MONOTONIC 1
#define EFD_CLOEXEC 524288
#define EFD_NONBLOCK 2048
#define PROT_READ 1
#define _SC_PAGESIZE 30

extern __attribute__((visibility("hidden"))) long pool_core_raw_clone(
    void *stack_top, void *(*entry)(void *), void *argument, _Atomic int *tid);

static void *pn_malloc(uint64_t size) {
    if (size > UINT64_MAX - 47) return NULL;
    uint64_t aligned = (size + 15) & ~UINT64_C(15);
    struct pool_map map = {0};
    if (pc_map_grow(&map, aligned + 32, UINT64_C(0x7fffffffffffffff))) return NULL;
    pc_copy(map.data, &map, sizeof(map));
    return map.data + 32;
}
static void pn_free(void *p) {
    if (p == NULL) return;
    struct pool_map map;
    pc_copy(&map, (unsigned char *)p - 32, sizeof(map));
    pc_map_drop(&map);
}
static void *pn_calloc(uint64_t count, uint64_t size) {
    if (count != 0 && size > UINT64_MAX / count) return NULL;
    return pn_malloc(count * size); /* anonymous mappings are initially zero */
}
static void *pn_memcpy(void *d, const void *s, uint64_t n) { pc_copy(d,s,n); return d; }
static void *pn_memset(void *d, int value, uint64_t n) {
    unsigned char *p=d; for (uint64_t i=0;i<n;++i) p[i]=(unsigned char)value; return d;
}
#define malloc pn_malloc
#define calloc pn_calloc
#define free pn_free
#define memcpy pn_memcpy
#define memset pn_memset

static int pthread_mutex_init(pthread_mutex_t *m, const void *a) {
    (void)a; atomic_init(&m->value,0); return 0;
}
static __attribute__((noipa)) int pthread_mutex_lock(pthread_mutex_t *m) {
    for (;;) {
        uint32_t expected=0;
        if (atomic_compare_exchange_weak_explicit(&m->value,&expected,1,memory_order_acquire,memory_order_relaxed)) return 0;
        (void)pc_syscall(202,(long)&m->value,128,1,0,0,0);
    }
}
static __attribute__((noipa)) int pthread_mutex_unlock(pthread_mutex_t *m) {
    atomic_store_explicit(&m->value,0,memory_order_release);
    (void)pc_syscall(202,(long)&m->value,129,1,0,0,0); return 0;
}
static int pthread_mutex_destroy(pthread_mutex_t *m) { return atomic_load_explicit(&m->value,memory_order_acquire)?EBUSY:0; }
static int pthread_condattr_init(pthread_condattr_t *a) { a->clock=CLOCK_MONOTONIC;return 0; }
static int pthread_condattr_setclock(pthread_condattr_t *a,int clock) {if(clock!=CLOCK_MONOTONIC)return EINVAL;a->clock=clock;return 0;}
static int pthread_condattr_destroy(pthread_condattr_t *a) {(void)a;return 0;}
static int pthread_cond_init(pthread_cond_t *c,const pthread_condattr_t *a) {(void)a;atomic_init(&c->sequence,0);return 0;}
static int pthread_cond_destroy(pthread_cond_t *c) {(void)c;return 0;}
static int pthread_cond_broadcast(pthread_cond_t *c) {
    atomic_fetch_add_explicit(&c->sequence,1,memory_order_release);
    (void)pc_syscall(202,(long)&c->sequence,129,INT_MAX,0,0,0);return 0;
}
static int pthread_cond_signal(pthread_cond_t *c) {
    atomic_fetch_add_explicit(&c->sequence,1,memory_order_release);
    (void)pc_syscall(202,(long)&c->sequence,129,1,0,0,0);return 0;
}
/* Opaque synchronization boundary prevents whole-TU IPA from retaining a
 * protected predicate across the unlock/wait/relock sequence. */
static __attribute__((noipa)) int pthread_cond_timedwait(pthread_cond_t *c,pthread_mutex_t *m,const struct timespec *until) {
    uint32_t before=atomic_load_explicit(&c->sequence,memory_order_acquire);
    (void)pthread_mutex_unlock(m);
    long rc;
    do {rc=pc_syscall(202,(long)&c->sequence,137,before,(long)until,0,UINT32_MAX);} while(rc==-4);
    (void)pthread_mutex_lock(m);
    return rc==-110?110:0;
}
static __attribute__((noipa)) int pthread_cond_wait(pthread_cond_t *c,pthread_mutex_t *m) {
    return pthread_cond_timedwait(c,m,NULL);
}
static int pthread_create(pthread_t *thread,const void *attr,void *(*entry)(void *),void *argument) {
    if(attr!=NULL)return EINVAL;
    pc_zero(thread,sizeof(*thread));
    long rc=pc_map_grow(&thread->stack,UINT64_C(8388608),UINT64_C(8388608));
    if(rc)return (int)-rc;
    rc=pool_core_raw_clone(thread->stack.data+thread->stack.capacity,entry,argument,&thread->tid);
    if(rc<0){pc_map_drop(&thread->stack);return (int)-rc;}
    return 0;
}
static int pn_thread_join(pthread_t *thread,void **result) {
    for(;;){int tid=atomic_load_explicit(&thread->tid,memory_order_acquire);if(tid==0)break;
        (void)pc_syscall(202,(long)&thread->tid,0,tid,0,0,0);}
    if(result!=NULL)*result=NULL;
    pc_map_drop(&thread->stack);return 0;
}
/* These scopes retain the original cleanup bodies but no foreign unwind may
 * cross the raw entry ABI. Native explicit fault controls return a child-error
 * status through the actual HIA completion; they are not a pthread-exit claim. */
#define pthread_cleanup_push(fn,arg) do { void (*pn_cleanup_fn)(void *)=(fn); void *pn_cleanup_arg=(arg);
#define pthread_cleanup_pop(run) if(run)pn_cleanup_fn(pn_cleanup_arg); } while(0)
static int eventfd(unsigned value,int flags) {return (int)pc_syscall(290,value,flags,0,0,0,0);}
static int close(int fd) {return (int)pc_syscall(3,fd,0,0,0,0,0);}
static ssize_t write(int fd,const void *p,uint64_t n) {return pc_syscall(1,fd,(long)p,(long)n,0,0,0);}
#endif
