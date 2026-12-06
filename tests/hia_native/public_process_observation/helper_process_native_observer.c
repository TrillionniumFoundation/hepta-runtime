/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Qualification transport only. A raw native worker cannot call Python/libffi
 * with a borrowed libc TLS block. Forward the unchanged original effect and
 * callback to one test-owned Python thread; the actual worker waits for that
 * same callback result. This file never belongs to the production text image. */
#include <stdint.h>
#include <stddef.h>
#include <stdatomic.h>

struct effect {
    uint64_t kind,sequence,arg[6],error,value[3];
    const unsigned char *work;
    uint64_t work_bytes;
};
typedef int (*observer)(void *,struct effect *);
extern uint32_t runtime_helper_observe_native(void *,observer,void *);

struct binding { observer callback;void *context;struct binding *next; };
struct ticket {
    struct ticket *next;
    observer callback;
    void *context;
    struct effect *event;
    int result;
    _Atomic unsigned int done;
};
struct view { void *ticket,*callback,*context,*event; };
static _Atomic unsigned int mutex,sequence,stopping,outstanding;
static _Atomic(struct ticket *) first,last;
static struct binding *bindings;

static long raw(long n,long a,long b,long c,long d,long e,long f){
    register long r10 __asm__("r10")=d;
    register long r8 __asm__("r8")=e;
    register long r9 __asm__("r9")=f;
    long result;
    __asm__ volatile("syscall":"=a"(result):"a"(n),"D"(a),"S"(b),"d"(c),
        "r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory","cc");
    return result;
}
static void lock(void){
    unsigned int expected=0;
    if(atomic_compare_exchange_strong_explicit(&mutex,&expected,1,memory_order_acquire,memory_order_relaxed))return;
    while(atomic_exchange_explicit(&mutex,2,memory_order_acquire)!=0)
        (void)raw(202,(long)&mutex,128,2,0,0,0);
}
static void unlock(void){
    if(atomic_exchange_explicit(&mutex,0,memory_order_release)==2)
        (void)raw(202,(long)&mutex,129,1,0,0,0);
}
static int forward(void *opaque,struct effect *event){
    struct binding *b=opaque;
    struct ticket item={.callback=b->callback,.context=b->context,.event=event};
    lock();
    struct ticket *tail=atomic_load_explicit(&last,memory_order_relaxed);
    if(tail)tail->next=&item;else atomic_store_explicit(&first,&item,memory_order_relaxed);
    atomic_store_explicit(&last,&item,memory_order_relaxed);
    atomic_fetch_add_explicit(&outstanding,1,memory_order_relaxed);
    atomic_fetch_add_explicit(&sequence,1,memory_order_release);
    unlock();
    (void)raw(202,(long)&sequence,129,1,0,0,0);
    while(!atomic_load_explicit(&item.done,memory_order_acquire))
        (void)raw(202,(long)&item.done,128,0,0,0,0);
    return item.result;
}

/* Test-only spelling used by the original Native class. The production
 * registry exports only the distinct hidden *_native capability interface. */
uint32_t runtime_helper_observe(void *registry,observer callback,void *context){
    long address=raw(9,0,4096,3,34,-1,0);
    if((unsigned long)address>=(unsigned long)-4095)return 0xfffffffcU;
    struct binding *b=(void *)address;
    b->callback=callback;b->context=context;
    uint32_t code=runtime_helper_observe_native(registry,forward,b);
    if(code){(void)raw(11,address,4096,0,0,0,0);return code;}
    lock();b->next=bindings;bindings=b;unlock();return 0;
}
uint32_t test_helper_observer_take(struct view *out){
    for(;;){
        lock();
        struct ticket *item=atomic_load_explicit(&first,memory_order_relaxed);
        if(item){
            atomic_store_explicit(&first,item->next,memory_order_relaxed);
            if(!item->next)atomic_store_explicit(&last,NULL,memory_order_relaxed);
            *out=(struct view){item,(void *)item->callback,item->context,item->event};
            unlock();return 1;
        }
        if(atomic_load_explicit(&stopping,memory_order_acquire)){unlock();return 0;}
        unsigned int before=atomic_load_explicit(&sequence,memory_order_acquire);
        unlock();(void)raw(202,(long)&sequence,128,before,0,0,0);
    }
}
uint32_t test_helper_observer_complete(void *opaque,int result){
    struct ticket *item=opaque;
    item->result=result;
    /* No item access may follow publication: its raw worker owns the stack. */
    atomic_fetch_sub_explicit(&outstanding,1,memory_order_release);
    atomic_store_explicit(&item->done,1,memory_order_release);
    (void)raw(202,(long)&item->done,129,1,0,0,0);
    return 0;
}
uint32_t test_helper_observer_stop(void){
    lock();
    if(atomic_load_explicit(&outstanding,memory_order_acquire)||atomic_load_explicit(&first,memory_order_relaxed)){
        unlock();return 0xffffffdfU;
    }
    atomic_store_explicit(&stopping,1,memory_order_release);
    atomic_fetch_add_explicit(&sequence,1,memory_order_release);
    unlock();(void)raw(202,(long)&sequence,129,1,0,0,0);return 0;
}
uint32_t test_helper_observer_release(void){
    if(!atomic_load_explicit(&stopping,memory_order_acquire)||atomic_load_explicit(&outstanding,memory_order_acquire))return 0xffffffffU;
    while(bindings){struct binding *b=bindings;bindings=b->next;(void)raw(11,(long)b,4096,0,0,0,0);}
    return 0;
}
