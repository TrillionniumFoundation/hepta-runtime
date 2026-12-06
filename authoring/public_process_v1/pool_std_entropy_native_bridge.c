// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
/* Mechanical Linux x86-64 carrier. HIA owns every random/backend/retry/error
 * choice. The only blocking primitive here is the original force-Once state
 * acquisition and release; successful descriptors retain process lifetime. */
#include "pool_std_entropy_native_bridge.h"
#include <stddef.h>

#define SE_INVALID UINT64_C(0xffffffff)
#define SE_SHORT UINT64_C(0xfffffffe)
#define SE_RESOURCE UINT64_C(0xfffffffc)
#define SE_CALL UINT64_C(0xfffffff0)
#define SE_ANCHOR UINT64_C(0x3130434553525048)
#define SE_REQUEST UINT64_C(0x3130514553525048)
#define SE_RESPONSE UINT64_C(0x3130524553525048)
#define SE_EFFECT UINT64_C(0x3130584553525048)
#define SE_ACK UINT64_C(0x3130414553525048)
#define SE_WORK UINT64_C(4096)

static long se_raw(long n,long a,long b,long c,long d,long e,long f) {
    register long r10 __asm__("r10")=d;
    register long r8 __asm__("r8")=e;
    register long r9 __asm__("r9")=f;
    long result;
    __asm__ volatile("syscall":"=a"(result):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");
    return result;
}
static void se_zero(void *p,uint64_t n) {
    volatile unsigned char *d=p;
    for(uint64_t i=0;i<n;++i)d[i]=0;
}
static void se_copy(void *p,const void *q,uint64_t n) {
    volatile unsigned char *d=p;const volatile unsigned char *s=q;
    for(uint64_t i=0;i<n;++i)d[i]=s[i];
}
static uint64_t se_word(const void *p) {
    uint64_t v=0;const unsigned char *s=p;
    for(unsigned i=0;i<8;++i)v|=(uint64_t)s[i]<<(8*i);
    return v;
}
static void se_put(void *p,uint64_t v) {
    volatile unsigned char *d=p;
    for(unsigned i=0;i<8;++i)d[i]=(unsigned char)(v>>(8*i));
}
struct se_map { unsigned char *base,*data;uint64_t mapped,capacity; };
static void se_unmap(struct se_map *m) {
    if(m->base)(void)se_raw(11,(long)m->base,(long)m->mapped,0,0,0,0);
    se_zero(m,sizeof(*m));
}
static int se_map(struct se_map *m,uint64_t n) {
    if(!n || n>UINT64_MAX-12287)return 0;
    uint64_t usable=(n+4095)&~UINT64_C(4095),mapped=usable+8192;
    long p=se_raw(9,0,(long)mapped,0,0x22,-1,0);
    if((uint64_t)p>=UINT64_MAX-4094)return 0;
    if(se_raw(10,p+4096,(long)usable,3,0,0,0)) {
        (void)se_raw(11,p,(long)mapped,0,0,0,0);return 0;
    }
    *m=(struct se_map){(void*)p,(void*)(p+4096+(long)usable-(long)n),mapped,n};return 1;
}
uint64_t runtime_pool_std_entropy_anchor_validate_native(const struct pool_std_entropy_anchor *a) {
    if(!a || (uintptr_t)a%8 || a->self!=(uint64_t)(uintptr_t)a || a->magic!=SE_ANCHOR)return SE_INVALID;
    for(unsigned i=0;i<sizeof(a->reserved);++i)if(a->reserved[i])return SE_INVALID;
    return 0;
}
uint64_t runtime_pool_std_entropy_anchor_init_native(struct pool_std_entropy_anchor *a) {
    if(!a || (uintptr_t)a%8)return SE_INVALID;
    if(a->self || a->magic)return runtime_pool_std_entropy_anchor_validate_native(a);
    for(unsigned i=0;i<sizeof(*a);++i)if(((unsigned char*)a)[i])return SE_INVALID;
    a->getrandom_available=1;a->grnd_insecure_available=1;
    a->once_state=3;a->device_fd=-1;
    a->self=(uint64_t)(uintptr_t)a;a->magic=SE_ANCHOR;return 0;
}
struct se_reply { uint64_t value,error,extent; };
struct se_context { struct pool_std_entropy_anchor *anchor;int pending_fd,borrowed_fd,held; };
#ifdef HIA_POOL_STD_ENTROPY_OBSERVED
/* Test-only dependency seam at std's libc-call boundary, never in production. */
extern int hia_pool_std_entropy_observe_io(uint64_t,uint64_t,void*,uint64_t,struct se_reply*);
extern void hia_pool_std_entropy_observe_action(uint64_t,uint64_t,uint64_t,uint64_t);
#endif
static int se_once_cached(struct se_context *c,uint64_t *fd) {
    uint32_t s=__atomic_load_n(&c->anchor->once_state,__ATOMIC_ACQUIRE);
    if(s>7 || s==4)return 0;
    *fd=UINT64_MAX;
    if(s==0) {
        if(c->anchor->device_fd<0)return 0;
        c->borrowed_fd=c->anchor->device_fd;*fd=(uint64_t)c->borrowed_fd;
    }
    return 1;
}
static int se_once_enter(struct se_context *c,uint64_t *fd) {
    if(c->held || c->pending_fd>=0)return 0;
    struct pool_std_entropy_anchor *a=c->anchor;
    uint32_t s=__atomic_load_n(&a->once_state,__ATOMIC_ACQUIRE);
    for(;;) {
        if(s>7 || s==4)return 0;
        uint32_t state=s&3,queued=s&4;
        if(state==0) {
            if(a->device_fd<0)return 0;
            c->borrowed_fd=a->device_fd;*fd=(uint64_t)c->borrowed_fd;return 1;
        }
        if(state==2 || state==3) {
            uint32_t next=1+queued;
            if(!__atomic_compare_exchange_n(&a->once_state,&s,next,1,__ATOMIC_ACQUIRE,__ATOMIC_ACQUIRE))continue;
            c->held=1;*fd=UINT64_MAX;return 1;
        }
        if(!queued) {
            uint32_t expected=state,next=s+4;
            if(!__atomic_compare_exchange_n(&a->once_state,&expected,next,1,__ATOMIC_RELAXED,__ATOMIC_RELAXED)) {
                /* Rust permits failure-Acquire with success-Relaxed. GCC
                 * requires the failure acquire fence to be explicit. */
                __atomic_thread_fence(__ATOMIC_ACQUIRE);
                s=expected;continue;
            }
            s=next;
        }
        /* Exact Linux std futex_wait(None): check the expected state with
         * Relaxed ordering, WAIT_BITSET_PRIVATE with the full mask, and retry
         * EINTR here before the outer Once Acquire observation. */
        while(__atomic_load_n(&a->once_state,__ATOMIC_RELAXED)==s) {
            long waited=se_raw(202,(long)&a->once_state,137,s,0,0,(long)UINT32_MAX);
            if(waited!=-4)break;
        }
        s=__atomic_load_n(&a->once_state,__ATOMIC_ACQUIRE);
    }
}
static int se_once_finish(struct se_context *c,uint32_t target) {
    if(!c->held || (target!=0 && target!=2))return 0;
    struct pool_std_entropy_anchor *a=c->anchor;
    uint32_t s=__atomic_load_n(&a->once_state,__ATOMIC_RELAXED);
    if(s!=1 && s!=5)return 0;
    if(target==0) {
        if(c->pending_fd<0 || a->device_fd!=-1)return 0;
        a->device_fd=c->pending_fd;c->borrowed_fd=c->pending_fd;c->pending_fd=-1;
    } else if(c->pending_fd>=0)return 0;
    c->held=0;
    uint32_t old=__atomic_exchange_n(&a->once_state,target,__ATOMIC_RELEASE);
    if(old&4)(void)se_raw(202,(long)&a->once_state,129,2147483647,0,0,0);
    return old==1 || old==5;
}
static void se_io(struct se_reply *r,long raw,uint64_t n) {
    r->value=(uint64_t)raw;r->error=0;r->extent=0;
    if((uint64_t)raw>=UINT64_MAX-4094){r->value=UINT64_MAX;r->error=(uint64_t)-raw;}
    else if(raw>0 && (uint64_t)raw<=n)r->extent=(uint64_t)raw;
}
static int se_execute(struct se_context *c,unsigned char *w) {
    uint64_t f[16];se_copy(f,w+256,sizeof(f));
    if(f[0]!=SE_EFFECT || !f[1] || f[5] || f[6] || f[7])return 0;
    for(unsigned i=10;i<16;++i)if(f[i])return 0;
    if(f[2]<1 || f[2]>8)return 0;
    if(f[2]!=2 && f[2]!=8 && (f[8] || f[9]))return 0;
    struct se_reply r={0,0,0};struct pool_std_entropy_anchor *a=c->anchor;
#ifdef HIA_POOL_STD_ENTROPY_OBSERVED
    hia_pool_std_entropy_observe_action(f[2],0,f[3],f[4]);
#endif
    if(f[2]==1) {
        if(f[3]>1 || f[4])return 0;
        r.value=f[3]?__atomic_load_n(&a->grnd_insecure_available,__ATOMIC_RELAXED):
            __atomic_load_n(&a->getrandom_available,__ATOMIC_RELAXED);
    } else if(f[2]==3) {
        if(f[3]>1 || f[4])return 0;
        if(f[3])__atomic_store_n(&a->grnd_insecure_available,0,__ATOMIC_RELAXED);
        else __atomic_store_n(&a->getrandom_available,0,__ATOMIC_RELAXED);
    } else if(f[2]==4) {
        if(f[3] || f[4] || !se_once_cached(c,&r.value))return 0;
    } else if(f[2]==5) {
        if(f[3] || f[4] || !se_once_enter(c,&r.value))return 0;
    } else if(f[2]==7) {
        if(f[3]!=0 && f[3]!=2)return 0;
        if(f[3]==0) {if(c->pending_fd<0 || f[4]!=(uint64_t)c->pending_fd)return 0;}
        else if(f[4]!=UINT64_MAX)return 0;
        if(!se_once_finish(c,(uint32_t)f[3]))return 0;
    } else if(f[2]==6) {
        if(f[3] || f[4] || !c->held || c->pending_fd>=0)return 0;
        unsigned char path[16];se_zero(path,sizeof(path));
        se_put(path,UINT64_C(0x6172752f7665642f));se_put(path+8,UINT64_C(0x000000006d6f646e));
        int supplied=0;
#ifdef HIA_POOL_STD_ENTROPY_OBSERVED
        supplied=hia_pool_std_entropy_observe_io(6,524288,path,0,&r);
        if(supplied<0 || supplied>1)return 0;
#endif
        if(!supplied)se_io(&r,se_raw(257,-100,(long)path,524288,0,0,0),0);
        if(r.value<=2147483647) {
            if(r.error || r.extent)return 0;
            c->pending_fd=(int)r.value;
        }
    } else {
        if(f[4] || f[8]<1024 || f[8]>1040 || !f[9] || f[9]>1040-f[8])return 0;
        if(f[2]==2 && f[3]!=1 && f[3]!=4)return 0;
        if(f[2]==8 && (c->held || c->borrowed_fd<0 || f[3]!=(uint64_t)c->borrowed_fd))return 0;
        int supplied=0;
#ifdef HIA_POOL_STD_ENTROPY_OBSERVED
        supplied=hia_pool_std_entropy_observe_io(f[2],f[3],w+f[8],f[9],&r);
        if(supplied<0 || supplied>1)return 0;
#endif
        if(!supplied)se_io(&r,f[2]==2?se_raw(318,(long)(w+f[8]),(long)f[9],(long)f[3],0,0,0):
            se_raw(0,c->borrowed_fd,(long)(w+f[8]),(long)f[9],0,0,0),f[9]);
        if(r.extent>f[9])return 0;
    }
#ifdef HIA_POOL_STD_ENTROPY_OBSERVED
    hia_pool_std_entropy_observe_action(f[2],1,r.value,r.error);
#endif
    se_put(w+256,SE_ACK);se_put(w+336,r.value);se_put(w+344,r.error);se_put(w+352,r.extent);
    return 1;
}
uint64_t runtime_pool_std_entropy_native(pool_std_entropy_image image,
    struct pool_std_entropy_anchor *anchor,void *output,uint64_t capacity) {
    if(!image || runtime_pool_std_entropy_anchor_validate_native(anchor) || (capacity && !output))return SE_INVALID;
    if(capacity<80)return SE_SHORT;
    struct se_map in={0},out={0},work={0};uint64_t answer=SE_RESOURCE;
    struct se_context ctx={anchor,-1,-1,0};
    if(!se_map(&in,64) || !se_map(&out,80) || !se_map(&work,SE_WORK))goto done;
    se_put(in.data,SE_REQUEST);se_put(in.data+8,16);
    if(se_raw(10,(long)in.base+4096,(long)in.mapped-8192,1,0,0,0))goto done;
    for(;;) {
        uint64_t value=image(in.data,in.capacity,out.data,out.capacity,work.data,work.capacity);
        if(value==SE_CALL) {
            if(!se_execute(&ctx,work.data)){answer=SE_INVALID;break;}
            continue;
        }
        if(value!=80){answer=(value==SE_RESOURCE)?SE_RESOURCE:SE_INVALID;break;}
        uint64_t status=se_word(out.data+8),kind=se_word(out.data+16),error=se_word(out.data+24);
        uint64_t filled=se_word(out.data+32),aux=se_word(out.data+48);
        if(ctx.held || ctx.pending_fd>=0 || se_word(out.data)!=SE_RESPONSE || status>1 || kind>4 ||
            error>4095 || filled>16 || se_word(out.data+40)!=16 || se_word(out.data+56) ||
            (status==0)!=(kind==0)){answer=SE_INVALID;break;}
        if((kind==0 && (error || aux || filled!=16)) ||
            (kind==1 && (!error || aux || filled==16)) ||
            (kind==2 && (!error || aux || filled==16)) ||
            (kind==3 && (error || aux || filled==16)) ||
            (kind==4 && (error || aux<=16-filled))){answer=SE_INVALID;break;}
        se_copy(output,out.data,80);answer=80;break;
    }
done:
    if(ctx.pending_fd>=0){int fd=ctx.pending_fd;ctx.pending_fd=-1;(void)se_raw(3,fd,0,0,0,0,0);}
    if(ctx.held)(void)se_once_finish(&ctx,2);
    se_unmap(&work);se_unmap(&out);se_unmap(&in);return answer;
}
