// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
/* Mechanical Linux/x86-64 actions for pool_entropy.pseudo. HIA owns every
 * fallback, retry, partial-fill, cache-commit and terminal decision. */
#include "pool_entropy_native_bridge.h"
#include <stddef.h>

#define EN_INVALID UINT64_C(0xffffffff)
#define EN_SHORT UINT64_C(0xfffffffe)
#define EN_RESOURCE UINT64_C(0xfffffffc)
#define EN_CALL UINT64_C(0xfffffff0)
#define EN_ANCHOR UINT64_C(0x3130434e52455048) /* HPERNC01 */
#define EN_REQUEST UINT64_C(0x3130514e52455048)
#define EN_RESPONSE UINT64_C(0x3130524e52455048)
#define EN_EFFECT UINT64_C(0x3130584e52455048)
#define EN_ACK UINT64_C(0x3130414e52455048)
#define EN_WORK UINT64_C(12288)

static long en_raw(long n,long a,long b,long c,long d,long e,long f) {
    register long r10 __asm__("r10")=d;
    register long r8 __asm__("r8")=e;
    register long r9 __asm__("r9")=f;
    long result;
    __asm__ volatile("syscall":"=a"(result):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");
    return result;
}
static void en_zero(void *p,uint64_t n) {
    volatile unsigned char *d=p;
    for(uint64_t i=0;i<n;++i)d[i]=0;
}
static void en_copy(void *p,const void *q,uint64_t n) {
    volatile unsigned char *d=p;const volatile unsigned char *s=q;
    for(uint64_t i=0;i<n;++i)d[i]=s[i];
}
static uint64_t en_word(const void *p) {
    uint64_t v=0;const unsigned char *s=p;
    for(unsigned i=0;i<8;++i)v|=(uint64_t)s[i]<<(8*i);
    return v;
}
static void en_put(void *p,uint64_t v) {
    volatile unsigned char *d=p;
    for(unsigned i=0;i<8;++i)d[i]=(unsigned char)(v>>(8*i));
}
static int en_span(uint64_t cap,uint64_t at,uint64_t n) { return at<=cap && n<=cap-at; }

struct en_map { unsigned char *base,*data;uint64_t mapped,capacity; };
static void en_unmap(struct en_map *m) {
    if(m->base)(void)en_raw(11,(long)m->base,(long)m->mapped,0,0,0,0);
    en_zero(m,sizeof(*m));
}
static int en_map(struct en_map *m,uint64_t n,int readonly) {
    if(!n || n>UINT64_MAX-12287)return 0;
    uint64_t usable=(n+4095)&~UINT64_C(4095),mapped=usable+8192;
    long p=en_raw(9,0,(long)mapped,0,0x22,-1,0);
    if((uint64_t)p>=UINT64_MAX-4094)return 0;
    long rc=en_raw(10,p+4096,(long)usable,readonly?1:3,0,0,0);
    if(rc){(void)en_raw(11,p,(long)mapped,0,0,0,0);return 0;}
    *m=(struct en_map){(void*)p,(void*)(p+4096+(long)usable-(long)n),mapped,n};return 1;
}

uint64_t runtime_pool_entropy_anchor_validate_native(const struct pool_entropy_anchor *a) {
    if(!a || (uintptr_t)a%8 || a->self!=(uint64_t)(uintptr_t)a || a->magic!=EN_ANCHOR)return EN_INVALID;
    for(unsigned i=0;i<sizeof(a->reserved);++i)if(a->reserved[i])return EN_INVALID;
    return 0;
}
uint64_t runtime_pool_entropy_anchor_init_native(struct pool_entropy_anchor *a) {
    if(!a || (uintptr_t)a%8)return EN_INVALID;
    if(a->self || a->magic) {
        if(runtime_pool_entropy_anchor_validate_native(a))return EN_INVALID;
        uint64_t h=__atomic_load_n(&a->has_getrandom,__ATOMIC_RELAXED);
        uint64_t fd=__atomic_load_n(&a->fallback_fd,__ATOMIC_RELAXED);
        return ((h==UINT64_MAX || h<=1) && (fd==UINT64_MAX || fd<=2147483647) &&
            __atomic_load_n(&a->mutex,__ATOMIC_RELAXED)<=2)?0:EN_INVALID;
    }
    for(unsigned i=0;i<sizeof(*a);++i)if(((unsigned char*)a)[i])return EN_INVALID;
    a->has_getrandom=UINT64_MAX;a->fallback_fd=UINT64_MAX;
    a->self=(uint64_t)(uintptr_t)a;a->magic=EN_ANCHOR;return 0;
}
static void en_lock(struct pool_entropy_anchor *a) {
    uint32_t expected=0;
    if(__atomic_compare_exchange_n(&a->mutex,&expected,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED))return;
    for(;;) {
        if(__atomic_exchange_n(&a->mutex,2,__ATOMIC_ACQUIRE)==0)return;
        (void)en_raw(202,(long)&a->mutex,128,2,0,0,0);
    }
}
static void en_unlock(struct pool_entropy_anchor *a) {
    if(__atomic_exchange_n(&a->mutex,0,__ATOMIC_RELEASE)==2)
        (void)en_raw(202,(long)&a->mutex,129,1,0,0,0);
}
struct en_reply { uint64_t value,error,extent; };
struct en_context {
    struct pool_entropy_anchor *anchor;
    int random_fd,pending_fd,borrowed_fd,held;
};
#ifdef HIA_POOL_ENTROPY_OBSERVED
/* Explicit test-only normalized libc result seam. A zero return executes the
 * real syscall; one supplies a scripted result and initialized output span. */
extern int hia_pool_entropy_observe_io(uint64_t,uint64_t,void*,uint64_t,struct en_reply*);
extern void hia_pool_entropy_observe_action(uint64_t,uint64_t,uint64_t,uint64_t);
#endif
static void en_io(struct en_reply *r,long raw,uint64_t n) {
    r->error=0;r->extent=0;r->value=(uint64_t)raw;
    if((uint64_t)raw>=UINT64_MAX-4094) {r->value=UINT64_MAX;r->error=(uint64_t)-raw;}
    else if(raw>0 && (uint64_t)raw<=n)r->extent=(uint64_t)raw;
}
static int en_execute(struct en_context *c,unsigned char *w) {
    uint64_t f[16];en_copy(f,w+256,sizeof(f));
    if(f[0]!=EN_EFFECT || !f[1] || f[4] || f[5] || f[6] || f[7])return 0;
    for(unsigned i=10;i<16;++i)if(f[i])return 0;
    if(f[8] || f[9]) {
        if((f[2]!=2 && f[2]!=11) || f[8]<8192 || !en_span(EN_WORK,f[8],f[9]))return 0;
    }
    struct en_reply r={0,0,0};struct pool_entropy_anchor *a=c->anchor;
#ifdef HIA_POOL_ENTROPY_OBSERVED
    hia_pool_entropy_observe_action(f[2],0,f[3],0);
#endif
    if(f[2]==1) {
        if(f[3] || f[8] || f[9])return 0;
        r.value=__atomic_load_n(&a->has_getrandom,__ATOMIC_RELAXED);
    } else if(f[2]==2 || f[2]==11) {
        if(f[8]<8192 || !en_span(EN_WORK,f[8],f[9]))return 0;
        if(f[2]==2 && f[3])return 0;
        if(f[2]==11 && (c->borrowed_fd<0 || f[3]!=(uint64_t)c->borrowed_fd))return 0;
        int supplied=0;
#ifdef HIA_POOL_ENTROPY_OBSERVED
        supplied=hia_pool_entropy_observe_io(f[2],f[3],w+f[8],f[9],&r);
        if(supplied<0 || supplied>1)return 0;
#endif
        if(!supplied)en_io(&r,f[2]==2?en_raw(318,(long)(w+f[8]),(long)f[9],0,0,0,0):
            en_raw(0,c->borrowed_fd,(long)(w+f[8]),(long)f[9],0,0,0),f[9]);
        if(r.extent>f[9])return 0;
    } else if(f[2]==3) {
        if(f[3]>1 || f[8] || f[9])return 0;
        __atomic_store_n(&a->has_getrandom,f[3],__ATOMIC_RELAXED);
    } else if(f[2]==4) {
        if(f[3] || f[8] || f[9])return 0;
        r.value=__atomic_load_n(&a->fallback_fd,__ATOMIC_RELAXED);
        if(r.value!=UINT64_MAX) {
            if(r.value>2147483647)return 0;
            c->borrowed_fd=(int)r.value;
        }
    } else if(f[2]==5) {
        if(f[3] || f[8] || f[9] || c->held)return 0;
        en_lock(a);c->held=1;
    } else if(f[2]==6) {
        if(f[3] || f[8] || f[9] || !c->held)return 0;
        c->held=0;en_unlock(a);
    } else if(f[2]==7) {
        if(f[3]>1 || f[8] || f[9] || !c->held || c->random_fd>=0 || c->pending_fd>=0)return 0;
        unsigned char path[16];en_zero(path,sizeof(path));
        en_put(path,UINT64_C(0x6e61722f7665642f)); /* /dev/ran */
        if(f[3]==0)en_put(path+8,UINT64_C(0x00000000006d6f64));
        else {en_put(path,UINT64_C(0x6172752f7665642f));en_put(path+8,UINT64_C(0x000000006d6f646e));}
        int supplied=0;
#ifdef HIA_POOL_ENTROPY_OBSERVED
        supplied=hia_pool_entropy_observe_io(7,f[3],path,0,&r);
        if(supplied<0 || supplied>1)return 0;
#endif
        if(!supplied)en_io(&r,en_raw(257,-100,(long)path,524288,0,0,0),0);
        if(r.value<=2147483647) {
            if(r.error || r.extent)return 0;
            if(f[3]==0)c->random_fd=(int)r.value;else c->pending_fd=(int)r.value;
        }
    } else if(f[2]==8) {
        if(f[8] || f[9] || !c->held || c->random_fd<0 || f[3]!=(uint64_t)c->random_fd)return 0;
        struct {int fd;short events,revents;} pollfd={c->random_fd,1,0};int supplied=0;
#ifdef HIA_POOL_ENTROPY_OBSERVED
        supplied=hia_pool_entropy_observe_io(8,f[3],&pollfd,0,&r);
        if(supplied<0 || supplied>1)return 0;
#endif
        if(!supplied)en_io(&r,en_raw(7,(long)&pollfd,1,-1,0,0,0),0);
    } else if(f[2]==9) {
        if(f[8] || f[9] || !c->held || c->random_fd<0 || f[3]!=(uint64_t)c->random_fd)return 0;
        int fd=c->random_fd;c->random_fd=-1;int supplied=0;
#ifdef HIA_POOL_ENTROPY_OBSERVED
        supplied=hia_pool_entropy_observe_io(9,(uint64_t)fd,NULL,0,&r);
        if(supplied<0 || supplied>1)return 0;
#endif
        if(!supplied)en_io(&r,en_raw(3,fd,0,0,0,0,0),0);
    } else if(f[2]==10) {
        if(f[8] || f[9] || !c->held || c->pending_fd<0 || f[3]!=(uint64_t)c->pending_fd)return 0;
        __atomic_store_n(&a->fallback_fd,f[3],__ATOMIC_RELAXED);
        c->borrowed_fd=c->pending_fd;c->pending_fd=-1;
    } else return 0;
#ifdef HIA_POOL_ENTROPY_OBSERVED
    hia_pool_entropy_observe_action(f[2],1,r.value,r.error);
#endif
    en_put(w+256,EN_ACK);en_put(w+336,r.value);en_put(w+344,r.error);en_put(w+352,r.extent);
    return 1;
}

uint64_t runtime_pool_entropy_native(pool_entropy_image image,struct pool_entropy_anchor *anchor,
    const void *initial,uint64_t n,void *output,uint64_t capacity) {
    if(!image || runtime_pool_entropy_anchor_validate_native(anchor) || n>4096 || (n && !initial) ||
        (capacity && !output))return EN_INVALID;
    if(capacity<64+n)return EN_SHORT;
    struct en_map in={0},out={0},work={0};uint64_t answer=EN_RESOURCE;
    struct en_context ctx={anchor,-1,-1,-1,0};
    if(!en_map(&in,64+n,0) || !en_map(&out,64+n,0) || !en_map(&work,EN_WORK,0))goto done;
    en_put(in.data,EN_REQUEST);en_put(in.data+8,n);
    en_copy(in.data+64,initial,n);
    if(en_raw(10,(long)in.base+4096,(long)in.mapped-8192,1,0,0,0))goto done;
    for(;;) {
        uint64_t value=image(in.data,in.capacity,out.data,out.capacity,work.data,work.capacity);
        if(value==EN_CALL) {
            if(!en_execute(&ctx,work.data)){answer=EN_INVALID;break;}
            continue;
        }
        if(value!=64+n) {answer=(value==EN_RESOURCE)?EN_RESOURCE:EN_INVALID;break;}
        if(ctx.held || ctx.random_fd>=0 || ctx.pending_fd>=0 || en_word(out.data)!=EN_RESPONSE ||
            en_word(out.data+8)>1 || en_word(out.data+24)!=n ||
            (en_word(out.data+8)==0)!=(en_word(out.data+16)==0)) {answer=EN_INVALID;break;}
        if(en_word(out.data+16)>UINT32_MAX) {answer=EN_INVALID;break;}
        int good=1;for(unsigned i=32;i<64;++i)if(out.data[i])good=0;
        if(!good){answer=EN_INVALID;break;}
        en_copy(output,out.data,64+n);answer=value;break;
    }
done:
    /* Only unpublished per-invocation descriptors are owned here. A committed
     * fallback descriptor remains borrowed and must never be closed here. */
    if(ctx.random_fd>=0)(void)en_raw(3,ctx.random_fd,0,0,0,0,0);
    if(ctx.pending_fd>=0)(void)en_raw(3,ctx.pending_fd,0,0,0,0,0);
    if(ctx.held)en_unlock(anchor);
    en_unmap(&work);en_unmap(&out);en_unmap(&in);return answer;
}
