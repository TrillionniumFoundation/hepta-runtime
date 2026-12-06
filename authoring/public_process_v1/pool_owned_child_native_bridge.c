// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
/* Mechanical capabilities only. All five method policies are actual HIA. */
#define pc_syscall oc_syscall
#define pc_copy oc_copy
#define pc_zero oc_zero
#define pc_equal oc_equal
#define pc_word oc_word
#define pc_put oc_put
#define pc_span oc_span
#define pc_cstring oc_cstring
#define pc_map_drop oc_map_drop
#define pc_map_grow oc_map_grow
#define pc_map_readonly oc_map_readonly
#define pc_clock oc_clock
#define pc_metadata_frame oc_metadata_frame
#define pc_metadata_stamp oc_metadata_stamp
#define pc_result_take oc_result_take
#define pc_result_free oc_result_free
#include "pool_owned_child_native_bridge.h"

#define OC_MAGIC UINT64_C(0x315043434f504348)
#define OC_FUTURE UINT64_C(0x315246434f504348)
#define OC_REQUEST UINT64_C(0x31303051434f5048)
#define OC_RESPONSE UINT64_C(0x31303052434f5048)
#define OC_EFFECT UINT64_C(0x31303058434f5048)
#define OC_ACK UINT64_C(0x31303041434f5048)
#define OC_IDENTITY UINT64_C(0x31303052494f5048)
#define OC_GROW UINT64_C(0x3230305357524748)
#define OC_LIMIT UINT64_C(0x7fffffffffffffff)
#define OC_RESOURCE UINT64_C(0xfffffffc)
#define OC_BUSY UINT64_C(0xfffffff9)
#define OC_WAIT UINT64_C(0xffffffdf)

struct pool_owned_child_native {
    uint64_t self,magic;
    struct pool_map allocation,identity;
    struct pool_owned_child_images images;
    struct hia_runtime_statx_native_anchor *anchor;
    struct pool_owned_child_capability child;
    uint64_t signal_fd,identity_bytes;
    _Atomic uint64_t requests,bound,approved,reaped;
};
struct pool_owned_child_native_request {
    uint64_t self,magic;
    struct pool_map allocation,input,work,output,pure_work,pure_output;
    struct pool_owned_child_native *owner;
    uint64_t lock_attempted,locked,timer,ready,extent,dropped,poisoned;
    _Atomic uint32_t busy;
};
static int oc_valid(const struct pool_owned_child_native *c) {
    return c && c->self==(uint64_t)(uintptr_t)c && c->magic==OC_MAGIC && c->allocation.data==(const void *)c &&
        c->anchor && c->child.context && c->child.pid<=UINT64_C(4294967295) && c->signal_fd<=UINT64_C(2147483648);
}
static int oc_request_valid(const struct pool_owned_child_native_request *r) {
    return r && r->self==(uint64_t)(uintptr_t)r && r->magic==OC_FUTURE &&
        r->allocation.data==(const void *)r && oc_valid(r->owner);
}
static uint64_t oc_enter(struct pool_owned_child_native_request *r) {
    if(!oc_request_valid(r))return POOL_INVALID;
    uint32_t expected=0;
    return atomic_compare_exchange_strong_explicit(&r->busy,&expected,1,memory_order_acquire,memory_order_relaxed)?0:OC_BUSY;
}
static void oc_leave(struct pool_owned_child_native_request *r) {atomic_store_explicit(&r->busy,0,memory_order_release);}
static int oc_signed32(uint64_t v) {return v<=UINT64_C(2147483647) || v>=UINT64_C(18446744071562067968);}
static int oc_wait_frame(const uint64_t *v) {
    if(v[0]>2 || v[3])return 0;
    if(v[0]==0)return v[1]==0 && v[2]==0;
    if(v[0]==1)return oc_signed32(v[1]) && v[2]==0;
    return v[1]==0 && v[2]>0 && v[2]<=4095;
}
static int oc_identity_success(const unsigned char *p,uint64_t n) {
    if(p==NULL || n<128 || n>OC_LIMIT || oc_word(p)!=OC_IDENTITY || oc_word(p+8) || oc_word(p+16) || oc_word(p+24) ||
        oc_word(p+40)>UINT64_C(4294967295) || oc_word(p+64)!=n-128 || oc_word(p+72))return 0;
    for(unsigned i=80;i<128;i+=8)if(oc_word(p+i))return 0;
    return 1;
}
static int oc_result_owned(const struct pool_native_result *r) {
    if(r==NULL || r->self!=(uint64_t)(uintptr_t)r || r->magic!=UINT64_C(0x313053524f504348))return 0;
    const struct pool_map *m=&r->allocation;
    return m->base && (uintptr_t)m->base%4096==0 && m->mapped>=12288 && m->mapped%4096==0 &&
        (uintptr_t)m->base<=UINTPTR_MAX-m->mapped && m->capacity<=m->mapped-8192 &&
        m->data==m->base+m->mapped-4096-m->capacity && r->bytes==m->data && r->extent<=m->capacity;
}
static uint64_t oc_pure(struct pool_owned_child_native_request *r,const void *input,uint64_t bytes,const void **reply,uint64_t *extent) {
    if(r->pure_work.capacity<65536 && oc_map_grow(&r->pure_work,65536,OC_LIMIT))return OC_RESOURCE;
    if(r->pure_output.capacity<4096 && oc_map_grow(&r->pure_output,4096,OC_LIMIT))return OC_RESOURCE;
    oc_zero(r->pure_work.data,r->pure_work.capacity);
    for(;;) {
        uint64_t code=r->owner->images.identity.error_text(input,bytes,r->pure_output.data,r->pure_output.capacity,r->pure_work.data,r->pure_work.capacity);
        if(code==POOL_GROW) {
            const unsigned char *p=r->pure_output.data;
            if(oc_word(p)!=OC_GROW || oc_word(p+24))return POOL_INVALID;
            uint64_t kind=oc_word(p+8),need=oc_word(p+16);
            struct pool_map *m=kind==1?&r->pure_work:kind==2?&r->pure_output:NULL;
            if(m==NULL || need<=m->capacity || need>OC_LIMIT)return POOL_INVALID;
            if(oc_map_grow(m,need,OC_LIMIT))return OC_RESOURCE;
            continue;
        }
        if(code>=UINT64_C(0xffffff00) || code>r->pure_output.capacity)return POOL_INVALID;
        *reply=r->pure_output.data;*extent=code;return code;
    }
}
static uint64_t oc_copy_reply(struct pool_owned_child_native_request *r,uint64_t at,const void *reply,uint64_t bytes) {
    if((bytes && reply==NULL) || at>OC_LIMIT || bytes>OC_LIMIT-at)return POOL_INVALID;
    if(at+bytes>r->work.capacity && oc_map_grow(&r->work,at+bytes,OC_LIMIT))return OC_RESOURCE;
    oc_copy(r->work.data+at,reply,bytes);return 0;
}
static uint64_t oc_action(struct pool_owned_child_native_request *r) {
    if(!oc_span(r->work.capacity,256,128))return POOL_INVALID;
    uint64_t a[16];oc_copy(a,r->work.data+256,sizeof(a));
    if(a[0]!=OC_EFFECT || !a[1] || a[2]<1 || a[2]>15 || a[5] || a[10] || a[11] || a[12] || a[13] || a[14] || a[15] ||
        !oc_span(r->work.capacity,a[6],a[7]))return POOL_INVALID;
    struct pool_owned_child_native *c=r->owner;
    struct pool_owned_child_capability *child=&c->child;
    uint64_t value=0,n=0,rc=0,frame[4]={0};const void *reply=NULL;
    struct pool_native_result identity={0};
    if(a[2]==1) {
        if(a[3] || a[4] || a[6] || a[7] || a[8] || a[9] || r->locked)return POOL_INVALID;
        r->lock_attempted=1;value=child->lock_poll(child->context,r);
        if(value>1)return POOL_INVALID;
        if(value==0)r->locked=1;
    }else if(a[2]==2) {
        if(a[3] || a[4] || a[6] || a[7] || a[8] || a[9] || !r->locked || !r->lock_attempted)return POOL_INVALID;
        value=child->cancel_lock(child->context,r);
        if(value)return value>=POOL_ERROR_MIN?value:POOL_INVALID;
        r->locked=0;r->lock_attempted=0;
    }else if(a[2]==3 || a[2]==4) {
        if(a[3] || a[4] || a[6] || a[7] || a[9]!=32 || !r->locked)return POOL_INVALID;
        value=a[2]==3?child->try_wait(child->context,r,frame):child->poll_wait(child->context,r,frame);
        if(value)return value>=POOL_ERROR_MIN?value:POOL_INVALID;
        if(!oc_wait_frame(frame))return POOL_INVALID;
        if(frame[0]==1)atomic_store_explicit(&c->reaped,1,memory_order_release);
        reply=frame;n=32;
    }else if(a[2]==5) {
        if(a[3] || a[4] || a[6] || a[7] || a[8] || a[9] || !r->locked)return POOL_INVALID;
        value=child->start_kill(child->context,r);
    }else if(a[2]==6 || a[2]==7) {
        if(a[3] || a[4] || a[6] || a[7] || a[8] || a[9])return POOL_INVALID;
        value=a[2]==6?atomic_load_explicit(&c->approved,memory_order_acquire):(c->signal_fd!=0);
    }else if(a[2]==8) {
        if(a[3] || a[4] || a[6] || a[7] || a[9] || a[8]!=8192)return POOL_INVALID;
        value=atomic_load_explicit(&c->bound,memory_order_acquire);
        if(value>1)return POOL_INVALID;
        if(value){reply=c->identity.data;n=c->identity_bytes;}
    }else if(a[2]==9) {
        if(a[3] || a[4] || a[6] || a[7] || a[9] || a[8]<8192)return POOL_INVALID;
        value=runtime_pool_process_identity_native(&c->images.identity,c->anchor,child->pid,&identity);
        if(value){rc=value;goto done;}
        if(!oc_result_owned(&identity)){rc=POOL_INVALID;goto done;}
        reply=identity.bytes;n=identity.extent;
    }else if(a[2]==10) {
        if(!oc_signed32(a[3]) || a[4] || a[6] || a[7] || a[8] || a[9] || !c->signal_fd)return POOL_INVALID;
        value=(uint64_t)oc_syscall(424,(long)c->signal_fd-1,(long)a[3],0,0,0,0);
    }else if(a[2]==11) {
        if(a[4]>=1000000000 || a[6] || a[7] || a[8] || a[9] || !r->locked || r->timer)return POOL_INVALID;
        r->timer=1;value=child->timer_new(child->context,r,a[3],a[4]);
        if(value)return value>=POOL_ERROR_MIN?value:POOL_INVALID;
    }else if(a[2]==12) {
        if(a[3]>1 || a[4] || a[6] || a[7] || a[8] || a[9] || !r->locked || !r->timer)return POOL_INVALID;
        value=child->timer_poll(child->context,r,a[3]);if(value>1)return POOL_INVALID;
    }else if(a[2]==13) {
        if(a[3] || a[4] || a[6] || a[7] || a[8] || a[9] || !r->locked)return POOL_INVALID;
        value=child->has_budget(child->context);if(value>1)return POOL_INVALID;
    }else if(a[2]==14) {
        if(a[3] || a[4] || a[6] || a[7] || a[8] || a[9] || !r->timer)return POOL_INVALID;
        value=child->timer_drop(child->context,r);
        if(value)return value>=POOL_ERROR_MIN?value:POOL_INVALID;
        r->timer=0;
    }else{
        if(a[3] || a[4] || a[7]!=16 || a[9])return POOL_INVALID;
        value=oc_pure(r,r->work.data+a[6],a[7],&reply,&n);
        if(value>=POOL_ERROR_MIN)return value;
    }
    if(reply){rc=oc_copy_reply(r,a[8],reply,n);if(rc)goto done;}
    if(!oc_equal(r->work.data+256,a,sizeof(a))){rc=POOL_INVALID;goto done;}
    oc_put(r->work.data+256,OC_ACK);oc_put(r->work.data+336,value);oc_put(r->work.data+344,n);
done:
    if(identity.allocation.base){uint64_t freed=runtime_pool_process_identity_result_free_native(&identity);if(!rc)rc=freed;}
    return rc;
}

uint64_t runtime_pool_owned_child_new_native(const struct pool_owned_child_images *images,
    struct hia_runtime_statx_native_anchor *anchor,const struct pool_owned_child_capability *child,struct pool_owned_child_native **out) {
    if(out==NULL)return POOL_INVALID;
    *out=NULL;
    if(images==NULL || child==NULL || child->context==NULL || child->pid>UINT64_C(4294967295) ||
        !child->lock_poll || !child->cancel_lock || !child->try_wait || !child->poll_wait || !child->start_kill ||
        !child->has_budget || !child->timer_new || !child->timer_poll || !child->timer_drop || hia_runtime_statx_native_validate(anchor)!=0)return POOL_INVALID;
    const pool_image *p=(const void *)images;
    for(unsigned i=0;i<sizeof(*images)/sizeof(pool_image);++i)if(p[i]==NULL)return POOL_INVALID;
    struct pool_map map={0};if(oc_map_grow(&map,sizeof(struct pool_owned_child_native),sizeof(struct pool_owned_child_native)))return OC_RESOURCE;
    struct pool_owned_child_native *c=(void *)map.data;c->self=(uint64_t)(uintptr_t)c;c->magic=OC_MAGIC;c->allocation=map;
    c->images=*images;c->anchor=anchor;c->child=*child;
    long fd=child->pid==0?-1:oc_syscall(434,(long)child->pid,0,0,0,0,0);
    if(fd>=0){if(fd>2147483647){(void)oc_syscall(3,fd,0,0,0,0,0);oc_map_drop(&map);return POOL_INVALID;}c->signal_fd=(uint64_t)fd+1;}
    *out=c;return 0;
}
uint64_t runtime_pool_owned_child_bind_native(struct pool_owned_child_native *c,const struct pool_native_result *identity) {
    if(!oc_valid(c) || atomic_load_explicit(&c->bound,memory_order_acquire) || !oc_result_owned(identity) || !oc_identity_success(identity->bytes,identity->extent))return POOL_INVALID;
    struct pool_map map={0};if(oc_map_grow(&map,identity->extent,OC_LIMIT))return OC_RESOURCE;
    oc_copy(map.data,identity->bytes,identity->extent);
    if(oc_map_readonly(&map)){oc_map_drop(&map);return OC_RESOURCE;}
    c->identity=map;c->identity_bytes=identity->extent;atomic_store_explicit(&c->bound,1,memory_order_release);return 0;
}
uint64_t runtime_pool_owned_child_approve_native(struct pool_owned_child_native *c,uint64_t approved) {
    if(!oc_valid(c) || approved>1)return POOL_INVALID;
    atomic_store_explicit(&c->approved,approved,memory_order_release);return 0;
}
uint64_t runtime_pool_owned_child_start_native(struct pool_owned_child_native *c,const void *input,uint64_t n,struct pool_owned_child_native_request **out) {
    if(out==NULL)return POOL_INVALID;
    *out=NULL;
    if(!oc_valid(c) || input==NULL || n!=64 || oc_word(input)!=OC_REQUEST)return POOL_INVALID;
    uint64_t count=atomic_load_explicit(&c->requests,memory_order_relaxed);
    do{if(count==UINT64_MAX)return OC_RESOURCE;}
    while(!atomic_compare_exchange_weak_explicit(&c->requests,&count,count+1,memory_order_acq_rel,memory_order_relaxed));
    struct pool_map map={0};struct pool_owned_child_native_request *r=NULL;
    if(oc_map_grow(&map,sizeof(*r),sizeof(*r)))goto failed;
    r=(void *)map.data;r->self=(uint64_t)(uintptr_t)r;r->magic=OC_FUTURE;r->allocation=map;r->owner=c;
    if(oc_map_grow(&r->input,n,n) || oc_map_grow(&r->output,4096,OC_LIMIT))goto failed;
    oc_copy(r->input.data,input,n);if(oc_map_readonly(&r->input))goto failed;
    *out=r;return 0;
failed:
    if(r){oc_map_drop(&r->input);oc_map_drop(&r->output);}oc_map_drop(&map);
    atomic_fetch_sub_explicit(&c->requests,1,memory_order_acq_rel);return OC_RESOURCE;
}
uint64_t runtime_pool_owned_child_poll_native(struct pool_owned_child_native_request *r) {
    uint64_t rc=oc_enter(r);if(rc)return rc;
    if(r->dropped || r->poisoned){rc=POOL_INVALID;goto done;}
    if(r->ready){rc=r->extent;goto done;}
    for(;;) {
        uint64_t code=r->owner->images.methods(r->input.data,r->input.capacity,r->output.data,r->output.capacity,r->work.data,r->work.capacity);
        if(code==POOL_GROW) {
            const unsigned char *p=r->output.data;
            if(oc_word(p)!=OC_GROW || oc_word(p+24)){rc=POOL_INVALID;break;}
            uint64_t kind=oc_word(p+8),need=oc_word(p+16);struct pool_map *m=kind==1?&r->work:kind==2?&r->output:NULL;
            if(m==NULL || need<=m->capacity || need>OC_LIMIT){rc=POOL_INVALID;break;}
            if(oc_map_grow(m,need,OC_LIMIT)){rc=OC_RESOURCE;break;}
        }else if(code==POOL_CALL){rc=oc_action(r);if(rc)break;}
        else if(code==OC_WAIT){rc=OC_WAIT;break;}
        else {
            const unsigned char *p=r->output.data;
            if(code<96 || code>=POOL_ERROR_MIN || code>r->output.capacity || oc_word(p)!=OC_RESPONSE ||
                oc_word(p+8)!=oc_word(r->input.data+8) || oc_word(p+16)>1 || oc_word(p+24)>2 ||
                oc_word(p+40)>4095 || oc_word(p+48)!=code-96 || r->lock_attempted || r->locked || r->timer){rc=POOL_INVALID;break;}
            int bad=0;for(unsigned i=64;i<96;i+=8)bad|=oc_word(p+i)!=0;
            if(oc_word(p+16)==0)bad|=code!=96 || oc_word(p+40)!=0 ||
                oc_word(p+24)!=(oc_word(p+8)==2?1:oc_word(p+8)==3?2:0) ||
                (oc_word(p+24)==0 && oc_word(p+32)!=0) || (oc_word(p+24)==1 && !oc_signed32(oc_word(p+32))) || (oc_word(p+24)==2 && oc_word(p+32)>1);
            else bad|=code==96 || oc_word(p+24)!=0 || oc_word(p+32)!=0;
            if(bad){rc=POOL_INVALID;break;}
            r->ready=1;r->extent=code;rc=code;break;
        }
    }
    if(rc!=OC_WAIT && !r->ready)r->poisoned=1;
done:
    oc_leave(r);return rc;
}
uint64_t runtime_pool_owned_child_result_native(const struct pool_owned_child_native_request *r,const void **p,uint64_t *n) {
    if(p)*p=NULL;
    if(n)*n=0;
    if(p==NULL || n==NULL || !oc_request_valid(r) || !r->ready || r->dropped || r->poisoned || atomic_load_explicit(&r->busy,memory_order_acquire))return POOL_INVALID;
    *p=r->output.data;*n=r->extent;return r->extent;
}
static uint64_t oc_drop(struct pool_owned_child_native_request *r) {
    if(r->dropped)return 0;
    struct pool_owned_child_capability *child=&r->owner->child;
    if(r->timer){uint64_t rc=child->timer_drop(child->context,r);if(rc)return rc>=POOL_ERROR_MIN?rc:POOL_INVALID;r->timer=0;}
    if(r->lock_attempted){uint64_t rc=child->cancel_lock(child->context,r);if(rc)return rc>=POOL_ERROR_MIN?rc:POOL_INVALID;r->locked=0;r->lock_attempted=0;}
    r->dropped=1;return 0;
}
uint64_t runtime_pool_owned_child_drop_native(struct pool_owned_child_native_request *r) {uint64_t rc=oc_enter(r);if(rc)return rc;rc=oc_drop(r);oc_leave(r);return rc;}
uint64_t runtime_pool_owned_child_free_request_native(struct pool_owned_child_native_request *r) {
    uint64_t rc=oc_enter(r);if(rc)return rc;rc=oc_drop(r);if(rc){oc_leave(r);return rc;}
    struct pool_owned_child_native *c=r->owner;struct pool_map self=r->allocation;
    oc_map_drop(&r->input);oc_map_drop(&r->work);oc_map_drop(&r->output);oc_map_drop(&r->pure_work);oc_map_drop(&r->pure_output);oc_map_drop(&self);
    atomic_fetch_sub_explicit(&c->requests,1,memory_order_acq_rel);return 0;
}
uint64_t runtime_pool_owned_child_free_native(struct pool_owned_child_native *c) {
    if(!oc_valid(c))return POOL_INVALID;
    if(atomic_load_explicit(&c->requests,memory_order_acquire) || atomic_load_explicit(&c->reaped,memory_order_acquire)!=1)return OC_BUSY;
    uint64_t token=c->signal_fd;c->signal_fd=0;if(token)(void)oc_syscall(3,(long)token-1,0,0,0,0,0);
    struct pool_map self=c->allocation;oc_map_drop(&c->identity);oc_map_drop(&self);return 0;
}
uint64_t runtime_pool_owned_child_view_native(const struct pool_owned_child_native *c,uint64_t *pid,uint64_t *fd,uint64_t *reaped) {
    if(pid)*pid=0;
    if(fd)*fd=0;
    if(reaped)*reaped=0;
    if(!oc_valid(c) || !pid || !fd || !reaped)return POOL_INVALID;
    *pid=c->child.pid;*fd=c->signal_fd!=0;*reaped=atomic_load_explicit(&c->reaped,memory_order_acquire);return 0;
}
