// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
/* Mechanical transport for the complete Waiting::run_with HIA. */
#define pc_syscall ps_syscall
#define pc_copy ps_copy
#define pc_zero ps_zero
#define pc_equal ps_equal
#define pc_word ps_word
#define pc_put ps_put
#define pc_span ps_span
#define pc_cstring ps_cstring
#define pc_map_drop ps_map_drop
#define pc_map_grow ps_map_grow
#define pc_map_readonly ps_map_readonly
#define pc_clock ps_clock
#define pc_metadata_frame ps_metadata_frame
#define pc_metadata_stamp ps_metadata_stamp
#define pc_result_take ps_result_take
#define pc_result_free ps_result_free
#include "pool_postspawn_native_bridge.h"

#define PS_MAGIC UINT64_C(0x315350534f504348)
#define PS_REQUEST UINT64_C(0x31305153504f5048)
#define PS_RESPONSE UINT64_C(0x31305253504f5048)
#define PS_EFFECT UINT64_C(0x31305853504f5048)
#define PS_ACK UINT64_C(0x31304153504f5048)
#define PS_IDENTITY UINT64_C(0x31303052494f5048)
#define PS_GROW UINT64_C(0x3230305357524748)
#define PS_LIMIT UINT64_C(0x7fffffffffffffff)
#define PS_RESOURCE UINT64_C(0xfffffffc)
#define PS_BUSY UINT64_C(0xfffffff9)
#define PS_WAIT UINT64_C(0xffffffdf)

struct pool_postspawn_native_request {
    uint64_t self,magic;
    struct pool_map allocation,input,work,output,pure_work,pure_output;
    pool_image policy;
    struct pool_owned_child_native *owner;
    const struct pool_owned_child_images *images;
    struct hia_runtime_statx_native_anchor *anchor;
    const struct pool_owned_child_capability *child;
    struct pool_postspawn_scheduler scheduler;
    uint64_t loan,selection,lock_attempted,locked,wait_permitted;
    uint64_t ready,extent,dropped,poisoned;
    _Atomic uint32_t busy;
};

static int ps_valid(const struct pool_postspawn_native_request *r) {
    return r && r->self==(uint64_t)(uintptr_t)r && r->magic==PS_MAGIC &&
        r->allocation.data==(const void *)r && r->owner && r->loan==1 &&
        r->policy && r->images && r->anchor && r->child && r->child->context;
}
static uint64_t ps_enter(struct pool_postspawn_native_request *r) {
    if(!ps_valid(r))return POOL_INVALID;
    uint32_t expected=0;
    return atomic_compare_exchange_strong_explicit(&r->busy,&expected,1,memory_order_acquire,memory_order_relaxed)?0:PS_BUSY;
}
static void ps_leave(struct pool_postspawn_native_request *r) {atomic_store_explicit(&r->busy,0,memory_order_release);}
static uint64_t ps_transport(uint64_t code) {
    return code==PS_RESOURCE || code==PS_BUSY?code:POOL_INVALID;
}
static int ps_signed32(uint64_t value) {return value<=UINT64_C(2147483647) || value>=UINT64_C(18446744071562067968);}
static int ps_wait_frame(const uint64_t *p) {
    if(p[0]>2 || p[3])return 0;
    if(p[0]==0)return p[1]==0 && p[2]==0;
    if(p[0]==1)return ps_signed32(p[1]) && p[2]==0;
    return p[1]==0 && p[2]>0 && p[2]<=4095;
}
static int ps_identity_frame(const unsigned char *p,uint64_t n) {
    if(!p || n<128 || n>PS_LIMIT || ps_word(p)!=PS_IDENTITY || ps_word(p+8)>1 ||
        ps_word(p+16)>8 || ps_word(p+24)>4095 || ps_word(p+40)>UINT64_C(4294967295))return 0;
    for(unsigned i=80;i<128;i+=8)if(ps_word(p+i))return 0;
    uint64_t argv=ps_word(p+64),diagnostic=ps_word(p+72),kind=ps_word(p+16),error=ps_word(p+24);
    if(argv>n-128 || diagnostic!=n-128-argv)return 0;
    if(ps_word(p+8)==0)return kind==0 && error==0 && diagnostic==0;
    if(!kind || argv || !diagnostic || ((kind==1)!=(error!=0)))return 0;
    for(unsigned i=32;i<64;i+=8)if(ps_word(p+i))return 0;
    return 1;
}
static int ps_owned_result(const struct pool_native_result *r) {
    if(!r || r->self!=(uint64_t)(uintptr_t)r || r->magic!=UINT64_C(0x313053524f504348))return 0;
    const struct pool_map *m=&r->allocation;
    return m->base && (uintptr_t)m->base%4096==0 && m->mapped>=12288 && m->mapped%4096==0 &&
        (uintptr_t)m->base<=UINTPTR_MAX-m->mapped && m->capacity<=m->mapped-8192 &&
        m->data==m->base+m->mapped-4096-m->capacity && r->bytes==m->data && r->extent<=m->capacity;
}
static uint64_t ps_pure(struct pool_postspawn_native_request *r,const void *input,uint64_t n,const void **reply,uint64_t *extent) {
    if(r->pure_work.capacity<65536 && ps_map_grow(&r->pure_work,65536,PS_LIMIT))return PS_RESOURCE;
    if(r->pure_output.capacity<4096 && ps_map_grow(&r->pure_output,4096,PS_LIMIT))return PS_RESOURCE;
    ps_zero(r->pure_work.data,r->pure_work.capacity);
    for(;;) {
        uint64_t code=r->images->identity.error_text(input,n,r->pure_output.data,r->pure_output.capacity,r->pure_work.data,r->pure_work.capacity);
        if(code==POOL_GROW) {
            const unsigned char *p=r->pure_output.data;
            if(ps_word(p)!=PS_GROW || ps_word(p+24))return POOL_INVALID;
            uint64_t kind=ps_word(p+8),need=ps_word(p+16);
            struct pool_map *m=kind==1?&r->pure_work:kind==2?&r->pure_output:NULL;
            if(!m || need<=m->capacity || need>PS_LIMIT)return POOL_INVALID;
            if(ps_map_grow(m,need,PS_LIMIT))return PS_RESOURCE;
            continue;
        }
        if(code<24 || code>=UINT64_C(0xffffff00) || code>4096 || code>r->pure_output.capacity)return POOL_INVALID;
        *reply=r->pure_output.data;*extent=code;return code;
    }
}
static uint64_t ps_copy_reply(struct pool_postspawn_native_request *r,uint64_t at,const void *reply,uint64_t n) {
    if((n && !reply) || at>PS_LIMIT || n>PS_LIMIT-at)return POOL_INVALID;
    if(at+n>r->work.capacity && ps_map_grow(&r->work,at+n,PS_LIMIT))return PS_RESOURCE;
    ps_copy(r->work.data+at,reply,n);return 0;
}
static uint64_t ps_action(struct pool_postspawn_native_request *r) {
    if(!ps_span(r->work.capacity,256,128))return POOL_INVALID;
    uint64_t a[16];ps_copy(a,r->work.data+256,sizeof(a));
    if(a[0]!=PS_EFFECT || !a[1] || a[2]<1 || a[2]>16 || a[4] || a[5] || a[10] || a[11] ||
        a[12] || a[13] || a[14] || a[15] || !ps_span(r->work.capacity,a[6],a[7]))return POOL_INVALID;
    const struct pool_owned_child_capability *c=r->child;
    const struct pool_postspawn_scheduler *s=&r->scheduler;
    uint64_t value=0,n=0,rc=0,frame[4]={0};const void *reply=NULL;
    struct pool_native_result identity={0};
    r->wait_permitted=0;
    if(a[2]==1 || a[2]==2 || a[2]==4) {
        if(a[3] || a[6] || a[7] || a[8] || a[9])return POOL_INVALID;
        value=a[2]==1?s->is_cancelled(s->context):a[2]==2?s->is_stopped(s->context):(uint64_t)ps_syscall(107,0,0,0,0,0,0);
        if(value>(a[2]==4?UINT64_C(4294967295):1))return POOL_INVALID;
    }else if(a[2]==3) {
        if(a[3] || a[6] || a[7] || a[8]!=672 || a[9]!=16)return POOL_INVALID;
        if(ps_clock(frame,frame+1))return POOL_INVALID;
        reply=frame;n=16;
    }else if(a[2]==5) {
        if(a[3]<1 || a[3]>2 || a[6]!=672 || a[7]!=16 || a[8] || a[9] || r->selection || r->lock_attempted || r->locked)return POOL_INVALID;
        uint64_t lo=ps_word(r->work.data+672),hi=ps_word(r->work.data+680);
        r->selection=a[3];
        value=s->selection_new(s->context,r,a[3],lo,hi);
        if(value)return ps_transport(value);
    }else if(a[2]==6) {
        if(a[3] || a[6] || a[7] || a[8] || a[9] || !r->selection)return POOL_INVALID;
        value=s->selection_drop(s->context,r);
        if(value)return ps_transport(value);
        r->selection=0;
    }else if(a[2]>=7 && a[2]<=10) {
        if(a[6] || a[7] || a[8] || a[9] || !r->selection || r->locked ||
            (a[2]!=10 && a[3]) || (a[2]==10 && (a[3]>1 || (r->selection==1 && a[3]))))return POOL_INVALID;
        if(a[2]==7)value=s->poll_budget(s->context,r);
        else if(a[2]==8)value=s->cancel_poll(s->context,r);
        else if(a[2]==9)value=s->stop_poll(s->context,r);
        else value=s->timer_poll(s->context,r,a[3]);
        if(value>1)return POOL_INVALID;
        if((a[2]==7 || a[2]==10) && value==0)r->wait_permitted=1;
    }else if(a[2]==11) {
        if(a[3] || a[6] || a[7] || a[8] || a[9] || r->selection!=2 || r->locked)return POOL_INVALID;
        r->lock_attempted=1;value=c->lock_poll(c->context,r);
        if(value>1)return ps_transport(value);
        if(value==0)r->locked=1;
    }else if(a[2]==12) {
        if(a[3] || a[6] || a[7] || a[8] || a[9] || !r->lock_attempted || r->selection)return POOL_INVALID;
        value=c->cancel_lock(c->context,r);
        if(value)return ps_transport(value);
        r->locked=0;r->lock_attempted=0;
    }else if(a[2]==13) {
        if(a[3] || a[6] || a[7] || a[8] || a[9] || r->selection!=2 || r->locked)return POOL_INVALID;
        value=c->has_budget(c->context);if(value>1)return POOL_INVALID;
    }else if(a[2]==14) {
        if(a[3] || a[6] || a[7] || a[8]!=640 || a[9]!=32 || !r->locked || !r->lock_attempted || r->selection)return POOL_INVALID;
        value=c->try_wait(c->context,r,frame);
        if(value)return ps_transport(value);
        if(!ps_wait_frame(frame))return POOL_INVALID;
        if(frame[0]==1){rc=runtime_pool_owned_child_postspawn_reaped_native(r->owner);if(rc)return ps_transport(rc);}
        reply=frame;n=32;
    }else if(a[2]==15) {
        if(a[3] || a[6] || a[7] || a[9] || a[8]<8192 || a[8]!=ps_word(r->work.data+160) || !r->locked || r->selection)return POOL_INVALID;
        value=runtime_pool_process_identity_native(&r->images->identity,r->anchor,c->pid,&identity);
        if(value){rc=ps_transport(value);goto finish;}
        if(!ps_owned_result(&identity) || !ps_identity_frame(identity.bytes,identity.extent)){rc=POOL_INVALID;goto finish;}
        reply=identity.bytes;n=identity.extent;
    }else {
        if(a[3] || a[6]!=768 || a[7]!=16 || a[8]!=4096 || a[9] || !r->locked || r->selection)return POOL_INVALID;
        value=ps_pure(r,r->work.data+a[6],a[7],&reply,&n);
        if(value>=UINT64_C(0xffffff00)){rc=ps_transport(value);goto finish;}
    }
    if(reply){rc=ps_copy_reply(r,a[8],reply,n);if(rc)goto finish;}
    if(!ps_equal(r->work.data+256,a,sizeof(a))){rc=POOL_INVALID;goto finish;}
    ps_put(r->work.data+256,PS_ACK);ps_put(r->work.data+336,value);ps_put(r->work.data+344,n);
finish:
    if(identity.allocation.base){uint64_t freed=runtime_pool_process_identity_result_free_native(&identity);if(!rc)rc=freed;}
    return rc;
}

uint64_t runtime_pool_postspawn_new_native(pool_image policy,struct pool_owned_child_native *owner,
    const struct pool_postspawn_scheduler *s,const struct pool_native_result *initial,
    const void *expected,uint64_t expected_n,uint64_t ssh_dev,uint64_t ssh_ino,
    uint64_t deadline_low,uint64_t deadline_high,struct pool_postspawn_native_request **out) {
    if(!out)return POOL_INVALID;
    *out=NULL;
    if(!policy || !owner || !s || !s->context || !s->is_cancelled || !s->is_stopped || !s->selection_new ||
        !s->selection_drop || !s->poll_budget || !s->cancel_poll || !s->stop_poll || !s->timer_poll ||
        !ps_owned_result(initial) || !ps_identity_frame(initial->bytes,initial->extent) || ps_word(initial->bytes+8) ||
        (expected_n && !expected) || initial->extent>PS_LIMIT-96 || expected_n>PS_LIMIT-96-initial->extent)return POOL_INVALID;
    const struct pool_owned_child_images *images=NULL;
    struct hia_runtime_statx_native_anchor *anchor=NULL;
    const struct pool_owned_child_capability *child=NULL;uint64_t present=0;
    uint64_t rc=runtime_pool_owned_child_postspawn_loan_native(owner,&images,&anchor,&child,&present);
    if(rc)return ps_transport(rc);
    struct pool_map map={0};struct pool_postspawn_native_request *r=NULL;
    if(!images || !anchor || !child || present>1){rc=POOL_INVALID;goto failed;}
    if(ps_map_grow(&map,sizeof(*r),sizeof(*r))){rc=PS_RESOURCE;goto failed;}
    r=(void *)map.data;r->self=(uint64_t)(uintptr_t)r;r->magic=PS_MAGIC;r->allocation=map;
    r->policy=policy;r->owner=owner;r->images=images;r->anchor=anchor;r->child=child;r->scheduler=*s;r->loan=1;
    uint64_t n=96+initial->extent+expected_n;
    if(ps_map_grow(&r->input,n,n) || ps_map_grow(&r->output,4096,PS_LIMIT)){rc=PS_RESOURCE;goto failed;}
    unsigned char *p=r->input.data;
    ps_put(p,PS_REQUEST);ps_put(p+8,child->pid);ps_put(p+16,present);ps_put(p+24,ssh_dev);ps_put(p+32,ssh_ino);
    ps_put(p+40,deadline_low);ps_put(p+48,deadline_high);ps_put(p+56,initial->extent);ps_put(p+64,expected_n);
    ps_copy(p+96,initial->bytes,initial->extent);ps_copy(p+96+initial->extent,expected,expected_n);
    if(ps_map_readonly(&r->input)){rc=PS_RESOURCE;goto failed;}
    *out=r;return 0;
failed:
    if(r){ps_map_drop(&r->input);ps_map_drop(&r->output);}ps_map_drop(&map);
    {uint64_t released=runtime_pool_owned_child_postspawn_release_native(owner);if(released)return ps_transport(released);}
    return rc;
}
static int ps_final_frame(struct pool_postspawn_native_request *r,uint64_t *extent) {
    const unsigned char *p=r->output.data;
    if(r->output.capacity<128 || ps_word(p)!=PS_RESPONSE || ps_word(p+8)>1 || ps_word(p+16)>1 ||
        ps_word(p+32)>4 || ps_word(p+40)>4095 || ps_word(p+64)>8 || !ps_word(p+56))return 0;
    for(unsigned i=72;i<128;i+=8)if(ps_word(p+i))return 0;
    uint64_t identity=ps_word(p+24),diagnostic=ps_word(p+48),origin=ps_word(p+32),error=ps_word(p+40),kind=ps_word(p+64);
    if(identity>r->output.capacity-128 || diagnostic>r->output.capacity-128-identity)return 0;
    *extent=128+identity+diagnostic;
    if(ps_word(p+8)==0) {
        if(origin || error || diagnostic || kind || (!identity && ps_word(p+16)!=1))return 0;
        return !identity || (ps_identity_frame(p+128,identity) && ps_word(p+136)==0);
    }
    if(!origin || !diagnostic || identity || ps_word(p+16))return 0;
    if(origin==3)return kind>0 && ((kind==1)==(error!=0));
    if(kind)return 0;
    return origin==2?error>0:error==0;
}
uint64_t runtime_pool_postspawn_poll_native(struct pool_postspawn_native_request *r) {
    uint64_t rc=ps_enter(r);if(rc)return rc;
    if(r->dropped || r->poisoned){rc=POOL_INVALID;goto done;}
    if(r->ready){rc=128;goto done;}
    r->wait_permitted=0;
    for(;;) {
        uint64_t code=r->policy(r->input.data,r->input.capacity,r->output.data,r->output.capacity,r->work.data,r->work.capacity);
        if(code==POOL_GROW) {
            const unsigned char *p=r->output.data;
            if(ps_word(p)!=PS_GROW || ps_word(p+24)){rc=POOL_INVALID;break;}
            uint64_t kind=ps_word(p+8),need=ps_word(p+16);struct pool_map *m=kind==1?&r->work:kind==2?&r->output:NULL;
            if(!m || need<=m->capacity || need>PS_LIMIT){rc=POOL_INVALID;break;}
            if(ps_map_grow(m,need,PS_LIMIT)){rc=PS_RESOURCE;break;}
        }else if(code==POOL_CALL){rc=ps_action(r);if(rc)break;}
        else if(code==PS_WAIT) {
            rc=r->wait_permitted && r->selection && !r->locked?PS_WAIT:POOL_INVALID;break;
        }else if(code==128) {
            uint64_t n=0;
            if(r->selection || r->lock_attempted || r->locked || !ps_final_frame(r,&n)){rc=POOL_INVALID;break;}
            if(ps_map_readonly(&r->output)){rc=PS_RESOURCE;break;}
            r->ready=1;r->extent=n;rc=128;break;
        }else {rc=ps_transport(code);break;}
    }
    if(rc!=PS_WAIT && !r->ready)r->poisoned=1;
done:
    ps_leave(r);return rc;
}
uint64_t runtime_pool_postspawn_result_native(const struct pool_postspawn_native_request *r,const void **out,uint64_t *n) {
    if(out)*out=NULL;
    if(n)*n=0;
    if(!out || !n || !ps_valid(r) || !r->ready || r->dropped || r->poisoned || atomic_load_explicit(&r->busy,memory_order_acquire))return POOL_INVALID;
    *out=r->output.data;*n=r->extent;return 128;
}
static uint64_t ps_drop(struct pool_postspawn_native_request *r) {
    if(r->dropped)return 0;
    if(r->selection) {
        uint64_t rc=r->scheduler.selection_drop(r->scheduler.context,r);
        if(rc)return ps_transport(rc);
        r->selection=0;
    }
    if(r->lock_attempted) {
        uint64_t rc=r->child->cancel_lock(r->child->context,r);
        if(rc)return ps_transport(rc);
        r->lock_attempted=0;r->locked=0;
    }
    r->dropped=1;return 0;
}
uint64_t runtime_pool_postspawn_drop_native(struct pool_postspawn_native_request *r) {
    uint64_t rc=ps_enter(r);if(rc)return rc;rc=ps_drop(r);ps_leave(r);return rc;
}
uint64_t runtime_pool_postspawn_free_native(struct pool_postspawn_native_request *r) {
    uint64_t rc=ps_enter(r);if(rc)return rc;
    rc=ps_drop(r);if(rc){ps_leave(r);return rc;}
    rc=runtime_pool_owned_child_postspawn_release_native(r->owner);
    if(rc){ps_leave(r);return ps_transport(rc);}
    r->loan=0;
    struct pool_map self=r->allocation;
    ps_map_drop(&r->input);ps_map_drop(&r->work);ps_map_drop(&r->output);ps_map_drop(&r->pure_work);ps_map_drop(&r->pure_output);ps_map_drop(&self);
    return 0;
}
