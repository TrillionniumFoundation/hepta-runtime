// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
/* Execute only the closed actions of Core HIA. Original validation HIA owns
 * leases, completion/drop, worker acceptance, stop and every file-read phase. */
#include "pool_core_verification_native_bridge.h"
#include <stdatomic.h>

#define CV_MAGIC UINT64_C(0x31504356434f5048)
#define CV_REQUEST_MAGIC UINT64_C(0x31525156434f5048)
#define CV_WIRE UINT64_C(0x3130305156435048)
#define CV_REPLY UINT64_C(0x3130305256435048)
#define CV_EFFECT UINT64_C(0x3130305856435048)
#define CV_ACK UINT64_C(0x3130304156435048)
#define CV_GROW UINT64_C(0x3230305357524748)
#define CV_PROFILE UINT64_C(0x31305043504f5048)
#define CV_AGENT UINT64_C(0x31305253414f5048)
#define CV_VALIDATION UINT64_C(0x31303052564f5048)
#define CV_RESOURCE UINT64_C(0xfffffffc)
#define CV_BUSY UINT64_C(0xfffffff9)
#define CV_WAIT UINT64_C(0xffffffdf)
#define CV_LIMIT UINT64_C(0x7fffffffffffffff)

struct pool_core_verification_native {
    uint64_t self,magic;
    struct pool_map allocation,view;
    struct pool_core_verification_images images;
    const struct pool_profile_native *profile;
    struct pool_private_root_native *root;
    struct hia_runtime_statx_native_anchor *anchor;
    _Atomic uint64_t *stop;
    struct pool_validation_native_serial *serial;
    struct pool_core_select_capability select;
    struct runtime_pool_validation_native_owner *validation;
    uint64_t owner_tid,agent_at,agent_bytes;
    _Atomic uint64_t requests,bound;
    _Atomic uint32_t binding;
    unsigned char identity[192];
};
struct pool_core_verification_request {
    uint64_t self,magic;
    struct pool_map allocation,input,work,output;
    struct pool_core_verification_native *core;
    struct pool_agent_native_request *agent;
    struct runtime_pool_validation_native_handle ticket;
    uint64_t has_ticket,ready,extent,dropped,poisoned,operation;
    _Atomic uint32_t busy;
};
static int cv_valid(const struct pool_core_verification_native *c) {
    return c && c->self==(uint64_t)(uintptr_t)c && c->magic==CV_MAGIC &&
        c->allocation.data==(const void *)c && c->validation && c->profile && c->root && c->anchor && c->stop;
}
static int cv_request_valid(const struct pool_core_verification_request *r) {
    return r && r->self==(uint64_t)(uintptr_t)r && r->magic==CV_REQUEST_MAGIC &&
        r->allocation.data==(const void *)r && cv_valid(r->core);
}
static uint64_t cv_enter(struct pool_core_verification_request *r) {
    if(!cv_request_valid(r))return POOL_INVALID;
    uint32_t expected=0;
    return atomic_compare_exchange_strong_explicit(&r->busy,&expected,1,memory_order_acquire,memory_order_relaxed)?0:CV_BUSY;
}
static void cv_leave(struct pool_core_verification_request *r) {atomic_store_explicit(&r->busy,0,memory_order_release);}
static int cv_owned(const struct pool_native_result *r) {
    const struct pool_map *m=&r->allocation;
    return r->self==(uint64_t)(uintptr_t)r && r->magic==UINT64_C(0x313053524f504348) &&
        m->base && (uintptr_t)m->base%4096==0 && m->mapped>=12288 && m->mapped%4096==0 &&
        (uintptr_t)m->base<=UINTPTR_MAX-m->mapped && m->capacity<=m->mapped-8192 &&
        m->data==m->base+m->mapped-4096-m->capacity && r->bytes==m->data && r->extent<=m->capacity;
}
static int cv_profile_result(const struct pool_native_result *r) {
    if(!cv_owned(r) || r->extent<256 || r->extent>2097152 || pc_word(r->bytes)!=CV_PROFILE ||
        pc_word(r->bytes+8)>1 || pc_word(r->bytes+16)!=r->extent-256)return 0;
    for(unsigned i=24;i<256;i+=8)if(pc_word(r->bytes+i))return 0;
    return (pc_word(r->bytes+8)==0)==(r->extent==256);
}
static int cv_check_profile(void *context,const struct runtime_pool_validation_native_call *call,
    struct runtime_pool_validation_native_error *error,uint64_t mode) {
    struct pool_core_verification_native *c=context;
    if(!cv_valid(c) || call->stop!=c->stop)return 22;
    struct pool_native_result out={0};
    uint64_t rc=runtime_pool_profile_verify_native(c->profile,mode,call->deadline_low,call->deadline_high,
        (const uint64_t *)call->stop,&out);
    int code=71;
    if(rc==0 && cv_profile_result(&out))
        code=runtime_pool_validation_native_error_copy(error,pc_word(out.bytes+8),out.bytes+256,out.extent-256);
    if(out.allocation.base && runtime_pool_profile_result_free_native(&out)!=0)code=71;
    return code;
}
static int cv_worker_full(void *c,const struct runtime_pool_validation_native_call *call,struct runtime_pool_validation_native_error *e) {
    return cv_check_profile(c,call,e,2);
}
static int cv_owner_full(void *c,const struct runtime_pool_validation_native_call *call,struct runtime_pool_validation_native_error *e) {
    return cv_check_profile(c,call,e,2);
}
static int cv_owner_boundary(void *c,const struct runtime_pool_validation_native_call *call,struct runtime_pool_validation_native_error *e) {
    return cv_check_profile(c,call,e,3);
}
static int cv_validation_event(const struct runtime_pool_validation_native_event *e) {
    return e && e->bytes && e->extent>=96 && e->extent<UINT64_C(0xffffff00) &&
        pc_word(e->bytes)==CV_VALIDATION && pc_word(e->bytes+48)==e->extent-96;
}
static uint64_t cv_copy(struct pool_core_verification_request *r,const uint64_t *a,const void *p,uint64_t n) {
    if((n && p==NULL) || n>a[9] || !pc_span(r->work.capacity,a[8],n))return POOL_INVALID;
    pc_copy(r->work.data+a[8],p,n);return 0;
}
static uint64_t cv_action(struct pool_core_verification_request *r) {
    uint64_t a[16];pc_copy(a,r->work.data+256,sizeof(a));
    if(a[0]!=CV_EFFECT || a[1]==0 || a[2]<1 || a[2]>14 || a[5] || a[10] || a[11] || a[12] || a[13] || a[14] || a[15] ||
        !pc_span(r->work.capacity,a[6],a[7]) || !pc_span(r->work.capacity,a[8],a[9]))return POOL_INVALID;
    struct pool_core_verification_native *c=r->core;
    uint64_t value=0,n=0,rc=0;
    const void *p=NULL;
    struct pool_native_result child={0};
    struct runtime_pool_validation_native_event event={0};
    uint64_t clock[2];
    if(a[2]==1) {
        if(a[3]!=1 || a[4] || a[6] || a[7])return POOL_INVALID;
        value=runtime_pool_profile_verify_native(c->profile,1,0,0,NULL,&child);
        if(value || !cv_profile_result(&child)){rc=value?value:POOL_INVALID;goto done;}
        p=child.bytes;n=child.extent;
    } else if(a[2]==2) {
        if(a[3] || a[4] || a[6] || a[7])return POOL_INVALID;
        value=runtime_pool_private_root_verify_native(c->root,&child);
        if(value || !cv_owned(&child)){rc=value?value:POOL_INVALID;goto done;}
        p=child.bytes;n=child.extent;
    } else if(a[2]==3) {
        if(a[3] || a[4] || a[6] || a[7] || a[9]!=16)return POOL_INVALID;
        if(pc_clock(&clock[0],&clock[1]))return CV_RESOURCE;
        p=clock;n=16;
    } else if(a[2]==4) {
        if(a[3] || a[4] || a[7]!=64+c->agent_bytes || a[9]!=4288)return POOL_INVALID;
        const void *wire=r->work.data+a[6];
        if(r->agent==NULL) {
            rc=runtime_pool_agent_snapshot_new_native(&c->images.agent,c->anchor,wire,a[7],&r->agent);
            if(rc)return rc;
            if(r->agent==NULL)return POOL_INVALID;
        }
        value=runtime_pool_agent_snapshot_poll_native(r->agent);
        if(value!=CV_WAIT) {
            if(value<192 || value>4288)return value>=UINT64_C(0xffffff00)?value:POOL_INVALID;
            uint64_t borrowed=runtime_pool_agent_snapshot_result_native(r->agent,&p,&n);
            if(borrowed!=value || n!=value || p==NULL)return POOL_INVALID;
        }
    } else if(a[2]>=5 && a[2]<=8) {
        if(a[6] || a[7] || (a[2]!=5 && (a[3] || a[4])))return POOL_INVALID;
        int code=0;
        if(a[2]==5) {
            if(r->has_ticket)return POOL_INVALID;
            struct runtime_pool_validation_native_work work={c,cv_worker_full,cv_owner_full,cv_owner_boundary,NULL};
            code=runtime_pool_validation_native_submit(c->validation,&work,a[3],a[4],&r->ticket,&event);
            if(code==0 && cv_validation_event(&event)) {
                uint64_t status=pc_word(event.bytes+16),op=pc_word(event.bytes+8);
                if(op==1 && status==2)r->has_ticket=1;
                else if(op==13 && status==1) {
                    /* The failed executor has completed and frozen its lease,
                     * but the registry still owns the caller's error ticket.
                     * Preserve that full op13 result while retiring the caller. */
                    r->has_ticket=1;
                    struct runtime_pool_validation_native_event retired={0};
                    code=runtime_pool_validation_native_drop(c->validation,r->ticket,&retired);
                    if(code==0 && cv_validation_event(&retired) &&
                        pc_word(retired.bytes+8)==4 && pc_word(retired.bytes+16)==7 &&
                        (pc_word(retired.bytes+24)&4))r->has_ticket=0;
                    runtime_pool_validation_native_event_free(&retired);
                    if(code || r->has_ticket){rc=code?CV_RESOURCE:POOL_INVALID;goto done;}
                } else if(op!=1 || status!=1){rc=POOL_INVALID;goto done;}
            }
        } else if(a[2]==6) {
            if(!r->has_ticket)return POOL_INVALID;
            code=runtime_pool_validation_native_poll(c->validation,r->ticket,&event);
            if(code==0 && cv_validation_event(&event) && pc_word(event.bytes+16)==1)r->has_ticket=0;
        } else if(a[2]==7) {
            if(!r->has_ticket)return POOL_INVALID;
            code=runtime_pool_validation_native_finish(c->validation,r->ticket,&event);
            if(code==0 && cv_validation_event(&event))r->has_ticket=0;
        } else code=runtime_pool_validation_native_freeze(c->validation,&event);
        if(code || !cv_validation_event(&event)){rc=code?CV_RESOURCE:POOL_INVALID;goto done;}
        p=event.bytes;n=event.extent;
    } else if(a[2]==9) {
        if(a[3] || a[4] || a[6] || a[7] || a[8] || a[9])return POOL_INVALID;
        value=c->select.start_branch(c->select.context);
        if(value>1)return POOL_INVALID;
    } else if(a[2]==10) {
        if(a[3] || a[4] || a[6] || a[7] || a[8] || a[9])return POOL_INVALID;
        value=atomic_load_explicit(c->stop,memory_order_acquire);
        if(value>1)return POOL_INVALID;
    } else if(a[2]==11) {
        if(a[3] || a[4] || a[6] || a[7] || a[8] || a[9])return POOL_INVALID;
        if(r->agent){value=runtime_pool_agent_snapshot_free_native(r->agent);if(value)return value;r->agent=NULL;}
    } else if(a[2]==12) {
        if(a[3] || a[4] || a[7]!=192 || a[8] || a[9] || r->operation!=0)return POOL_INVALID;
        const unsigned char *identity=r->work.data+a[6];
        if(pc_word(identity)!=CV_AGENT || pc_word(identity+8)!=0 || pc_word(identity+24)!=0)return POOL_INVALID;
        if(atomic_load_explicit(&c->bound,memory_order_acquire))value=1;
        else {pc_copy(c->identity,identity,192);atomic_store_explicit(&c->bound,1,memory_order_release);}
    } else if(a[2]==13) {
        if(a[3] || a[4] || a[6] || a[7] || a[8] || a[9])return POOL_INVALID;
        value=c->select.poll_budget(c->select.context);
        if(value>1)return POOL_INVALID;
    } else {
        if(a[3] || a[4] || a[6] || a[7] || a[9]!=192)return POOL_INVALID;
        value=atomic_load_explicit(&c->bound,memory_order_acquire);
        if(value>1)return POOL_INVALID;
        if(value){p=c->identity;n=192;}
    }
    rc=cv_copy(r,a,p,n);
    if(!rc){pc_put(r->work.data+256,CV_ACK);pc_put(r->work.data+336,value);pc_put(r->work.data+344,n);}
done:
    if(child.allocation.base){uint64_t freed=pc_result_free(&child);if(!rc)rc=freed;}
    if(event.bytes)runtime_pool_validation_native_event_free(&event);
    return rc;
}

uint64_t runtime_pool_core_verification_new_native(const struct pool_core_verification_images *images,
    const struct pool_profile_native *profile,struct pool_private_root_native *root,
    struct hia_runtime_statx_native_anchor *anchor,_Atomic uint64_t *stop,struct pool_validation_native_serial *serial,
    const struct pool_core_select_capability *select,struct pool_core_verification_native **result) {
    if(result==NULL)return POOL_INVALID;
    *result=NULL;
    if(images==NULL || profile==NULL || root==NULL || anchor==NULL || stop==NULL || (uintptr_t)stop%8 ||
        atomic_load_explicit(stop,memory_order_acquire)>1 || !pool_validation_native_serial_valid(serial) ||
        select==NULL || select->poll_budget==NULL || select->start_branch==NULL || hia_runtime_statx_native_validate(anchor)!=0 ||
        runtime_pool_private_root_core_identity_native(root,profile,anchor)!=0)return POOL_INVALID;
    const pool_image *ip=(const void *)images;
    for(unsigned i=0;i<sizeof(*images)/sizeof(pool_image);++i)if(ip[i]==NULL)return POOL_INVALID;
    const void *view=NULL;uint64_t bytes=0;
    uint64_t rc=runtime_pool_profile_view_native(profile,&view,&bytes);
    if(rc || view==NULL || bytes<256 || bytes>2097152)return rc?rc:POOL_INVALID;
    const unsigned char *p=view;
    if(pc_word(p)!=CV_PROFILE || pc_word(p+8) || pc_word(p+16))return POOL_INVALID;
    uint64_t cursor=256,agent_at=0,agent_bytes=0;
    for(unsigned i=0;i<4;++i) {
        uint64_t n=pc_word(p+32+i*8);if(n>4096 || !pc_span(bytes,cursor,n))return POOL_INVALID;
        if(i==2){agent_at=cursor;agent_bytes=n;}cursor+=n;
    }
    if(pc_word(p+192)!=bytes-cursor)return POOL_INVALID;
    for(unsigned i=200;i<256;i+=8)if(pc_word(p+i))return POOL_INVALID;
    struct pool_map map={0};
    if(pc_map_grow(&map,sizeof(struct pool_core_verification_native),sizeof(struct pool_core_verification_native)))return CV_RESOURCE;
    struct pool_core_verification_native *c=(void *)map.data;
    c->self=(uint64_t)(uintptr_t)c;c->magic=CV_MAGIC;c->allocation=map;c->images=*images;
    c->profile=profile;c->root=root;c->anchor=anchor;c->stop=stop;c->serial=serial;c->select=*select;
    c->owner_tid=(uint64_t)pc_syscall(186,0,0,0,0,0,0);c->agent_at=agent_at;c->agent_bytes=agent_bytes;
    if(c->owner_tid==0 || c->owner_tid>=POOL_ERROR_MIN || pc_map_grow(&c->view,bytes,2097152)){rc=CV_RESOURCE;goto fail;}
    pc_copy(c->view.data,p,bytes);if(pc_map_readonly(&c->view)){rc=CV_RESOURCE;goto fail;}
    c->validation=runtime_pool_validation_native_create(images->validation,stop,serial);
    if(c->validation==NULL){rc=CV_RESOURCE;goto fail;}
    *result=c;return 0;
fail:
    pc_map_drop(&c->view);pc_map_drop(&map);return rc;
}

uint64_t runtime_pool_core_verification_start_native(struct pool_core_verification_native *c,
    uint64_t operation,uint64_t low,uint64_t high,struct pool_core_verification_request **result) {
    if(result==NULL)return POOL_INVALID;
    *result=NULL;
    if(!cv_valid(c) || operation>3 || (operation==0 && (low || high)))return POOL_INVALID;
    uint32_t expected=0;
    if(operation==0 && !atomic_compare_exchange_strong_explicit(&c->binding,&expected,1,memory_order_acquire,memory_order_relaxed))return CV_BUSY;
    uint64_t count=atomic_load_explicit(&c->requests,memory_order_relaxed);
    do {if(count==UINT64_MAX){if(operation==0)atomic_store_explicit(&c->binding,0,memory_order_release);return CV_RESOURCE;}}
    while(!atomic_compare_exchange_weak_explicit(&c->requests,&count,count+1,memory_order_acq_rel,memory_order_relaxed));
    struct pool_map map={0};struct pool_core_verification_request *r=NULL;uint64_t rc=CV_RESOURCE;
    if(pc_map_grow(&map,sizeof(*r),sizeof(*r)))goto fail;
    r=(void *)map.data;r->self=(uint64_t)(uintptr_t)r;r->magic=CV_REQUEST_MAGIC;r->allocation=map;r->core=c;r->operation=operation;
    uint64_t bound=atomic_load_explicit(&c->bound,memory_order_acquire),n=128+c->agent_bytes+bound*192;
    if(bound>1 || pc_map_grow(&r->input,n,4416) || pc_map_grow(&r->work,512,4259840) || pc_map_grow(&r->output,256,2097216))goto fail;
    pc_put(r->input.data,CV_WIRE);pc_put(r->input.data+8,operation);pc_put(r->input.data+16,low);pc_put(r->input.data+24,high);
    pc_put(r->input.data+32,bound);pc_put(r->input.data+40,c->owner_tid);pc_put(r->input.data+72,c->agent_bytes);pc_put(r->input.data+80,bound*192);
    pc_copy(r->input.data+128,c->view.data+c->agent_at,c->agent_bytes);
    if(bound)pc_copy(r->input.data+128+c->agent_bytes,c->identity,192);
    if(pc_map_readonly(&r->input))goto fail;
    *result=r;return 0;
fail:
    if(r){pc_map_drop(&r->input);pc_map_drop(&r->work);pc_map_drop(&r->output);}
    pc_map_drop(&map);atomic_fetch_sub_explicit(&c->requests,1,memory_order_acq_rel);
    if(operation==0)atomic_store_explicit(&c->binding,0,memory_order_release);
    return rc;
}
uint64_t runtime_pool_core_verification_poll_native(struct pool_core_verification_request *r) {
    uint64_t rc=cv_enter(r);if(rc)return rc;
    if(r->dropped || r->poisoned){rc=POOL_INVALID;goto done;}
    if(r->ready){rc=r->extent;goto done;}
    for(;;) {
        uint64_t code=r->core->images.core(r->input.data,r->input.capacity,r->output.data,r->output.capacity,r->work.data,r->work.capacity);
        if(code==POOL_GROW) {
            const unsigned char *p=r->output.data;
            if(pc_word(p)!=CV_GROW || pc_word(p+24)){rc=POOL_INVALID;break;}
            uint64_t kind=pc_word(p+8),need=pc_word(p+16);
            struct pool_map *target=kind==1?&r->work:kind==2?&r->output:NULL;
            uint64_t maximum=kind==1?4259840:2097216;
            if(target==NULL || need<=target->capacity || need>maximum){rc=POOL_INVALID;break;}
            if(pc_map_grow(target,need,maximum)){rc=CV_RESOURCE;break;}
        } else if(code==POOL_CALL) {
            rc=cv_action(r);if(rc)break;
        } else if(code==CV_WAIT) {rc=CV_WAIT;break;}
        else {
            const unsigned char *p=r->output.data;
            if(code<64 || code>=UINT64_C(0xffffff00) || code>r->output.capacity || pc_word(p)!=CV_REPLY ||
                pc_word(p+8)!=r->operation || pc_word(p+16)>2 || pc_word(p+24)>1 || pc_word(p+32)!=code-64 ||
                pc_word(p+48) || pc_word(p+56) || (pc_word(p+16)==0)!=(code==64) || r->agent || r->has_ticket) {rc=POOL_INVALID;break;}
            r->ready=1;r->extent=code;rc=code;break;
        }
    }
    if(rc!=CV_WAIT && !r->ready)r->poisoned=1;
done:
    cv_leave(r);return rc;
}
uint64_t runtime_pool_core_verification_result_native(const struct pool_core_verification_request *r,const void **p,uint64_t *n) {
    if(p)*p=NULL;
    if(n)*n=0;
    if(p==NULL || n==NULL || !cv_request_valid(r) || !r->ready || r->dropped || r->poisoned ||
        atomic_load_explicit(&r->busy,memory_order_acquire))return POOL_INVALID;
    *p=r->output.data;*n=r->extent;return r->extent;
}
static uint64_t cv_drop(struct pool_core_verification_request *r) {
    if(r->dropped)return 0;
    if(r->has_ticket) {
        struct runtime_pool_validation_native_event event={0};
        int code=runtime_pool_validation_native_drop(r->core->validation,r->ticket,&event);
        if(code || !cv_validation_event(&event)){runtime_pool_validation_native_event_free(&event);return CV_RESOURCE;}
        r->has_ticket=0;runtime_pool_validation_native_event_free(&event);
    }
    if(r->agent){uint64_t rc=runtime_pool_agent_snapshot_free_native(r->agent);if(rc)return rc;r->agent=NULL;}
    r->dropped=1;return 0;
}
uint64_t runtime_pool_core_verification_drop_native(struct pool_core_verification_request *r) {
    uint64_t rc=cv_enter(r);if(rc)return rc;rc=cv_drop(r);cv_leave(r);return rc;
}
uint64_t runtime_pool_core_verification_free_request_native(struct pool_core_verification_request *r) {
    uint64_t rc=cv_enter(r);if(rc)return rc;rc=cv_drop(r);if(rc){cv_leave(r);return rc;}
    struct pool_core_verification_native *c=r->core;uint64_t operation=r->operation;struct pool_map self=r->allocation;
    pc_map_drop(&r->input);pc_map_drop(&r->work);pc_map_drop(&r->output);pc_map_drop(&self);
    atomic_fetch_sub_explicit(&c->requests,1,memory_order_acq_rel);
    if(operation==0)atomic_store_explicit(&c->binding,0,memory_order_release);
    return 0;
}
uint64_t runtime_pool_core_verification_snapshot_native(struct pool_core_verification_native *c,uint64_t *active,uint64_t *stopped) {
    if(active)*active=0;
    if(stopped)*stopped=0;
    if(active==NULL || stopped==NULL || !cv_valid(c))return POOL_INVALID;
    struct runtime_pool_validation_native_event event={0};
    int code=runtime_pool_validation_native_snapshot(c->validation,&event);
    uint64_t rc=POOL_INVALID;
    if(code==0 && cv_validation_event(&event) && event.extent==96 && pc_word(event.bytes+8)==12 && pc_word(event.bytes+16)==0) {
        *active=pc_word(event.bytes+56);*stopped=pc_word(event.bytes+24)&1;rc=0;
    }
    runtime_pool_validation_native_event_free(&event);return rc;
}
int runtime_pool_core_verification_wake_fd_native(const struct pool_core_verification_native *c) {
    return cv_valid(c)?runtime_pool_validation_native_wake_descriptor(c->validation):-1;
}
uint64_t runtime_pool_core_verification_free_native(struct pool_core_verification_native *c) {
    if(!cv_valid(c))return POOL_INVALID;
    if(atomic_load_explicit(&c->requests,memory_order_acquire))return CV_BUSY;
    int code=runtime_pool_validation_native_destroy(c->validation);
    if(code)return code==16?CV_BUSY:CV_RESOURCE;
    struct pool_map self=c->allocation;pc_map_drop(&c->view);pc_map_drop(&self);return 0;
}
