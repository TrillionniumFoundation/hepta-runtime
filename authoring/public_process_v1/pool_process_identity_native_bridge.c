// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
/* Original /proc identity I/O is driven entirely by the HIA continuation. */
#define pc_syscall pi_syscall
#define pc_copy pi_copy
#define pc_zero pi_zero
#define pc_equal pi_equal
#define pc_word pi_word
#define pc_put pi_put
#define pc_span pi_span
#define pc_cstring pi_cstring
#define pc_map_drop pi_map_drop
#define pc_map_grow pi_map_grow
#define pc_map_readonly pi_map_readonly
#define pc_clock pi_clock
#define pc_metadata_frame pi_metadata_frame
#define pc_metadata_stamp pi_metadata_stamp
#define pc_result_take pi_result_take
#define pc_result_free pi_result_free
#include "pool_process_identity_native_bridge.h"

#define PI_REQUEST UINT64_C(0x31303051494f5048)
#define PI_RESPONSE UINT64_C(0x31303052494f5048)
#define PI_EFFECT UINT64_C(0x31303058494f5048)
#define PI_ACK UINT64_C(0x31303041494f5048)
#define PI_GROW UINT64_C(0x3230305357524748)
#define PI_RESOURCE UINT64_C(0xfffffffc)
#define PI_LIMIT UINT64_C(0x7fffffffffffffff)
#define PI_ACTION 256

struct pi_invocation {
    struct pool_process_identity_images images;
    struct hia_runtime_statx_native_anchor *anchor;
    struct pool_map work, pure_work, pure_output;
    uint64_t fd, effects, reads, bytes_read;
#ifdef HIA_POOL_PROCESS_IDENTITY_OBSERVED
    pool_process_identity_observer observer;
    void *context;
#endif
};
static int pi_empty(const struct pool_native_result *out) {
    if (out == NULL) return 0;
    const unsigned char *p=(const void *)out;
    for (uint64_t i=0;i<sizeof(*out);++i) if(p[i]) return 0;
    return 1;
}
static void pi_observe(struct pi_invocation *c,uint64_t stage,const uint64_t *action,void *data,uint64_t bytes) {
#ifdef HIA_POOL_PROCESS_IDENTITY_OBSERVED
    if(c->observer)c->observer(c->context,stage,action,data,bytes);
#else
    (void)c;(void)stage;(void)action;(void)data;(void)bytes;
#endif
}
static uint64_t pi_close(struct pi_invocation *c) {
    uint64_t token=c->fd;c->fd=0;
    if(token==0 || token>UINT64_C(2147483648))return POOL_INVALID;
    return (uint64_t)pi_syscall(3,(long)token-1,0,0,0,0,0);
}
static int pi_owned(const struct pi_invocation *c,uint64_t token) {
    return token!=0 && token<=UINT64_C(2147483648) && token==c->fd;
}
static uint64_t pi_pure(struct pi_invocation *c,const void *input,uint64_t bytes,const void **reply,uint64_t *extent) {
    if(c->pure_work.capacity<65536 && pi_map_grow(&c->pure_work,65536,PI_LIMIT))return PI_RESOURCE;
    if(c->pure_output.capacity<4096 && pi_map_grow(&c->pure_output,4096,PI_LIMIT))return PI_RESOURCE;
    pi_zero(c->pure_work.data,c->pure_work.capacity);
    for(;;){
        uint64_t code=c->images.error_text(input,bytes,c->pure_output.data,c->pure_output.capacity,c->pure_work.data,c->pure_work.capacity);
        if(code==POOL_GROW){
            const unsigned char *p=c->pure_output.data;
            if(pi_word(p)!=PI_GROW || pi_word(p+24))return POOL_INVALID;
            uint64_t kind=pi_word(p+8),need=pi_word(p+16);
            struct pool_map *m=kind==1?&c->pure_work:kind==2?&c->pure_output:NULL;
            if(m==NULL || need<=m->capacity)return POOL_INVALID;
            if(pi_map_grow(m,need,PI_LIMIT))return PI_RESOURCE;
            continue;
        }
        if(code>=UINT64_C(0xffffff00) || code>c->pure_output.capacity)return POOL_INVALID;
        *reply=c->pure_output.data;*extent=code;return code;
    }
}
static uint64_t pi_copy_reply(struct pi_invocation *c,uint64_t at,const void *reply,uint64_t bytes) {
    if((reply==NULL && bytes) || at>PI_LIMIT || bytes>PI_LIMIT-at)return POOL_INVALID;
    if(at+bytes>c->work.capacity && pi_map_grow(&c->work,at+bytes,PI_LIMIT))return PI_RESOURCE;
    pi_copy(c->work.data+at,reply,bytes);return 0;
}
static uint64_t pi_action(struct pi_invocation *c) {
    if(!pi_span(c->work.capacity,PI_ACTION,128))return POOL_INVALID;
    uint64_t a[16];pi_copy(a,c->work.data+PI_ACTION,sizeof(a));
    if(a[0]!=PI_EFFECT || a[1]==0 || a[2]<1 || a[2]>7 || a[5] || a[10] || a[11] || a[12] || a[13] || a[14] || a[15])return POOL_INVALID;
    if(!pi_span(c->work.capacity,a[6],a[7]))return POOL_INVALID;
    uint64_t value=0,extent=0;unsigned char *input=c->work.data+a[6];
    const void *reply=NULL;uint64_t metadata[28];pi_zero(metadata,sizeof(metadata));
    pi_observe(c,0,a,input,a[7]);
    if(a[2]==1){
        if(c->fd || a[3] || a[4]!=524288 || a[8] || a[9] || !pi_cstring(input,a[7]))return POOL_INVALID;
        long fd=pi_syscall(257,-100,(long)input,524288,0666,0,0);value=(uint64_t)fd;
        if(fd>=0){
            if(fd>2147483647){(void)pi_syscall(3,fd,0,0,0,0,0);return POOL_INVALID;}
            c->fd=(uint64_t)fd+1;value=c->fd;
        }
    }else if(a[2]==2 || a[2]==6){
        if(a[9]!=224)return POOL_INVALID;
        if(a[2]==2){
            if(!pi_owned(c,a[3]) || a[4] || a[6] || a[7])return POOL_INVALID;
            value=runtime_statx_metadata_native(c->images.metadata,c->anchor,0,(int)(a[3]-1),NULL,0,metadata,sizeof(metadata));
        }else{
            if(a[3] || a[4]!=1 || !pi_cstring(input,a[7]))return POOL_INVALID;
            value=runtime_statx_metadata_native(c->images.metadata,c->anchor,1,-100,input,a[7]-1,metadata,sizeof(metadata));
        }
        if(value!=224)return value==PI_RESOURCE?PI_RESOURCE:POOL_INVALID;
        reply=metadata;extent=224;
    }else if(a[2]==3){
        if(!pi_owned(c,a[3]) || a[4] || a[6] || a[7] || a[9]>PI_LIMIT || !pi_span(c->work.capacity,a[8],a[9]))return POOL_INVALID;
        long ret=pi_syscall(0,(long)a[3]-1,(long)(c->work.data+a[8]),(long)a[9],0,0,0);value=(uint64_t)ret;
        c->reads++;
        if(ret>=0){if((uint64_t)ret>a[9])return POOL_INVALID;extent=(uint64_t)ret;c->bytes_read+=extent;}
    }else if(a[2]==4){
        if(!pi_owned(c,a[3]) || a[4] || a[6] || a[7] || a[8] || a[9])return POOL_INVALID;
        value=pi_close(c);
    }else if(a[2]==5){
        if(a[3] || a[4]<1 || a[4]>3 || a[6] || a[7] || a[8]<4096 || a[8]>PI_LIMIT || a[9]==0 || a[9]>PI_LIMIT-a[8])return POOL_INVALID;
        if(a[8]+a[9]>c->work.capacity){
            long rc=pi_map_grow(&c->work,a[8]+a[9],PI_LIMIT);
            if(rc){
                if(a[4]==3)return PI_RESOURCE;
                value=(uint64_t)-12;
            }
        }
    }else{
        if(a[3] || a[4] || a[7]!=16 || a[9])return POOL_INVALID;
        value=pi_pure(c,input,a[7],&reply,&extent);
        if(value>=UINT64_C(0xffffff00))return value;
    }
    if(reply){
        pi_observe(c,1,a,(void *)reply,extent);
        uint64_t rc=pi_copy_reply(c,a[8],reply,extent);if(rc)return rc;
    }else{
        uint64_t pair[2]={value,extent};pi_observe(c,1,a,pair,sizeof(pair));value=pair[0];extent=pair[1];
    }
    if(!pi_equal(c->work.data+PI_ACTION,a,sizeof(a)))return POOL_INVALID;
    pi_put(c->work.data+PI_ACTION,PI_ACK);pi_put(c->work.data+PI_ACTION+80,value);pi_put(c->work.data+PI_ACTION+88,extent);
    c->effects++;return 0;
}
static uint64_t pi_result_extent(const struct pool_map *result,uint64_t code) {
    if(code!=128 || result->capacity<128)return 0;
    const unsigned char *p=result->data;uint64_t outcome=pi_word(p+8),kind=pi_word(p+16),error=pi_word(p+24);
    uint64_t argv=pi_word(p+64),diagnostic=pi_word(p+72);
    if(pi_word(p)!=PI_RESPONSE || outcome>1 || kind>8 || error>4095 || pi_word(p+40)>UINT64_C(4294967295))return 0;
    for(unsigned i=80;i<128;i+=8)if(pi_word(p+i))return 0;
    if(outcome==0){if(kind || error || diagnostic)return 0;}
    else{
        if(kind==0 || diagnostic==0 || argv || (kind==1)!=(error!=0))return 0;
        for(unsigned i=32;i<64;i+=8)if(pi_word(p+i))return 0;
    }
    if(argv>result->capacity-128 || diagnostic>result->capacity-128-argv)return 0;
    return 128+argv+diagnostic;
}
static uint64_t pi_run(const struct pool_process_identity_images *images,struct hia_runtime_statx_native_anchor *anchor,
    uint64_t pid,struct pool_native_result *out,void (*observer)(void *,uint64_t,const uint64_t *,void *,uint64_t),void *context) {
    if(images==NULL || images->identity==NULL || images->metadata==NULL || images->error_text==NULL || pid>UINT64_C(4294967295) ||
       !pi_empty(out) || hia_runtime_statx_native_validate(anchor)!=0)return POOL_INVALID;
    struct pi_invocation c={0};c.images=*images;c.anchor=anchor;
#ifdef HIA_POOL_PROCESS_IDENTITY_OBSERVED
    c.observer=observer;c.context=context;
#else
    (void)observer;(void)context;
#endif
    uint64_t input[4]={PI_REQUEST,pid,0,0};struct pool_map result={0};uint64_t rc=PI_RESOURCE;
    if(pi_map_grow(&result,128,PI_LIMIT))goto done;
    for(;;){
        uint64_t code=c.images.identity(input,sizeof(input),result.data,result.capacity,c.work.data,c.work.capacity);
        if(code==POOL_GROW){
            if(result.capacity<32 || pi_word(result.data)!=PI_GROW || pi_word(result.data+24)){rc=POOL_INVALID;break;}
            uint64_t kind=pi_word(result.data+8),need=pi_word(result.data+16);
            struct pool_map *target=kind==1?&c.work:kind==2?&result:NULL;
            if(target==NULL || need<=target->capacity){rc=POOL_INVALID;break;}
            if(pi_map_grow(target,need,PI_LIMIT)){rc=PI_RESOURCE;break;}
            continue;
        }
        if(code==POOL_CALL){rc=pi_action(&c);if(rc)break;continue;}
        if(code==PI_RESOURCE){rc=PI_RESOURCE;break;}
        uint64_t extent=pi_result_extent(&result,code);
        if(!extent || c.fd){rc=POOL_INVALID;break;}
        if(pi_map_readonly(&result)){rc=PI_RESOURCE;break;}
        out->extent=extent;out->effects=c.effects;out->reads=c.reads;out->bytes_read=c.bytes_read;
        pi_result_take(out,&result);rc=0;break;
    }
done:
    if(c.fd)(void)pi_close(&c);
    pi_map_drop(&c.work);pi_map_drop(&c.pure_work);pi_map_drop(&c.pure_output);pi_map_drop(&result);return rc;
}
uint64_t runtime_pool_process_identity_native(const struct pool_process_identity_images *images,
    struct hia_runtime_statx_native_anchor *anchor,uint64_t pid,struct pool_native_result *out) {
    return pi_run(images,anchor,pid,out,NULL,NULL);
}
uint64_t runtime_pool_process_identity_result_free_native(struct pool_native_result *out) {return pi_result_free(out);}
#ifdef HIA_POOL_PROCESS_IDENTITY_OBSERVED
uint64_t runtime_pool_process_identity_observed_native(const struct pool_process_identity_images *images,
    struct hia_runtime_statx_native_anchor *anchor,uint64_t pid,struct pool_native_result *out,
    pool_process_identity_observer observer,void *context) {return pi_run(images,anchor,pid,out,observer,context);}
#endif
