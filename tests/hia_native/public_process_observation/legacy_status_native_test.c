/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * TEST ONLY. Direct SSH capture and monotonic samples are explicit endpoints.
 * The real legacy operation, full status HIA, installed/env helper capability,
 * actual sealed helper children, registry and all continuation carriers execute.
 * The callbacks below run only on the calling test thread, never a raw worker.
 */
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "observation_legacy_status_owner_native_bridge.h"
#include "observation_legacy_status_operation_native_bridge.h"
#include "observation_legacy_status_helpers_native_bridge.h"
#include "observation_status_helpers_native_bridge.h"
#include "helper_process_native_bridge.h"

struct fixture {
    const void *capture;uint64_t capture_bytes,pending,seconds,nanos;
    int64_t clock_result,start_error,poll_error,reset_error,drop_error,environment_error;
};
struct captured {void *bytes;uint64_t extent,low,high;};
static const struct fixture *samples;
static uint64_t sample_count,sample_index,active,polls,calls[7];
static struct captured *captured;
static const void *environment;
static uint64_t environment_bytes,environment_count;
static uint64_t hub[256];
static const int64_t *clock_rows;
static uint64_t clock_count,clock_index;
typedef void (*trace_fn)(void *,const void *,const void *,uint64_t,const void *,uint64_t);
static trace_fn observer;

static void clear_captures(void) {
    if (captured) {for(uint64_t i=0;i<sample_count;i++)free(captured[i].bytes);free(captured);}
    captured=0;
}
int legacy_status_test_configure(const struct fixture *s,uint64_t count,
    const void *env,uint64_t env_bytes,uint64_t env_count) {
    if(active||count>10000||(!s&&count)||(!env&&env_bytes))return 1;
    clear_captures();samples=s;sample_count=count;sample_index=0;polls=0;
    if(count){captured=calloc(count,sizeof(*captured));if(!captured)return 1;}
    environment=env;environment_bytes=env_bytes;environment_count=env_count;
    memset(calls,0,sizeof(calls));memset(hub,0,sizeof(hub));hub[0]=UINT64_C(0x3142554848535248);
    return 0;
}
void *legacy_status_test_hub(void){return hub;}
uint64_t legacy_status_test_stats(uint64_t index){return index<7?calls[index]:UINT64_MAX;}
const void *legacy_status_test_command(uint64_t index,uint64_t *size,uint64_t *low,uint64_t *high){
    if(index>=sample_count||!size||!low||!high)return 0;
    const struct captured *c=captured+index;*size=c->extent;*low=c->low;*high=c->high;return c->bytes;
}
int64_t hia_observation_clock_test(uint64_t clock,void *out){
    calls[0]++;if(clock!=1||!out||sample_index>=sample_count)return -EIO;
    const struct fixture *s=samples+sample_index;
    ((uint64_t *)out)[0]=s->seconds;((uint64_t *)out)[1]=s->nanos;return s->clock_result;
}
int64_t runtime_observation_direct_environment_native(void *owner,const void **out,uint64_t *n,uint64_t *count){
    calls[1]++;if(owner!=hub||!out||!n||!count||sample_index>=sample_count)return -EINVAL;
    if(samples[sample_index].environment_error)return samples[sample_index].environment_error;
    *out=environment;*n=environment_bytes;*count=environment_count;return 0;
}
int64_t runtime_observation_direct_start_native(void *request,void *owner,const void *raw,uint64_t size,uint64_t low,uint64_t high){
    calls[2]++;if(!request||owner!=hub||!raw||size<64||active||sample_index>=sample_count)return -EINVAL;
    struct captured *c=captured+sample_index;if(c->bytes||c->extent)return -EPROTO;
    c->bytes=malloc(size);if(!c->bytes)return -ENOMEM;memcpy(c->bytes,raw,size);c->extent=size;c->low=low;c->high=high;
    const struct fixture *s=samples+sample_index;
    if(s->start_error)return s->start_error;
    ((uint64_t *)request)[224/8]=(uintptr_t)s->capture;
    ((uint64_t *)request)[232/8]=s->capture_bytes;((uint64_t *)request)[448/8]=s->capture_bytes;
    active=1;polls=0;return 0;
}
int64_t runtime_observation_direct_poll_native(void *request){
    calls[3]++;if(!request||!active||sample_index>=sample_count)return -EINVAL;
    const struct fixture *s=samples+sample_index;if(s->poll_error)return s->poll_error;
    return polls++<s->pending?1:0;
}
int64_t runtime_observation_direct_drop_native(void *request){
    calls[4]++;if(!request||sample_index>=sample_count)return -EINVAL;
    return samples[sample_index].drop_error;
}
int64_t runtime_observation_direct_reset_native(void *request){
    calls[5]++;if(!request||sample_index>=sample_count)return -EINVAL;
    if(samples[sample_index].reset_error)return samples[sample_index].reset_error;
    memset(request,0,4096);active=0;sample_index++;return 0;
}
void legacy_status_test_failures(int64_t drop,int64_t reset){
    /* A fault-release control uses separately writable test fixture storage. */
    if(sample_index<sample_count){((struct fixture *)samples)[sample_index].drop_error=drop;
        ((struct fixture *)samples)[sample_index].reset_error=reset;}
}
void legacy_status_test_trace(trace_fn f){observer=f;}
void hia_observation_status_trace_test(void *owner,const void *trace,const void *input,uint64_t n,const void *out,uint64_t extent){
    if(observer)observer(owner,trace,input,n,out,extent);
}
int64_t hia_status_clock_test(uint64_t clock,void *out){
    if(clock!=1||!out||clock_index>=clock_count)return -EIO;
    const int64_t *row=clock_rows+3*clock_index++;if(row[0])return row[0];memcpy(out,row+1,16);return 0;
}
int legacy_status_test_clock(const int64_t *rows,uint64_t count){
    if((!rows&&count)||count>10000)return 1;
    clock_rows=rows;clock_count=count;clock_index=0;return 0;
}
uint64_t legacy_status_test_clock_used(void){return clock_index;}
int legacy_status_test_clear(void){
    if(active)return 1;
    clear_captures();samples=0;sample_count=sample_index=0;
    clock_rows=0;clock_count=clock_index=0;environment=0;environment_bytes=environment_count=0;observer=0;return 0;
}
void *legacy_status_test_cap5_new(hia_legacy_status_owner_image image,void **cell){
    return runtime_observation_status_helpers_new(image,cell);
}
uint64_t legacy_status_test_cap5_free(void *cap){return runtime_observation_status_helpers_free(cap);}
void *legacy_status_test_registry_new(const struct hia_helper_images *images){return runtime_helper_registry_new_native(images);}
uint32_t legacy_status_test_registry_snapshot(void *p,struct hia_helper_snapshot *out){return runtime_helper_snapshot_native(p,out);}
uint32_t legacy_status_test_registry_free(void *p){return runtime_helper_registry_free_native(p);}
void *legacy_status_test_operation_new(const struct hia_legacy_status_operation_images *images){
    return runtime_observation_legacy_status_operation_new_native(images,hub);
}
uint32_t legacy_status_test_operation_free(void *p){return runtime_observation_legacy_status_operation_free_native(p);}
void *legacy_status_api_new(const struct hia_legacy_status_owner_images *images,void *cap,void *registry,void *operation,void **cell){
    return runtime_observation_legacy_status_owner_new_native(images,cap,registry,operation,cell);
}
uint32_t legacy_status_api_start(void *p,const void *in,uint64_t n){return runtime_observation_legacy_status_owner_start_native(p,in,n);}
uint32_t legacy_status_api_poll(void *p,struct hia_legacy_status_owner_view *v){return runtime_observation_legacy_status_owner_poll_native(p,v);}
uint32_t legacy_status_api_result(void *p,void *out,uint64_t n,uint64_t *used){return runtime_observation_legacy_status_owner_result_native(p,out,n,used);}
uint32_t legacy_status_api_trace(void *p,struct hia_legacy_status_owner_trace *v){return runtime_observation_legacy_status_owner_trace_native(p,v);}
uint32_t legacy_status_api_drop(void *p){return runtime_observation_legacy_status_owner_drop_native(p);}
uint32_t legacy_status_api_reset(void *p){return runtime_observation_legacy_status_owner_reset_native(p);}
uint32_t legacy_status_api_free(void *p){return runtime_observation_legacy_status_owner_free_native(p);}
uint32_t legacy_status_api_clock(const void *p,uint64_t n,void *out,uint64_t cap){
    return runtime_observation_legacy_status_clock_native(p,n,out,cap);
}
