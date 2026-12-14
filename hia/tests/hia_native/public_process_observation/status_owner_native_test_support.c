/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * TEST ONLY. The snapshot endpoint and monotonic samples are controlled.
 * The status owner, status5 capability, original startup C and native helper
 * execute their actual implementations. No callback runs on a raw helper thread.
 */
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "observation_status_owner_native_bridge.h"
#include "observation_status_helpers_native_bridge.h"
#include "helper_process_native_bridge.h"
#define WAIT UINT32_C(0xffffffdf)
#define INVALID UINT32_C(0xffffffff)

struct operation_view { const void *bytes;uint64_t extent,code; };
struct sample { const void *bytes;uint64_t extent,code,pending; };
struct operation {
    struct sample *samples;
    uint64_t count,index,active,polls,starts,drops,resets;
    unsigned char *last_input;
    uint64_t last_size;
};
static struct operation endpoint;
static const int64_t *clock_rows;
static uint64_t clock_count,clock_index;
typedef void (*trace_fn)(void *,const void *,const void *,uint64_t,const void *,uint64_t);
static trace_fn observer;

void status_owner_test_trace(trace_fn function) { observer=function; }
void hia_observation_status_trace_test(void *owner,const void *trace,const void *input,
    uint64_t bytes,const void *output,uint64_t extent)
{
    if (observer) observer(owner,trace,input,bytes,output,extent);
}
int64_t hia_status_clock_test(uint64_t clock,void *out)
{
    if (clock!=1 || !out || clock_index>=clock_count) return -EIO;
    const int64_t *row=clock_rows+3*clock_index++;
    if (row[0]) return row[0];
    memcpy(out,row+1,16);
    return 0;
}
int status_owner_test_clock(const int64_t *rows,uint64_t count)
{
    if ((!rows && count) || count>10000) return 1;
    clock_rows=rows;clock_count=count;clock_index=0;
    return 0;
}
uint64_t status_owner_test_clock_used(void) { return clock_index; }
void *status_owner_test_operation(const struct sample *samples,uint64_t count)
{
    if (endpoint.active || count>10000 || (!samples && count)) return 0;
    free(endpoint.samples);free(endpoint.last_input);
    memset(&endpoint,0,sizeof(endpoint));
    if (count) {
        endpoint.samples=malloc(count*sizeof(*samples));
        if (!endpoint.samples) return 0;
        memcpy(endpoint.samples,samples,count*sizeof(*samples));
    }
    endpoint.count=count;
    return &endpoint;
}
uint32_t runtime_observation_native_operation_start_native(void *pointer,const void *in,uint64_t bytes)
{
    struct operation *p=pointer;
    if (p!=&endpoint || p->active || !in || !bytes || p->index>=p->count) return INVALID;
    unsigned char *copy=malloc(bytes);
    if (!copy) return UINT32_C(0xfffffffc);
    memcpy(copy,in,bytes);free(p->last_input);p->last_input=copy;p->last_size=bytes;
    p->active=1;p->polls=0;p->starts++;
    return 0;
}
uint32_t runtime_observation_native_operation_poll_native(void *pointer,struct operation_view *view)
{
    struct operation *p=pointer;
    if (p!=&endpoint || !view || !p->active || p->index>=p->count) return INVALID;
    memset(view,0,sizeof(*view));
    struct sample *sample=p->samples+p->index;
    if (p->polls++<sample->pending) return WAIT;
    view->bytes=sample->bytes;view->extent=sample->extent;view->code=sample->code;
    return (uint32_t)sample->code;
}
uint32_t runtime_observation_native_operation_drop_native(void *pointer)
{
    struct operation *p=pointer;
    if (p!=&endpoint || !p->active) return INVALID;
    p->active=2;p->drops++;
    return 0;
}
uint32_t runtime_observation_native_operation_reset_native(void *pointer)
{
    struct operation *p=pointer;
    if (p!=&endpoint || !p->active || (p->active==1 && p->polls<=p->samples[p->index].pending)) return INVALID;
    p->active=0;p->index++;p->resets++;
    return 0;
}
uint64_t status_owner_test_operation_stats(uint64_t *out,uint64_t n)
{
    if (!out || n<7) return 0;
    const uint64_t values[]={endpoint.count,endpoint.index,endpoint.active,endpoint.starts,
        endpoint.polls,endpoint.drops,endpoint.resets};
    memcpy(out,values,sizeof(values));return 7;
}
const void *status_owner_test_last_input(uint64_t *bytes)
{
    if (!bytes) return 0;
    *bytes=endpoint.last_size;
    return endpoint.last_input;
}
int status_owner_test_endpoint_free(void)
{
    if (endpoint.active) return 1;
    free(endpoint.samples);free(endpoint.last_input);memset(&endpoint,0,sizeof(endpoint));
    clock_rows=0;clock_count=clock_index=0;observer=0;return 0;
}
void *status_owner_api_new(const struct hia_status_owner_images *images,void *cap,
    void *registry,void *operation,void **cell)
{ return runtime_observation_status_owner_new_native(images,cap,registry,operation,cell); }
uint32_t status_owner_api_start(void *p,const void *in,uint64_t n)
{ return runtime_observation_status_owner_start_native(p,in,n); }
uint32_t status_owner_api_poll(void *p,struct hia_status_owner_view *view)
{ return runtime_observation_status_owner_poll_native(p,view); }
uint32_t status_owner_api_result(void *p,void *out,uint64_t n,uint64_t *used)
{ return runtime_observation_status_owner_result_native(p,out,n,used); }
uint32_t status_owner_api_trace(void *p,struct hia_status_owner_trace *trace)
{ return runtime_observation_status_owner_trace_native(p,trace); }
uint32_t status_owner_api_drop(void *p) { return runtime_observation_status_owner_drop_native(p); }
uint32_t status_owner_api_reset(void *p) { return runtime_observation_status_owner_reset_native(p); }
uint32_t status_owner_api_free(void *p) { return runtime_observation_status_owner_free_native(p); }
uint32_t status_owner_api_clock(const void *in,uint64_t n,void *out,uint64_t cap)
{ return runtime_observation_status_clock_native(in,n,out,cap); }
void *status_owner_cap_new(hia_status_owner_image image,void **cell)
{ return runtime_observation_status_helpers_new(image,cell); }
uint64_t status_owner_cap_free(void *cap) { return runtime_observation_status_helpers_free(cap); }
void *status_owner_registry_new(const struct hia_helper_images *images)
{ return runtime_helper_registry_new_native(images); }
uint32_t status_owner_registry_snapshot(void *p,struct hia_helper_snapshot *out)
{ return runtime_helper_snapshot_native(p,out); }
uint32_t status_owner_registry_shutdown(void *p,void *out,uint64_t n,uint64_t *used)
{ return runtime_helper_shutdown_native(p,out,n,used); }
uint32_t status_owner_registry_free(void *p) { return runtime_helper_registry_free_native(p); }
