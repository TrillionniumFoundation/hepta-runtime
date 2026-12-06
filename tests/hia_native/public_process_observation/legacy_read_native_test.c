// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Qualification-only actor/environment endpoint. It is never production input.
#include "observation_legacy_read_native_bridge.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct fixture {
    const void *capture; uint64_t capture_bytes,pending,seconds,nanos;
    int64_t clock_result,start_error,poll_error,reset_error,drop_error,environment_error;
    const void *environment; uint64_t environment_bytes,environment_count;
};
static struct fixture configured;
static uint64_t calls[7],deadline[2];
static unsigned char *command;
static uint64_t command_bytes;
static uint64_t hub[256];
static void *selected_hub;
static uint64_t high_image(const void *s,uint64_t n,void *o,uint64_t cap,void *w,uint64_t size) {
    (void)s;(void)n;(void)o;(void)cap;(void)w;(void)size;
    calls[6]++;return (UINT64_C(1)<<32)|UINT64_C(0xfffffffe);
}
hia_runtime_byte_image legacy_read_test_high_image(void) { return high_image; }

int legacy_read_fixture(const struct fixture *value) {
    if (!value) return -1;
    configured=*value;
    memset(calls,0,sizeof(calls)); memset(deadline,0,sizeof(deadline));
    free(command);command=NULL;command_bytes=0;
    memset(hub,0,sizeof(hub));hub[0]=UINT64_C(0x3142554848535248);
    selected_hub=hub;return 0;
}
void *legacy_read_test_hub(void) { return selected_hub; }
uint64_t legacy_read_test_stats(uint64_t index) { return index<7?calls[index]:UINT64_MAX; }
const void *legacy_read_test_command(uint64_t *size,uint64_t *low,uint64_t *high) {
    *size=command_bytes;*low=deadline[0];*high=deadline[1];return command;
}
int64_t hia_observation_clock_test(uint64_t clock,void *result) {
    calls[0]++; if(clock!=1||!result)return -22;
    ((uint64_t *)result)[0]=configured.seconds;((uint64_t *)result)[1]=configured.nanos;
    return configured.clock_result;
}
int64_t runtime_observation_direct_environment_native(void *owner,const void **bytes,uint64_t *size,uint64_t *count) {
    calls[1]++; if(owner!=selected_hub||!bytes||!size||!count)return -22;
    if(configured.environment_error)return configured.environment_error;
    *bytes=configured.environment;*size=configured.environment_bytes;*count=configured.environment_count;return 0;
}
int64_t runtime_observation_direct_start_native(void *request,void *owner,const void *raw,uint64_t size,uint64_t low,uint64_t high) {
    calls[2]++;if(!request||owner!=selected_hub||!raw||size<64)return -22;
    if(command||command_bytes)return -71;
    command=malloc(size);if(!command)return -12;memcpy(command,raw,size);command_bytes=size;
    deadline[0]=low;deadline[1]=high;
    if(configured.start_error)return configured.start_error;
    ((uint64_t *)request)[224/8]=(uintptr_t)configured.capture;
    ((uint64_t *)request)[232/8]=configured.capture_bytes;
    ((uint64_t *)request)[448/8]=configured.capture_bytes;return 0;
}
int64_t runtime_observation_direct_poll_native(void *request) {
    calls[3]++;if(!request)return -22;
    if(configured.poll_error)return configured.poll_error;
    if(configured.pending){configured.pending--;return 1;}return 0;
}
int64_t runtime_observation_direct_drop_native(void *request) {
    calls[4]++;return request?configured.drop_error:-22;
}
int64_t runtime_observation_direct_reset_native(void *request) {
    calls[5]++;if(!request)return -22;
    if(configured.reset_error)return configured.reset_error;
    memset(request,0,4096);return 0;
}
void legacy_read_test_failures(int64_t drop,int64_t reset) { configured.drop_error=drop;configured.reset_error=reset; }
void legacy_read_test_bad_hub(void) { hub[0]=0; }
uint64_t legacy_read_test_owner_word(void *owner,uint64_t offset) {
    return owner&&offset%8==0&&offset<8192?*(uint64_t *)((char *)owner+offset):UINT64_MAX;
}
void *legacy_read_api_new(const struct hia_legacy_read_images *images,void *owner) {
    return runtime_observation_legacy_read_new_native(images,owner);
}
uint32_t legacy_read_api_start(struct hia_legacy_read *p,const void *s,uint64_t n) { return runtime_observation_legacy_read_start_native(p,s,n); }
uint32_t legacy_read_api_poll(struct hia_legacy_read *p,struct hia_legacy_read_view *v) { return runtime_observation_legacy_read_poll_native(p,v); }
uint32_t legacy_read_api_result(struct hia_legacy_read *p,void *s,uint64_t n,uint64_t *used) { return runtime_observation_legacy_read_result_native(p,s,n,used); }
uint32_t legacy_read_api_trace(struct hia_legacy_read *p,struct hia_legacy_read_trace *v) { return runtime_observation_legacy_read_trace_native(p,v); }
uint32_t legacy_read_api_drop(struct hia_legacy_read *p) { return runtime_observation_legacy_read_drop_native(p); }
uint32_t legacy_read_api_reset(struct hia_legacy_read *p) { return runtime_observation_legacy_read_reset_native(p); }
uint32_t legacy_read_api_free(struct hia_legacy_read *p) { return runtime_observation_legacy_read_free_native(p); }
extern uint64_t runtime_observation_monotonic_native(const void *,uint64_t,void *,uint64_t);
uint64_t legacy_read_real_clock(const void *p,uint64_t n,void *o,uint64_t m) { return runtime_observation_monotonic_native(p,n,o,m); }
