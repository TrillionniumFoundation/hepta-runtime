/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Test-only clock, preparation view and actor endpoint transcript. No SSH,
 * fork, installed release, actor thread or production authorization is created.
 * The real operation/materialize/command/result/Value/error images execute.
 * Actual direct start and original read poll/reset/drop remain linked intact.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef uint64_t (*image_fn)(const void *,uint64_t,void *,uint64_t,void *,uint64_t);
struct release_images { image_fn project,capture,sha256,error; };
struct prepare_images { image_fn prepare,admission,wire;struct release_images release; };
struct release_view { const void *bytes;uint64_t count,epoch,role; };
struct prepare_trace { uint64_t sequence,child,code,file_effects; };
struct fixture {
    const void *prepared;uint64_t prepared_bytes;
    const void *image;uint64_t image_bytes,epoch;
    const void *environment;uint64_t environment_bytes,environment_count;
    uint64_t seconds,nanoseconds,clock_errno;
    const void *stdout_bytes;uint64_t stdout_count;
    const void *stderr_bytes;uint64_t stderr_count;
    uint64_t exit_status,reason,error,pending;
    int64_t submit_error,capture_error,release_error;
};
struct stats {
    uint64_t clocks,preparations,submits,captures,releases;
    uint64_t options[8],command_bytes,input_bytes,active,bad,alignment;
};
static struct fixture configured;
static struct stats observed;
static uint64_t hub[512],actor[16];
static unsigned char *command_copy,*input_copy,*prepare_copy;
static uint64_t prepare_bytes,pending_left;
extern const unsigned char operation_test_actor_table[];

static uint64_t magic(const char *s){uint64_t v;memcpy(&v,s,8);return v;}
static uint64_t word(const void *p,size_t at){uint64_t v;memcpy(&v,(const unsigned char *)p+at,8);return v;}
static void *copy(const void *p,uint64_t n){void *v=malloc((size_t)(n?n:1));if(v&&n)memcpy(v,p,(size_t)n);return v;}

/* Exactly the original view-storage ABI. This C belongs to the test process. */
void *view_allocate(uint64_t n){
    if(!n||n>SIZE_MAX-4096)return (void *)(intptr_t)-ENOMEM;
    void *p=mmap(NULL,(size_t)n+4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(p==MAP_FAILED)return (void *)(intptr_t)-errno;
    if(mprotect((unsigned char *)p+n,4096,PROT_NONE)){
        int e=errno;munmap(p,(size_t)n+4096);return (void *)(intptr_t)-e;
    }
    return p;
}
void *view_resize(void *old,uint64_t old_size,uint64_t n){
    void *p=view_allocate(n);if((intptr_t)p<0)return p;
    if(old_size)memcpy(p,old,(size_t)old_size);
    if(old&&munmap(old,(size_t)old_size+4096)){observed.bad++;}
    return p;
}

int operation_test_configure(const struct fixture *f){
    if(observed.active)return -1;
    free(command_copy);free(input_copy);free(prepare_copy);
    command_copy=input_copy=prepare_copy=NULL;prepare_bytes=0;
    configured=*f;memset(&observed,0,sizeof observed);memset(hub,0,sizeof hub);
    hub[0]=magic("HRSHHUB1");hub[1]=(uintptr_t)operation_test_actor_table;hub[3]=(uintptr_t)actor;
    hub[12]=(uintptr_t)f->environment;hub[13]=f->environment_bytes;
    hub[14]=f->environment_bytes;hub[15]=f->environment_count;
    pending_left=f->pending;return 0;
}
void *operation_test_hub(void){return hub;}
void *operation_test_cache(void){return &configured;}
const struct stats *operation_test_stats(void){return &observed;}
const unsigned char *operation_test_command(uint64_t *n){*n=observed.command_bytes;return command_copy;}
const unsigned char *operation_test_input(uint64_t *n){*n=observed.input_bytes;return input_copy;}
const unsigned char *operation_test_preparation(uint64_t *n){*n=prepare_bytes;return prepare_copy;}
void operation_test_release_error(int64_t value){configured.release_error=value;}
void operation_test_capture_error(int64_t value){configured.capture_error=value;}
void operation_test_set_pending(uint64_t value){pending_left=value;}
void operation_test_cleanup(void){
    free(command_copy);free(input_copy);free(prepare_copy);
    command_copy=input_copy=prepare_copy=NULL;
}

int64_t hia_observation_clock_test(int id,int64_t *ts){
    observed.clocks++;
    if(id!=1){observed.bad++;return -EINVAL;}
    if(configured.clock_errno)return -(int64_t)configured.clock_errno;
    ts[0]=(int64_t)configured.seconds;ts[1]=(int64_t)configured.nanoseconds;return 0;
}

#ifndef OPERATION_TEST_ACTUAL_PREPARE
uint32_t runtime_observation_prepare_text(const struct prepare_images *images,void *cache,
    const void *in,uint64_t n,void *out,uint64_t capacity,struct release_view *view,
    struct prepare_trace *trace,uint64_t trace_capacity,uint64_t *trace_used){
    (void)trace;(void)trace_capacity;
    observed.preparations++;
    if(!images||!images->prepare||cache!=&configured||!in||!out||!view||!trace_used){
        observed.bad++;return UINT32_MAX;
    }
    free(prepare_copy);prepare_copy=copy(in,n);prepare_bytes=n;
    if(!prepare_copy)return UINT32_C(0xfffffffc);
    memset(view,0,sizeof *view);*trace_used=24;
    if(capacity<configured.prepared_bytes)return UINT32_C(0xfffffffe);
    memcpy(out,configured.prepared,(size_t)configured.prepared_bytes);
    if(configured.prepared_bytes>=64&&!word(configured.prepared,8))
        *view=(struct release_view){configured.image,configured.image_bytes,configured.epoch,2};
    return (uint32_t)configured.prepared_bytes;
}
#endif

void *operation_test_actor_start(void *a,void *b){(void)a;(void)b;return actor;}
int64_t operation_test_actor_submit(void *owner,const void *command,uint64_t cn,
    const void *input,uint64_t in,const uint64_t *options){
    observed.submits++;
    if(owner!=actor||observed.active){observed.bad++;return -EINVAL;}
    free(command_copy);free(input_copy);command_copy=copy(command,cn);input_copy=copy(input,in);
    if(!command_copy||!input_copy)return -ENOMEM;
    observed.command_bytes=cn;observed.input_bytes=in;memcpy(observed.options,options,64);
    if(configured.submit_error)return configured.submit_error;
    observed.active=1;return (int64_t)(uintptr_t)&configured;
}
int64_t operation_test_actor_capture(uint64_t handle,uint64_t *out){
    observed.captures++;
    if(handle!=(uintptr_t)&configured||!observed.active){observed.bad++;return -EINVAL;}
    if(configured.capture_error)return configured.capture_error;
    if(pending_left){--pending_left;return 1;}
    memset(out,0,96);out[0]=magic("HSSRES01");out[1]=96;
    if(configured.reason){out[2]=1;out[3]=configured.reason;out[4]=configured.error;}
    else{
        out[5]=configured.exit_status;out[6]=(uintptr_t)configured.stdout_bytes;out[7]=configured.stdout_count;
        out[8]=(uintptr_t)configured.stderr_bytes;out[9]=configured.stderr_count;
    }
    return 0;
}
int64_t operation_test_actor_release(uint64_t handle){
    observed.releases++;
    if(handle!=(uintptr_t)&configured||!observed.active){observed.bad++;return -EINVAL;}
    if(configured.release_error)return configured.release_error;
    observed.active=0;return 0;
}
int64_t operation_test_actor_shutdown(void *owner){(void)owner;return 0;}
int64_t operation_test_actor_join(void *owner){(void)owner;return 0;}

/* Table thunk records the true SysV entry stack without a C prologue. */
void operation_test_actor_alignment(uint64_t n){observed.alignment=n;}

/* Public test wrappers expose the hidden production ABI without changing it. */
extern void *runtime_observation_native_operation_new_native(const void *,void *,void *);
extern uint32_t runtime_observation_native_operation_start_native(void *,const void *,uint64_t);
extern uint32_t runtime_observation_native_operation_poll_native(void *,void *);
extern uint32_t runtime_observation_native_operation_result_native(void *,void *,uint64_t,uint64_t *);
extern uint32_t runtime_observation_native_operation_trace_native(void *,void *);
extern uint32_t runtime_observation_native_operation_drop_native(void *);
extern uint32_t runtime_observation_native_operation_reset_native(void *);
extern uint32_t runtime_observation_native_operation_free_native(void *);
extern uint64_t runtime_observation_monotonic_native(const void *,uint64_t,void *,uint64_t);
void *operation_api_new(const void *images,void *cache,void *shared){return runtime_observation_native_operation_new_native(images,cache,shared);}
uint32_t operation_api_start(void *p,const void *s,uint64_t n){return runtime_observation_native_operation_start_native(p,s,n);}
uint32_t operation_api_poll(void *p,void *v){return runtime_observation_native_operation_poll_native(p,v);}
uint32_t operation_api_result(void *p,void *o,uint64_t c,uint64_t *n){return runtime_observation_native_operation_result_native(p,o,c,n);}
uint32_t operation_api_trace(void *p,void *t){return runtime_observation_native_operation_trace_native(p,t);}
uint32_t operation_api_drop(void *p){return runtime_observation_native_operation_drop_native(p);}
uint32_t operation_api_reset(void *p){return runtime_observation_native_operation_reset_native(p);}
uint32_t operation_api_free(void *p){return runtime_observation_native_operation_free_native(p);}
uint64_t operation_api_clock(const void *s,uint64_t n,void *o,uint64_t c){return runtime_observation_monotonic_native(s,n,o,c);}
