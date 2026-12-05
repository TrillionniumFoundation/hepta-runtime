// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Mechanical thread and byte custody for the retained HIA observation audit.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "observation_audit_worker_carrier.h"
#include "observation_audit_mkdir_carrier.h"

extern uint64_t jobs_audit_invoke(void *,const void *,uint64_t);
extern uint64_t jobs_audit_pending_token(void *);
extern uint64_t jobs_audit_resume(void *,uint64_t,uint64_t);
extern const void *jobs_audit_output(void *);
extern int64_t jobs_audit_release(void *);
extern int64_t jobs_audit_bind_observation_metadata(
    void *,hia_observation_audit_image,struct hia_runtime_statx_cell *);

enum { ACTION_NONE=0,ACTION_SPAWN=1,ACTION_INVOKE=2,ACTION_RESUME=3,
       ACTION_END=4,ACTION_READY=5,ACTION_RETIRE=6,ACTION_RELEASE=7,ACTION_PREPARE=8 };
static const uint32_t WAIT=0xffffffdfU,INVALID=0xffffffffU,FAULT=0xfffffff9U;
static const uint64_t FIRST_ERROR=0xffff0000ULL;
struct hia_observation_audit_service {
    struct hia_observation_audit_images images;
    struct hia_runtime_statx_cell *statx;
    void *append;
    _Atomic uint64_t next,retained;
};
struct hia_observation_audit_request {
    struct hia_observation_audit_service *service;
    pthread_mutex_t mutex;
    uint64_t identity;
    unsigned char work[256],answer[80];
    unsigned char *frozen,*prepared;
    uint64_t bytes,append_calls,resumes,last_token;
    _Atomic int fault;
};
static uint64_t word(const void *p,size_t offset){
    uint64_t value;memcpy(&value,(const unsigned char*)p+offset,8);return value;
}
static void put(void *p,size_t offset,uint64_t value){
    memcpy((unsigned char*)p+offset,&value,8);
}
static uint64_t thread_id(void){long value=syscall(SYS_gettid);return value>0?(uint64_t)value:0;}
static int transition(struct hia_observation_audit_request *p,uint64_t operation,
                      uint64_t a,uint64_t b,const void *payload,uint64_t bytes){
    unsigned char input[96];
    if(bytes>32||(bytes&&!payload))return -1;
    memset(input,0,sizeof(input));memcpy(input,"PJOAWQ01",8);
    put(input,8,operation);put(input,16,p->identity);put(input,24,thread_id());
    put(input,32,a);put(input,40,b);put(input,48,bytes);
    if(bytes)memcpy(input+64,payload,(size_t)bytes);
    uint64_t result=p->service->images.worker(input,64+bytes,p->answer,sizeof(p->answer),p->work,sizeof(p->work));
    if(result!=80||memcmp(p->answer,"PJOAWR01",8)||word(p->answer,8)>8||
       word(p->answer,64)!=p->identity||word(p->answer,32)>1||
       word(p->answer,40)>1||word(p->answer,48)>1||word(p->answer,56)>7)return -1;
    if(word(p->answer,8)==ACTION_RESUME){
        if(!word(p->answer,16)||word(p->answer,24)!=2)return -1;
    }else if(word(p->answer,16)||word(p->answer,24))return -1;
    return 0;
}
static void retire(struct hia_observation_audit_request *p){
    struct hia_observation_audit_service *service=p->service;
    free(p->frozen);free(p->prepared);pthread_mutex_destroy(&p->mutex);free(p);
    atomic_fetch_sub_explicit(&service->retained,1,memory_order_release);
}
#ifdef HIA_OBSERVATION_AUDIT_OBSERVED
/* Test-only blocking observations. Production objects contain no hook. */
extern void hia_observation_audit_observed(uint64_t,uint64_t,uint64_t);
static void observed(struct hia_observation_audit_request *p,uint64_t action,uint64_t token){
    hia_observation_audit_observed(p->identity,action,token);
}
#else
static void observed(struct hia_observation_audit_request *p,uint64_t action,uint64_t token){
    (void)p;(void)action;(void)token;
}
#endif
static uint64_t prepare(struct hia_observation_audit_request *p,const void **header){
    const uint64_t resource=0xfffffffcU,invalid=0xffffffffU;
    *header=NULL;
    if(p->prepared||p->bytes>SIZE_MAX-160)return p->prepared?invalid:resource;
    size_t input_size=(size_t)p->bytes+96,output_size=(size_t)p->bytes+160;
    unsigned char *input=calloc(1,input_size),*output=malloc(output_size);
    unsigned char work[8]={0};
    uint64_t code=resource;
    if(!input||!output)goto done;
    memcpy(input,"PJOAPQ01",8);put(input,16,p->bytes);
    memcpy(input+64,p->frozen,(size_t)p->bytes);
    code=p->service->images.prepare(input,64+p->bytes,output,output_size,work,sizeof(work));
    if(code>=FIRST_ERROR)goto done;
    if(code<96||code>output_size||memcmp(output,"PJOAPR01",8)||word(output,8)||
       word(output,16)!=code-32||word(output,24)){code=invalid;goto done;}
    code=runtime_observation_audit_mkdir(p->service->images.mkdir,p->service->statx,
        output+32,code-32,input+64+p->bytes,32);
    if(code!=32){if(code<FIRST_ERROR)code=invalid;goto done;}
    put(input,8,1);put(input,24,32);
    code=p->service->images.prepare(input,input_size,output,output_size,work,sizeof(work));
    if(code>=FIRST_ERROR)goto done;
    if(code!=32+p->bytes||code>output_size||memcmp(output,"PJOAPR01",8)||
       word(output,8)!=1||word(output,16)!=p->bytes||word(output,24)){
        code=invalid;goto done;
    }
    p->prepared=output;*header=output;output=NULL;
done:
    free(input);free(output);return code;
}
static void *worker(void *raw){
    struct hia_observation_audit_request *p=raw;
    uint64_t action=0,token=0,decision=0;
    pthread_mutex_lock(&p->mutex);
    int failed=transition(p,2,0,0,NULL,0);
    if(!failed)action=word(p->answer,8);
    pthread_mutex_unlock(&p->mutex);
    for(;;){
        if(failed)break;
        if(action==ACTION_PREPARE){
            observed(p,action,0);
            const void *header=NULL;
            uint64_t code=prepare(p,&header);
            pthread_mutex_lock(&p->mutex);
            failed=transition(p,8,code,0,header,header?32:0);
            if(!failed)action=word(p->answer,8);
            pthread_mutex_unlock(&p->mutex);
            continue;
        }
        if(action==ACTION_INVOKE||action==ACTION_RESUME){
            observed(p,action,token);
            uint64_t code;
            if(action==ACTION_INVOKE){
                pthread_mutex_lock(&p->mutex);p->append_calls++;pthread_mutex_unlock(&p->mutex);
                code=jobs_audit_invoke(p->service->append,p->prepared+32,p->bytes);
            }else{
                pthread_mutex_lock(&p->mutex);p->resumes++;pthread_mutex_unlock(&p->mutex);
                code=jobs_audit_resume(p->service->append,token,decision);
            }
            uint64_t pending=0,size=0;
            const void *header=NULL;
            if(code==WAIT)pending=jobs_audit_pending_token(p->service->append);
            else if(code>=32&&code<FIRST_ERROR){header=jobs_audit_output(p->service->append);size=32;}
            pthread_mutex_lock(&p->mutex);
            failed=transition(p,3,code,pending,header,size);
            if(!failed){
                action=word(p->answer,8);token=word(p->answer,16);decision=word(p->answer,24);
                p->last_token=pending?pending:p->last_token;
            }
            pthread_mutex_unlock(&p->mutex);
            continue;
        }
        if(action==ACTION_RELEASE){
            observed(p,action,0);
            int64_t released=jobs_audit_release(p->service->append);
            pthread_mutex_lock(&p->mutex);
            failed=transition(p,4,(uint64_t)released,0,NULL,0);
            if(!failed)action=word(p->answer,8);
            pthread_mutex_unlock(&p->mutex);
            continue;
        }
        if(action==ACTION_END){
            observed(p,action,0);
            pthread_mutex_lock(&p->mutex);
            failed=transition(p,5,0,0,NULL,0);
            if(!failed)action=word(p->answer,8);
            pthread_mutex_unlock(&p->mutex);
            if(failed)break;
            if(action==ACTION_RETIRE)retire(p);
            else if(action!=ACTION_READY)break;
            return NULL;
        }
        break;
    }
    /* A violated admitted internal ABI cannot be recast as settled cleanup.
     * Retain the original capability, report the fault, and refuse service
     * retirement. Real admitted images/pump never take this path. */
    atomic_store_explicit(&p->fault,1,memory_order_release);
    return NULL;
}
struct hia_observation_audit_service *runtime_observation_audit_service_new(
    const struct hia_observation_audit_images *images,void *append,struct hia_runtime_statx_cell *statx){
    if(!images||!images->worker||!images->prepare||!images->mkdir||!images->metadata||!append||
       statx!=hia_runtime_statx_global())return NULL;
    struct hia_observation_audit_service *service=calloc(1,sizeof(*service));
    if(!service)return NULL;
    if(jobs_audit_bind_observation_metadata(append,images->metadata,statx)){
        free(service);return NULL;
    }
    service->images=*images;service->append=append;service->statx=statx;
    atomic_init(&service->next,0);atomic_init(&service->retained,0);
    return service;
}
int runtime_observation_audit_service_free(struct hia_observation_audit_service *service){
    if(!service)return EINVAL;
    if(atomic_load_explicit(&service->retained,memory_order_acquire))return EBUSY;
    free(service);return 0;
}
uint64_t runtime_observation_audit_service_retained(struct hia_observation_audit_service *service){
    return service?atomic_load_explicit(&service->retained,memory_order_acquire):UINT64_MAX;
}
struct hia_observation_audit_request *runtime_observation_audit_start(
    struct hia_observation_audit_service *service,const void *frozen,uint64_t bytes){
    if(!service||!frozen||bytes>SIZE_MAX-64)return NULL;
    uint64_t previous=atomic_load_explicit(&service->next,memory_order_relaxed);
    do {if(previous==UINT64_MAX)return NULL;}
    while(!atomic_compare_exchange_weak_explicit(&service->next,&previous,previous+1,
           memory_order_relaxed,memory_order_relaxed));
    struct hia_observation_audit_request *p=calloc(1,sizeof(*p));
    unsigned char *input=malloc((size_t)bytes+64);
    if(!p||!input){free(p);free(input);return NULL;}
    p->frozen=malloc(bytes?(size_t)bytes:1);
    if(!p->frozen){free(input);free(p);return NULL;}
    memcpy(p->frozen,frozen,(size_t)bytes);p->bytes=bytes;
    p->service=service;p->identity=previous+1;atomic_init(&p->fault,0);
    memset(input,0,64);memcpy(input,"PJOAWQ01",8);
    put(input,16,p->identity);put(input,24,thread_id());put(input,48,bytes);
    if(bytes)memcpy(input+64,p->frozen,(size_t)bytes);
    uint64_t result=service->images.worker(input,64+bytes,p->answer,sizeof(p->answer),p->work,sizeof(p->work));
    free(input);
    if(result!=80||memcmp(p->answer,"PJOAWR01",8)||word(p->answer,8)!=ACTION_SPAWN||
       word(p->answer,64)!=p->identity){free(p->frozen);free(p);return NULL;}
    if(pthread_mutex_init(&p->mutex,NULL)){free(p->frozen);free(p);return NULL;}
    atomic_fetch_add_explicit(&service->retained,1,memory_order_relaxed);
    pthread_mutex_lock(&p->mutex);
    pthread_attr_t attr;
    int initialized=0,error=pthread_attr_init(&attr);
    if(!error){initialized=1;error=pthread_attr_setdetachstate(&attr,PTHREAD_CREATE_DETACHED);}
    pthread_t thread;
    if(!error)error=pthread_create(&thread,&attr,worker,p);
    if(initialized)pthread_attr_destroy(&attr);
    if(transition(p,1,(uint64_t)error,0,NULL,0))
        atomic_store_explicit(&p->fault,1,memory_order_release);
    pthread_mutex_unlock(&p->mutex);
    return p;
}
uint32_t runtime_observation_audit_poll(struct hia_observation_audit_request *p,uint64_t *recorded){
    if(!p||!recorded)return INVALID;
    pthread_mutex_lock(&p->mutex);
    uint32_t result=WAIT;
    if(atomic_load_explicit(&p->fault,memory_order_acquire))result=FAULT;
    else if(transition(p,7,0,0,NULL,0))result=INVALID;
    else if(word(p->answer,8)==ACTION_READY){*recorded=word(p->answer,32);result=0;}
    else if(word(p->answer,8)!=ACTION_NONE)result=FAULT;
    pthread_mutex_unlock(&p->mutex);
    return result;
}
uint32_t runtime_observation_audit_trace(
    struct hia_observation_audit_request *p,struct hia_observation_audit_trace *trace){
    if(!p||!trace)return INVALID;
    pthread_mutex_lock(&p->mutex);
    uint32_t result=0;
    if(atomic_load_explicit(&p->fault,memory_order_acquire))result=FAULT;
    else if(transition(p,7,0,0,NULL,0))result=INVALID;
    if(!result)*trace=(struct hia_observation_audit_trace){
        p->identity,word(p->answer,72),word(p->answer,56),word(p->answer,40),word(p->answer,48),
        p->append_calls,p->resumes,p->last_token,word(p->answer,32)};
    pthread_mutex_unlock(&p->mutex);
    return result;
}
uint32_t runtime_observation_audit_drop(struct hia_observation_audit_request *p){
    if(!p)return INVALID;
    pthread_mutex_lock(&p->mutex);
    uint32_t result=0;
    uint64_t action=0;
    if(transition(p,6,0,0,NULL,0))result=INVALID;
    else action=word(p->answer,8);
    pthread_mutex_unlock(&p->mutex);
    if(!result&&action==ACTION_RETIRE)retire(p);
    else if(!result&&action!=ACTION_NONE)result=FAULT;
    return result;
}

