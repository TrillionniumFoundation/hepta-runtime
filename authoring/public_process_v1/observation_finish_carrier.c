// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Mechanical byte ownership and retained-worker handoff for completion HIA.
#define _GNU_SOURCE
#include <errno.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include "observation_finish_carrier.h"

struct finish_map { unsigned char *start,*bytes;size_t mapped,capacity; };
struct hia_observation_finish_request {
    struct hia_observation_finish_images images;
    hia_config_query query;
    void *config;
    struct hia_observation_audit_service *service;
    struct hia_observation_audit_request *audit;
    atomic_flag busy;
    unsigned state,pending;
    uint64_t code,extent,input_extent,steps,last_sequence,last_child,last_code,last_extent,last_input_extent;
    struct finish_map input,work,out,last_input,last_output;
    struct hia_observation_finish_trace trace;
};
static const uint64_t INVALID=0xffffffffU,SHORT=0xfffffffeU,RESOURCE=0xfffffffcU;
static const uint64_t CALL=0xfffffff0U,GROW=0xffffffd0U,DELIVERY=0xffffffcdU;
static const uint64_t WAIT=0xffffffdfU,CANCELLED=0xfffffff7U,FAULT=0xfffffff9U,FIRST_ERROR=0xffff0000U;
static uint64_t word(const void *p,size_t at){uint64_t v;memcpy(&v,(const unsigned char*)p+at,8);return v;}
static void put(void *p,size_t at,uint64_t v){memcpy((unsigned char*)p+at,&v,8);}
static int magic(const void *p,const char *value){return !memcmp(p,value,8);}
static uint64_t add(uint64_t a,uint64_t b){return b>UINT64_MAX-a?UINT64_MAX:a+b;}
static void unmap(struct finish_map *m){if(m->start)munmap(m->start,m->mapped);*m=(struct finish_map){0};}
static int resize(struct finish_map *m,uint64_t requested){
    if(requested<=m->capacity)return 0;
    long native_page=sysconf(_SC_PAGESIZE);if(native_page<=0||requested>SIZE_MAX)return -1;
    size_t page=(size_t)native_page,size=(size_t)requested;
    if(size>SIZE_MAX-3*page)return -1;
    size_t usable=(size+page-1)/page*page,total=usable+2*page;
    unsigned char *start=mmap(NULL,total,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(start==MAP_FAILED)return -1;
    if(mprotect(start+page,usable,PROT_READ|PROT_WRITE)){munmap(start,total);return -1;}
    if(m->bytes)memcpy(start+page,m->bytes,m->capacity);
    unmap(m);*m=(struct finish_map){start,start+page,total,size};return 0;
}
static unsigned char *window(struct finish_map *m,uint64_t at,uint64_t n){
    return at>m->capacity||n>m->capacity-at?NULL:m->bytes+at;
}
static int growth(struct finish_map *out,struct finish_map *work){
    if(out->capacity<32||!magic(out->bytes,"HGRWS002")||word(out->bytes,24))return -1;
    uint64_t kind=word(out->bytes,8),n=word(out->bytes,16);
    struct finish_map *target=kind==1?work:kind==2?out:NULL;
    return !target||n<=target->capacity?-1:resize(target,n);
}
static int enter(struct hia_observation_finish_request *p){
    return !p||atomic_flag_test_and_set_explicit(&p->busy,memory_order_acquire);
}
static void leave(struct hia_observation_finish_request *p){atomic_flag_clear_explicit(&p->busy,memory_order_release);}
static uint64_t pure(struct hia_observation_finish_request *p,uint64_t which,const void *in,
                     uint64_t bytes,uint64_t capacity,uint64_t *extent){
    struct finish_map work={0};uint64_t code=RESOURCE;*extent=0;
    if(resize(&work,4096)||resize(&p->last_output,capacity<32?32:capacity))goto done;
    hia_preflight_image image=which==2?p->images.completion:p->images.pretty;
    for(;;){
        code=image(in,bytes,p->last_output.bytes,p->last_output.capacity,work.bytes,work.capacity);
        if(code==GROW){if(growth(&p->last_output,&work)){code=RESOURCE;break;}continue;}
        if(code>=FIRST_ERROR)break;
        if(p->last_output.capacity<32||!magic(p->last_output.bytes,"HRCFGM01")){code=INVALID;break;}
        uint64_t total=add(32,word(p->last_output.bytes,24));
        if(total>p->last_output.capacity||code!=(which==2?total:32)){code=INVALID;break;}
        *extent=total;break;
    }
done:unmap(&work);return code;
}
static uint64_t child(struct hia_observation_finish_request *p,uint64_t which,const void *in,
                      uint64_t bytes,uint64_t capacity,uint64_t *extent){
    *extent=0;
    if(which==0){
        if(bytes!=24||!magic(in,"HRCFGQ01")||word(in,8)!=6||word(in,16))return INVALID;
        const void *result=NULL;uint64_t count=0;
        uint64_t code=p->query(p->config,in,bytes,&result,&count);
        if(code>=FIRST_ERROR)return count?INVALID:code;
        if(!result||count!=code||count<32)return INVALID;
        if(resize(&p->last_output,count))return RESOURCE;
        memcpy(p->last_output.bytes,result,count);*extent=count;return code;
    }
    if(which==1){
        if(bytes!=8||!magic(in,"PJOFSC01"))return INVALID;
        if(resize(&p->last_output,40))return RESOURCE;
        struct timespec stamp={0};errno=0;
        int result=clock_gettime(CLOCK_REALTIME,&stamp);int error=result?errno:0;
        memcpy(p->last_output.bytes,"PJOFST01",8);put(p->last_output.bytes,8,result?1:0);
        put(p->last_output.bytes,16,(uint64_t)error);put(p->last_output.bytes,24,(uint64_t)stamp.tv_sec);
        put(p->last_output.bytes,32,(uint64_t)stamp.tv_nsec);*extent=40;return 40;
    }
    if(which==2||which==5)return pure(p,which,in,bytes,capacity,extent);
    if(which==3){
        if(p->audit||resize(&p->last_output,16))return p->audit?INVALID:RESOURCE;
        p->audit=runtime_observation_audit_start(p->service,in,bytes);p->trace.audit_starts++;
        memcpy(p->last_output.bytes,"PJOFSB01",8);put(p->last_output.bytes,8,p->audit?0:1);
        *extent=16;return 16;
    }
    if(which==4){
        if(bytes!=8||!magic(in,"PJOFSP01")||!p->audit)return INVALID;
        /* Reserve response storage before consuming the finished worker handle. */
        if(resize(&p->last_output,16))return RESOURCE;
        uint64_t recorded=0;
        uint64_t code=runtime_observation_audit_poll(p->audit,&recorded);p->trace.audit_polls++;
        if(code==WAIT)return WAIT;
        if(code||recorded>1)return code>=FIRST_ERROR?code:INVALID;
        code=runtime_observation_audit_drop(p->audit);
        if(code)return code>=FIRST_ERROR?code:FAULT;
        p->audit=NULL;
        memcpy(p->last_output.bytes,"PJOFSR01",8);put(p->last_output.bytes,8,recorded);
        *extent=16;return 16;
    }
    return INVALID;
}
struct hia_observation_finish_request *runtime_observation_finish_new(
    const struct hia_observation_finish_images *images,hia_config_query query,void *config,
    struct hia_observation_audit_service *audit){
    if(!images||!images->finish||!images->completion||!images->pretty||!query||!config||!audit)return NULL;
    struct hia_observation_finish_request *p=calloc(1,sizeof(*p));if(!p)return NULL;
    p->images=*images;p->query=query;p->config=config;p->service=audit;atomic_flag_clear(&p->busy);return p;
}
uint32_t runtime_observation_finish_start(struct hia_observation_finish_request *p,uint64_t kind,
    const void *preflight,uint64_t preflight_bytes,const void *value,uint64_t value_bytes){
    if(enter(p))return INVALID;
    uint64_t code=INVALID,total=add(64,add(preflight_bytes,value_bytes));
    if(p->state||!preflight||!value||total==UINT64_MAX)goto done;
    if(resize(&p->input,total)||resize(&p->work,4096)||resize(&p->out,4096)){code=RESOURCE;goto done;}
    memset(p->input.bytes,0,64);memcpy(p->input.bytes,"PJOFSQ01",8);
    put(p->input.bytes,8,kind);put(p->input.bytes,16,preflight_bytes);put(p->input.bytes,24,value_bytes);
    memcpy(p->input.bytes+64,preflight,preflight_bytes);memcpy(p->input.bytes+64+preflight_bytes,value,value_bytes);
    p->input_extent=total;p->state=1;p->code=WAIT;code=0;
done:leave(p);return (uint32_t)code;
}
uint32_t runtime_observation_finish_poll(struct hia_observation_finish_request *p,struct hia_preflight_view *view){
    if(!view||enter(p))return INVALID;
    *view=(struct hia_preflight_view){0};uint64_t code=INVALID;
    if(p->state==2||p->state==3)goto ready;
    if(p->state!=1)goto done;
    for(;;){
        code=p->pending?CALL:p->images.finish(p->input.bytes,p->input_extent,p->out.bytes,p->out.capacity,p->work.bytes,p->work.capacity);
        if(code==GROW){if(growth(&p->out,&p->work)){code=RESOURCE;break;}continue;}
        if(code!=CALL)break;
        uint64_t *f=(void*)window(&p->work,256,112);
        if(!f||!magic(f,"PJOFSA01")||f[3]>1||f[8]||f[9]||f[10]||f[11]||f[12]||f[13]){code=INVALID;break;}
        unsigned char *in=window(&p->work,f[4],f[5]),*out=window(&p->work,f[6],f[7]);
        if(!in||!out){code=INVALID;break;}
        if(f[3]==0){
            if(f[1]!=p->steps+1||f[2]>5){code=INVALID;break;}
            if(p->pending){
                if(f[1]!=p->last_sequence||f[2]!=4||f[5]!=p->last_input_extent||memcmp(in,p->last_input.bytes,f[5])){code=INVALID;break;}
            }else{
                if(resize(&p->last_input,f[5])){code=RESOURCE;break;}
                memcpy(p->last_input.bytes,in,f[5]);p->last_sequence=f[1];p->last_child=f[2];p->last_input_extent=f[5];
            }
            p->last_extent=0;p->last_code=child(p,f[2],in,f[5],f[7],&p->last_extent);
            p->trace.sequence=f[1];p->trace.phase=word(p->work.bytes,8);p->trace.child=f[2];
            p->trace.code=p->last_code;p->trace.extent=p->last_extent;
            if(p->last_code==WAIT){
                if(f[2]!=4||p->last_extent){code=INVALID;break;}
                p->pending=1;code=WAIT;goto done;
            }
            p->pending=0;p->steps++;
        }else{
            if(p->pending||f[1]!=p->last_sequence||f[2]!=p->last_child||f[5]!=p->last_input_extent||memcmp(in,p->last_input.bytes,f[5])){code=INVALID;break;}
            p->trace.delivery_only++;
        }
        f[8]=f[1];
        if(p->last_extent>f[7]){f[9]=DELIVERY;f[12]=p->last_extent;}
        else{if(p->last_extent)memcpy(out,p->last_output.bytes,p->last_extent);f[9]=p->last_code;f[12]=p->last_extent;}
        /* No synthetic await is inserted in prepare_audit or result formatting. */
    }
    p->extent=0;
    if(code==32){
        if(!magic(p->out.bytes,"HRCFGM01"))code=INVALID;
        else{uint64_t n=add(32,word(p->out.bytes,24));if(n>p->out.capacity)code=INVALID;else p->extent=n;}
    }else if(code<FIRST_ERROR)code=INVALID;
    p->code=code;p->state=2;
ready:code=p->code;*view=(struct hia_preflight_view){p->extent?p->out.bytes:NULL,p->extent,code};
done:leave(p);return (uint32_t)code;
}
uint32_t runtime_observation_finish_result(struct hia_observation_finish_request *p,void *out,uint64_t capacity,uint64_t *used){
    if(!out||!used||enter(p))return INVALID;
    *used=0;uint64_t code=INVALID;
    if(p->state==2||p->state==3){
        if(capacity<p->extent)code=SHORT;
        else{if(p->extent)memcpy(out,p->out.bytes,p->extent);*used=p->extent;code=p->code;}
    }
    leave(p);return (uint32_t)code;
}
uint32_t runtime_observation_finish_trace(struct hia_observation_finish_request *p,struct hia_observation_finish_trace *trace){
    if(!trace||enter(p))return INVALID;
    *trace=p->trace;leave(p);return 0;
}
uint32_t runtime_observation_finish_drop(struct hia_observation_finish_request *p){
    if(enter(p))return INVALID;
    uint64_t code=INVALID;
    if(p->state==1||p->state==2){
        code=p->audit?runtime_observation_audit_drop(p->audit):0;
        if(!code){p->audit=NULL;p->state=3;p->code=CANCELLED;p->extent=0;}
    }
    leave(p);return (uint32_t)code;
}
uint32_t runtime_observation_finish_reset(struct hia_observation_finish_request *p){
    if(enter(p))return INVALID;
    if(p->state==1||p->audit){leave(p);return INVALID;}
    unmap(&p->input);unmap(&p->work);unmap(&p->out);unmap(&p->last_input);unmap(&p->last_output);
    p->state=p->pending=0;p->code=p->extent=p->input_extent=p->steps=0;
    p->last_sequence=p->last_child=p->last_code=p->last_extent=p->last_input_extent=0;
    p->trace=(struct hia_observation_finish_trace){0};leave(p);return 0;
}
uint32_t runtime_observation_finish_free(struct hia_observation_finish_request *p){
    uint32_t code=runtime_observation_finish_reset(p);if(code)return code;
    free(p);return 0;
}
