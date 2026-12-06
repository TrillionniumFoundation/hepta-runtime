// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Mechanical custody for the HIA default direct continuation and original actor.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include "observation_direct_carrier.h"

struct hia_release_view { const void *bytes; uint64_t count,epoch,role; };
struct hia_prepare_trace { uint64_t sequence,child,code,file_effects; };
extern uint32_t runtime_observation_prepare_native(const struct hia_prepare_images *,
    struct hia_release_cache *,const void *,uint64_t,void *,uint64_t,
    struct hia_release_view *,struct hia_prepare_trace *,uint64_t,uint64_t *);
extern void *ssh_direct_submit(void *,const void *,uint64_t,const void *,uint64_t,const uint64_t *);
extern int64_t ssh_direct_capture_result(void *,void *);
extern int64_t ssh_direct_request_release(void *);

struct od_map { unsigned char *start,*bytes;size_t mapped,capacity; };
struct hia_observation_direct_request {
    struct hia_observation_direct_images images;
    struct hia_preflight_request *preflight;
    struct hia_release_cache *cache;
    void *actor,*actor_request;
    const char *const *environment;
    struct hia_release_view image;
    atomic_flag busy;
    unsigned state,pending; /* idle, preflight, direct, complete, dropped */
    uint64_t code,extent,input_extent,steps,last_sequence,last_child,last_code,last_extent,last_input_extent;
    uint64_t capture_polls,submissions,clock_seconds,clock_nanos;
    struct od_map input,work,out,last_input,last_output,wire;
    struct hia_observation_direct_trace trace;
};
static const uint64_t invalid=0xffffffff,short_result=0xfffffffe,resource=0xfffffffc;
static const uint64_t call_result=0xfffffff0,grow_result=0xffffffd0,delivery=0xffffffcd;
static const uint64_t wait_result=0xffffffdf,cancelled=0xfffffff7,first_error=0xffff0000;
static uint64_t word(const void *p,size_t off){uint64_t v;memcpy(&v,(const unsigned char*)p+off,8);return v;}
static void put(void *p,size_t off,uint64_t v){memcpy((unsigned char*)p+off,&v,8);}
static int magic(const void *p,const char *s){return !memcmp(p,s,8);}
static uint64_t add(uint64_t a,uint64_t b){return b>UINT64_MAX-a?UINT64_MAX:a+b;}
static void release(struct od_map *m){if(m->start)munmap(m->start,m->mapped);*m=(struct od_map){0};}
static int resize(struct od_map *m,uint64_t needed){
    if(needed<=m->capacity)return 0;
    long n=sysconf(_SC_PAGESIZE);if(n<=0||needed>SIZE_MAX)return -1;
    size_t page=(size_t)n,size=(size_t)needed;
    if(size>SIZE_MAX-3*page)return -1;
    size_t usable=(size+page-1)/page*page,total=usable+2*page;
    unsigned char *p=mmap(NULL,total,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(p==MAP_FAILED)return -1;
    if(mprotect(p+page,usable,PROT_READ|PROT_WRITE)){munmap(p,total);return -1;}
    if(m->bytes)memcpy(p+page,m->bytes,m->capacity);
    release(m);*m=(struct od_map){p,p+page,total,size};return 0;
}
static unsigned char *window(struct od_map *m,uint64_t off,uint64_t n){
    return off>m->capacity||n>m->capacity-off?NULL:m->bytes+off;
}
static int grow(struct od_map *out,struct od_map *work){
    if(out->capacity<32||!magic(out->bytes,"HGRWS002")||word(out->bytes,24))return -1;
    uint64_t kind=word(out->bytes,8),n=word(out->bytes,16);
    struct od_map *m=kind==1?work:kind==2?out:NULL;
    return !m||n<=m->capacity?-1:resize(m,n);
}
static uint64_t pure(hia_preflight_image image,unsigned kind,const void *input,uint64_t n,
                     struct od_map *output,uint64_t *extent){
    struct od_map work={0};uint64_t code=resource;*extent=0;
    if(resize(&work,4096)||resize(output,4096))goto done;
    for(;;){
        code=image(input,n,output->bytes,output->capacity,work.bytes,work.capacity);
        if(code==grow_result){if(grow(output,&work)){code=resource;break;}continue;}
        if(code>=first_error)break;
        if(kind==5){
            if(code!=32||!magic(output->bytes,"HJSVR002")){code=invalid;break;}
            uint64_t status=word(output->bytes,8),need=word(output->bytes,24);
            if(status==2||status==3){
                struct od_map *m=status==2?&work:output;
                if(need<=m->capacity){code=invalid;break;}
                if(resize(m,need)){code=resource;break;}
                continue;
            }
            if(status>1){code=status==4?resource:invalid;break;}
            *extent=add(32,word(output->bytes,16));
        }else if(kind==4){
            if(code!=64||!magic(output->bytes,"HRTRR001")){code=invalid;break;}
            *extent=add(64,word(output->bytes,56));
        }else *extent=code;
        if(*extent>output->capacity){code=invalid;*extent=0;}
        break;
    }
done:if(code>=first_error)*extent=0;release(&work);return code;
}
static uint64_t capture(struct hia_observation_direct_request *p,uint64_t *extent){
    *extent=0;if(!p->actor_request)return invalid;
    uint64_t result[12]={0};
    int64_t code=ssh_direct_capture_result(p->actor_request,result);
    p->capture_polls++;
    if(code==1)return wait_result;
    if(code!=0||!magic(result,"HSSRES01")||result[1]!=96||result[2]>1||result[11])return invalid;
    uint64_t out=result[7],err=result[9],total=add(128,add(out,err));
    if(out>(8<<20)||err>(8<<20)||(out&&!result[6])||(err&&!result[8]))return invalid;
    if(result[2]&&(result[5]||out||err))return invalid;
    if(resize(&p->last_output,total))return resource;
    unsigned char *to=p->last_output.bytes;
    memset(to,0,128);memcpy(to,"HRSCAP01",8);
    for(unsigned i=0;i<4;i++)put(to,8+8*i,result[2+i]);
    put(to,40,out);put(to,48,err);
    if(out)memcpy(to+128,(const void*)(uintptr_t)result[6],out);
    if(err)memcpy(to+128+out,(const void*)(uintptr_t)result[8],err);
    *extent=total;return 128;
}
static uint64_t child(struct hia_observation_direct_request *p,uint64_t which,const void *in,
                      uint64_t n,uint64_t *extent){
    *extent=0;
    if(which==0){
        if(n!=8||!magic(in,"PJDCK001"))return invalid;
        struct timespec now;
        if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<0||now.tv_nsec<0)return resource;
        if(resize(&p->last_output,32))return resource;
        memcpy(p->last_output.bytes,"PJDCR001",8);put(p->last_output.bytes,8,0);
        put(p->last_output.bytes,16,(uint64_t)now.tv_sec);put(p->last_output.bytes,24,(uint64_t)now.tv_nsec);
        p->clock_seconds=(uint64_t)now.tv_sec;p->clock_nanos=(uint64_t)now.tv_nsec;
        *extent=32;return 32;
    }
    if(which==1){
        if(p->image.bytes||resize(&p->last_output,131072))return p->image.bytes?invalid:resource;
        uint64_t used=0;
        uint64_t code=runtime_observation_prepare_native(&p->images.prepare,p->cache,in,n,
            p->last_output.bytes,p->last_output.capacity,&p->image,NULL,0,&used);
        if(code<first_error){if(code>p->last_output.capacity)return invalid;*extent=code;}
        return code;
    }
    if(which==2){
        if(n<168||!magic(in,"PJDSS001")||word(in,64)||word(in,16)!=96||p->actor_request)return invalid;
        uint64_t frame=word(in,8),payload=word(in,24),image=word(in,32),epoch=word(in,40);
        if(frame>n-168||payload!=n-168-frame||!p->image.bytes||p->image.role!=2||
            p->image.count!=image||p->image.epoch!=epoch)return invalid;
        const unsigned char *bytes=in,*header=bytes+72+frame;
        if(!magic(header,"HIAJEX01")||word(header,8)!=2||word(header,16)!=image||word(header,24)!=payload)return invalid;
        uint64_t wire=add(96,add(image,payload));
        if(wire==UINT64_MAX||resize(&p->wire,wire)||resize(&p->last_output,16))return resource;
        memcpy(p->wire.bytes,header,96);
        memcpy(p->wire.bytes+96,p->image.bytes,image);
        if(payload)memcpy(p->wire.bytes+96+image,header+96,payload);
        uint64_t options[8]={word(in,48),word(in,56),0,0,0,0,0,0};
        void *request=ssh_direct_submit(p->actor,bytes+72,frame,p->wire.bytes,wire,options);
        if((intptr_t)request<0)return (intptr_t)request==-ENOMEM?resource:invalid;
        if(!request)return invalid;
        p->actor_request=request;p->submissions++;
        /* submit has copied both full buffers before publication to its owner. */
        release(&p->wire);
        memcpy(p->last_output.bytes,"PJDSR001",8);put(p->last_output.bytes,8,0);
        *extent=16;return 16;
    }
    if(which==3){
        if(n!=8||!magic(in,"PJDCP001"))return invalid;
        return capture(p,extent);
    }
    hia_preflight_image image=which==4?p->images.transport:which==5?p->images.value:
        which==6?p->images.diagnostic:NULL;
    return image?pure(image,(unsigned)which,in,n,&p->last_output,extent):invalid;
}
static int enter(struct hia_observation_direct_request *p){
    return !p||atomic_flag_test_and_set_explicit(&p->busy,memory_order_acquire);
}
static void leave(struct hia_observation_direct_request *p){
    atomic_flag_clear_explicit(&p->busy,memory_order_release);
}
static void actor_release(struct hia_observation_direct_request *p){
    if(p->actor_request){ssh_direct_request_release(p->actor_request);p->actor_request=NULL;}
}
struct hia_observation_direct_request *runtime_observation_direct_new(
    const struct hia_observation_direct_images *images,hia_config_query config,void *installed,
    struct hia_release_cache *cache,void *actor,const char *const *environment){
    if(!images||!images->direct||!images->transport||!images->value||!images->diagnostic||
       !images->prepare.prepare||!images->prepare.admission||!images->prepare.wire||
       !config||!installed||!cache||!actor||!environment)return NULL;
    struct hia_observation_direct_request *p=calloc(1,sizeof(*p));if(!p)return NULL;
    p->images=*images;p->cache=cache;p->actor=actor;p->environment=environment;
    atomic_flag_clear(&p->busy);
    p->preflight=runtime_observation_preflight_new(&images->preflight,config,installed);
    if(!p->preflight){free(p);return NULL;}
    return p;
}
uint32_t runtime_observation_direct_start(struct hia_observation_direct_request *p,
    uint64_t kind,const void *parameters,uint64_t count){
    if(enter(p))return invalid;
    uint64_t code=invalid,total=add(40,count);
    if(p->state||!parameters||total==UINT64_MAX)goto done;
    if(resize(&p->input,total)){code=resource;goto done;}
    memcpy(p->input.bytes,"PJOGQ001",8);put(p->input.bytes,8,kind);
    put(p->input.bytes,16,0);put(p->input.bytes,24,count);put(p->input.bytes,32,0);
    memcpy(p->input.bytes+40,parameters,count);
    code=runtime_observation_preflight_start(p->preflight,p->input.bytes,total);
    if(!code){p->state=1;p->code=wait_result;}
done:leave(p);return (uint32_t)code;
}
static uint64_t start_direct(struct hia_observation_direct_request *p,const struct hia_preflight_view *view){
    uint64_t count=0,bytes=0;
    while(p->environment[count]){
        size_t n=strlen(p->environment[count]);
        bytes=add(bytes,add(9,n));if(bytes==UINT64_MAX||count==UINT64_MAX)return resource;
        count++;
    }
    uint64_t total=add(40,add(view->count,bytes));
    if(total==UINT64_MAX||resize(&p->input,total)||resize(&p->work,1024)||resize(&p->out,64))return resource;
    memcpy(p->input.bytes,"PJDTQ001",8);put(p->input.bytes,8,view->count);
    put(p->input.bytes,16,bytes);put(p->input.bytes,24,count);put(p->input.bytes,32,0);
    memcpy(p->input.bytes+40,view->bytes,view->count);
    uint64_t at=40+view->count;
    for(uint64_t i=0;i<count;i++){
        size_t n=strlen(p->environment[i]);put(p->input.bytes,at,n);
        memcpy(p->input.bytes+at+8,p->environment[i],n+1);at+=9+n;
    }
    if(at!=total)return invalid;
    p->input_extent=total;p->state=2;return wait_result;
}
uint32_t runtime_observation_direct_poll(struct hia_observation_direct_request *p,struct hia_preflight_view *view){
    if(!view||enter(p))return invalid;
    *view=(struct hia_preflight_view){0};uint64_t code=invalid;
    if(p->state==3||p->state==4)goto ready;
    if(p->state==1){
        struct hia_preflight_view before={0};
        code=runtime_observation_preflight_poll(p->preflight,&before);
        if(code==wait_result)goto done;
        if(code==64&&before.bytes&&before.count>=64)code=start_direct(p,&before);
        if(code==wait_result)goto done;
        goto failed;
    }
    if(p->state!=2)goto done;
    for(;;){
        if(p->pending)code=call_result;
        else code=p->images.direct(p->input.bytes,p->input_extent,p->out.bytes,p->out.capacity,
                                   p->work.bytes,p->work.capacity);
        if(code==grow_result){if(grow(&p->out,&p->work)){code=resource;break;}continue;}
        if(code!=call_result)break;
        uint64_t *f=(void*)window(&p->work,256,112);
        if(!f||!magic(f,"PJDTA001")||f[3]>1||f[8]||f[9]||f[10]||f[11]||f[12]||f[13]){code=invalid;break;}
        unsigned char *in=window(&p->work,f[4],f[5]),*out=window(&p->work,f[6],f[7]);
        if(!in||!out){code=invalid;break;}
        if(f[3]==0){
            if(f[1]!=p->steps+1||f[2]>6){code=invalid;break;}
            if(p->pending){
                if(f[1]!=p->last_sequence||f[2]!=3||f[5]!=p->last_input_extent||
                   memcmp(in,p->last_input.bytes,f[5])){code=invalid;break;}
            }else{
                if(resize(&p->last_input,f[5])){code=resource;break;}
                memcpy(p->last_input.bytes,in,f[5]);p->last_sequence=f[1];
                p->last_child=f[2];p->last_input_extent=f[5];
            }
            p->last_extent=0;p->last_code=child(p,f[2],in,f[5],&p->last_extent);
            p->trace=(struct hia_observation_direct_trace){.sequence=f[1],.phase=word(p->work.bytes,8),
                .child=f[2],.code=p->last_code,.extent=p->last_extent};
            if(p->last_code==wait_result){
                if(f[2]!=3||p->last_extent){code=invalid;break;}
                p->pending=1;code=wait_result;goto traced;
            }
            p->pending=0;p->steps++;
            p->trace=(struct hia_observation_direct_trace){.sequence=f[1],.phase=word(p->work.bytes,8),
                .child=f[2],.code=p->last_code,.extent=p->last_extent};
        }else{
            if(p->pending||f[1]!=p->last_sequence||f[2]!=p->last_child||
               f[5]!=p->last_input_extent||memcmp(in,p->last_input.bytes,f[5])){code=invalid;break;}
            p->trace.delivery_only++;
        }
        f[8]=f[1];
        if(p->last_extent>f[7]){f[9]=delivery;f[12]=p->last_extent;}
        else{
            if(p->last_extent)memcpy(out,p->last_output.bytes,p->last_extent);
            f[9]=p->last_code;f[12]=p->last_extent;
        }
        code=wait_result;
traced:
        p->trace.capture_polls=p->capture_polls;p->trace.submissions=p->submissions;
        p->trace.deadline_low=word(p->work.bytes,160);p->trace.deadline_high=word(p->work.bytes,168);
        p->trace.clock_seconds=p->clock_seconds;p->trace.clock_nanos=p->clock_nanos;
        goto done;
    }
    p->extent=0;
    if(code==64){
        if(p->out.capacity<64||!magic(p->out.bytes,"PJDTR001"))code=invalid;
        else{uint64_t n=add(64,word(p->out.bytes,24));if(n>p->out.capacity)code=invalid;else p->extent=n;}
    }else if(code<first_error)code=invalid;
failed:
    p->code=code;p->state=3;actor_release(p);
ready:
    code=p->code;*view=(struct hia_preflight_view){p->extent?p->out.bytes:NULL,p->extent,code};
done:leave(p);return (uint32_t)code;
}
uint32_t runtime_observation_direct_result(struct hia_observation_direct_request *p,
    void *out,uint64_t capacity,uint64_t *used){
    if(!out||!used||enter(p))return invalid;
    *used=0;uint64_t code=invalid;
    if(p->state==3||p->state==4){
        if(capacity<p->extent)code=short_result;
        else{if(p->extent)memcpy(out,p->out.bytes,p->extent);*used=p->extent;code=p->code;}
    }
    leave(p);return (uint32_t)code;
}
uint32_t runtime_observation_direct_trace(struct hia_observation_direct_request *p,
    struct hia_observation_direct_trace *trace){
    if(!trace||enter(p))return invalid;
    *trace=p->trace;leave(p);return 0;
}
uint32_t runtime_observation_direct_drop(struct hia_observation_direct_request *p){
    if(enter(p))return invalid;
    uint64_t code=invalid;
    if(p->state>=1&&p->state<=3){
        if(p->state==1)runtime_observation_preflight_drop(p->preflight);
        actor_release(p);p->state=4;p->code=cancelled;p->extent=0;code=0;
    }
    leave(p);return (uint32_t)code;
}
uint32_t runtime_observation_direct_reset(struct hia_observation_direct_request *p){
    if(enter(p))return invalid;
    if(p->state==1||p->state==2){leave(p);return invalid;}
    uint32_t code=runtime_observation_preflight_reset(p->preflight);
    if(code){leave(p);return code;}
    actor_release(p);release(&p->input);release(&p->work);release(&p->out);
    release(&p->last_input);release(&p->last_output);release(&p->wire);
    p->state=p->pending=0;p->code=p->extent=p->input_extent=p->steps=0;
    p->last_sequence=p->last_child=p->last_code=p->last_extent=p->last_input_extent=0;
    p->capture_polls=p->submissions=p->clock_seconds=p->clock_nanos=0;p->image=(struct hia_release_view){0};
    p->trace=(struct hia_observation_direct_trace){0};leave(p);return 0;
}
uint32_t runtime_observation_direct_free(struct hia_observation_direct_request *p){
    uint32_t code=runtime_observation_direct_reset(p);if(code)return code;
    code=runtime_observation_preflight_free(p->preflight);if(code)return code;
    free(p);return 0;
}
