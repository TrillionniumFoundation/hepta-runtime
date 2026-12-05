// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Owned mechanical continuation for HIA observation preflight. Configuration
// is a borrowed installed capability; paths and records are selected by HIA.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <unistd.h>

#include "observation_preflight_carrier.h"
typedef hia_preflight_image hia_image;
struct pf_map { unsigned char *start,*bytes; size_t mapped,capacity; };
struct hia_preflight_request {
    struct hia_preflight_images images;
    hia_config_query config;
    void *config_owner;
    atomic_flag busy;
    unsigned state; // 0 idle, 1 retained, 2 complete, 3 destroyed future.
    uint64_t code,extent,steps,last_sequence,last_child,last_code,last_extent,input_extent,last_input_extent;
    struct pf_map input,work,out,last_input,last_output;
    struct hia_preflight_trace last_trace;
};
extern uint64_t runtime_process_record_io_call(hia_image,const void *,uint64_t,void *,uint64_t,void *,uint64_t);
static const uint64_t invalid=0xffffffff,short_result=0xfffffffe,resource=0xfffffffc;
static const uint64_t call_result=0xfffffff0,grow_result=0xffffffd0,delivery=0xffffffcd;
static const uint64_t wait_result=0xffffffdf,cancelled=0xfffffff7,first_error=0xffff0000;
static uint64_t word(const void *p,size_t off) { uint64_t v;memcpy(&v,(const unsigned char*)p+off,8);return v; }
static void put(void *p,size_t off,uint64_t v) { memcpy((unsigned char*)p+off,&v,8); }
static int magic(const void *p,const char *s) { return memcmp(p,s,8)==0; }
static void release(struct pf_map *m) {
    if(m->start)munmap(m->start,m->mapped);
    *m=(struct pf_map){0};
}
static int resize(struct pf_map *m,uint64_t needed) {
    if(needed<=m->capacity)return 0;
    long n=sysconf(_SC_PAGESIZE);
    if(n<=0||needed>SIZE_MAX)return -1;
    size_t page=(size_t)n,size=(size_t)needed;
    if(size>SIZE_MAX-3*page)return -1;
    size_t usable=(size+page-1)/page*page,total=usable+2*page;
    unsigned char *p=mmap(NULL,total,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(p==MAP_FAILED)return -1;
    if(mprotect(p+page,usable,PROT_READ|PROT_WRITE)){munmap(p,total);return -1;}
    if(m->bytes)memcpy(p+page,m->bytes,m->capacity);
    release(m);
    *m=(struct pf_map){p,p+page,total,size};
    return 0;
}
static unsigned char *window(struct pf_map *m,uint64_t off,uint64_t n) {
    if(off>m->capacity||n>m->capacity-off)return NULL;
    return m->bytes+off;
}
static int grow(struct pf_map *out,struct pf_map *work) {
    if(out->capacity<32||!magic(out->bytes,"HGRWS002")||word(out->bytes,24))return -1;
    uint64_t kind=word(out->bytes,8),n=word(out->bytes,16);
    struct pf_map *m=kind==1?work:kind==2?out:NULL;
    if(!m||n<=m->capacity)return -1;
    return resize(m,n);
}
static uint64_t add(uint64_t a,uint64_t b) { return b>UINT64_MAX-a?UINT64_MAX:a+b; }

/* Pure child ABI framing/growth. No parameters, records, paths or diagnostics
 * are interpreted here. A completed child is copied once and retained. */
static uint64_t pure(hia_image image,unsigned kind,const void *input,uint64_t n,
                     struct pf_map *output,uint64_t *extent) {
    struct pf_map work={0};
    uint64_t code=resource;
    *extent=0;
    if(resize(&work,4096)||resize(output,4096))goto done;
    for(;;) {
        code=image(input,n,output->bytes,output->capacity,work.bytes,work.capacity);
        if(code==grow_result) {
            if(grow(output,&work)){code=resource;break;}
            continue;
        }
        if(code>=first_error)break;
        uint64_t status=word(output->bytes,8),need=0;
        unsigned grow_kind=0;
        if(kind==0) {
            if(code!=32||!magic(output->bytes,"HJSVR002")){code=invalid;break;}
            if(status==2||status==3){grow_kind=(unsigned)status-1;need=word(output->bytes,24);}
            else if(status==4){code=resource;break;}
            else if(status<=1)*extent=add(32,word(output->bytes,16));
            else {code=invalid;break;}
        } else if(kind==1) {
            if(code!=256||!magic(output->bytes,"PJOPR001")){code=invalid;break;}
            if(status==2||status==3){grow_kind=(unsigned)status-1;need=word(output->bytes,80);}
            else if(status==4){code=resource;break;}
            else if(status==0)*extent=add(256,add(word(output->bytes,56),word(output->bytes,64)));
            else if(status==1)*extent=add(256,word(output->bytes,72));
            else {code=invalid;break;}
        } else if(kind==2) {
            if(code!=64||!magic(output->bytes,"PJBOR001")){code=invalid;break;}
            if(status==2){grow_kind=2;need=add(64,word(output->bytes,24));}
            else if(status<=1)*extent=add(64,word(output->bytes,24));
            else {code=invalid;break;}
        } else if(kind==6) {
            if(code!=512||!magic(output->bytes,"PJRCR001")){code=invalid;break;}
            if(status==2||status==3){grow_kind=(unsigned)status-1;need=word(output->bytes,64);}
            else if(status==4){code=resource;break;}
            else if(status<=1)*extent=add(512,word(output->bytes,56));
            else {code=invalid;break;}
        } else *extent=code;
        if(grow_kind) {
            struct pf_map *m=grow_kind==1?&work:output;
            if(need<=m->capacity){code=invalid;break;}
            if(resize(m,need)){code=resource;break;}
            continue;
        }
        if(*extent>output->capacity){code=invalid;*extent=0;}
        break;
    }
done:
    if(code>=first_error)*extent=0;
    release(&work);
    return code;
}

/* The retained Rust create_dir_all HIA owner selects each of the four raw
 * effects. This adapter supplies only Linux returns and stat mode bytes. */
static uint64_t mkdir_native(hia_image image,const void *input,uint64_t n,
                             struct pf_map *output,uint64_t *extent) {
    struct pf_map in={0},work={0};
    uint64_t code=resource,sequence=0;
    *extent=0;
    if(n<64||!magic(input,"HSHMKQ01"))return invalid;
    uint64_t path=word(input,24);
    if(path>(UINT64_MAX-522)/10)return resource;
    if(resize(&in,n)||resize(&work,512+10*(path+1))||resize(output,32))goto done;
    memcpy(in.bytes,input,n);
    for(;;) {
        code=image(in.bytes,n,output->bytes,output->capacity,work.bytes,work.capacity);
        if(code!=0xfffffffd)break;
        uint64_t *f=(void*)window(&work,96,96);
        if(!f||!magic(f,"HSHMKFX1")||f[1]!=sequence+1||f[6]||f[7]||f[8]||f[9]||f[10]||f[11]){code=invalid;break;}
        unsigned char metadata[256]={0};
        uint64_t mode=0;long actual;
        if(f[2]==3) {
            if(f[3]||f[4]||f[5]!=4095){code=invalid;break;}
            actual=syscall(332,0,NULL,0,4095,NULL);
        } else {
            unsigned char *p=window(&work,f[3],add(f[4],1));
            if(!p||p[f[4]]||memchr(p,0,f[4])){code=invalid;break;}
            if(f[2]==1&&f[5]==0777)actual=syscall(83,p,0777);
            else if(f[2]==2&&f[5]==4095) {
                actual=syscall(332,-100,p,0,4095,metadata);
                if(actual==0){uint16_t m;memcpy(&m,metadata+28,2);mode=m;}
            } else if(f[2]==4&&f[5]==0) {
                actual=syscall(262,-100,p,metadata,0);
                if(actual==0){uint32_t m;memcpy(&m,metadata+24,4);mode=m;}
            } else {code=invalid;break;}
        }
        int e=actual==-1?errno:0;
        if(actual!=0&&actual!=-1){code=invalid;break;}
        f[6]=1;f[7]=(uint64_t)(e?-(int64_t)e:0);f[8]=(uint64_t)e;f[9]=mode;
        put(in.bytes,8,2);put(in.bytes,16,0);sequence++;
    }
    if(code==32&&magic(output->bytes,"HSHMKR01"))*extent=32;
    else if(code<first_error)code=invalid;
done:
    release(&in);release(&work);
    return code;
}
static uint64_t directory_native(const struct hia_preflight_images *images,const void *input,uint64_t n,
                                 struct pf_map *output,uint64_t *extent) {
    struct pf_map work={0},child={0};
    uint64_t code=resource,sequence=0;
    *extent=0;
    if(resize(&work,1024)||resize(output,32))goto done;
    for(;;) {
        code=images->directory(input,n,output->bytes,output->capacity,work.bytes,work.capacity);
        if(code==grow_result){if(grow(output,&work)){code=resource;break;}continue;}
        if(code!=call_result)break;
        uint64_t *f=(void*)window(&work,256,112);
        if(!f||!magic(f,"PJODA001")||f[1]!=sequence+1||f[8]||f[9]||f[10]||f[11]||f[12]||f[13]){code=invalid;break;}
        unsigned char *in=window(&work,f[4],f[5]),*out=window(&work,f[6],f[7]);
        if(!in||!out){code=invalid;break;}
        uint64_t used=0,r;
        if(f[2]==0)r=mkdir_native(images->mkdir,in,f[5],&child,&used);
        else if(f[2]==1)r=pure(images->error,8,in,f[5],&child,&used);
        else {code=invalid;break;}
        if(used>f[7]){code=invalid;break;}
        if(used)memcpy(out,child.bytes,used);
        f[8]=f[1];f[9]=r;f[12]=used;sequence++;
    }
    if(code<first_error) {
        if(code<32||code>output->capacity||!magic(output->bytes,"HRCFGM01")||
           word(output->bytes,24)!=code-32)code=invalid;
        else *extent=code;
    }
done:
    release(&work);release(&child);
    return code;
}
static uint64_t execute_child(struct hia_preflight_request *p,uint64_t child,
                             const void *in,uint64_t n,uint64_t *extent) {
    *extent=0;
    struct pf_map *out=&p->last_output;
    if(child==3) {
        if(n!=24||!magic(in,"HRCFGQ01")||word(in,16)||
           (word(in,8)!=6&&word(in,8)!=16))return invalid;
        const void *bytes=NULL;uint64_t count=0;
        uint64_t code=p->config(p->config_owner,in,n,&bytes,&count);
        if(code>=first_error)return count?invalid:code;
        if(code!=count||count<32||!bytes)return invalid;
        if(resize(out,count))return resource;
        memcpy(out->bytes,bytes,count);
        *extent=count;
        return code;
    }
    if(child==4)return directory_native(&p->images,in,n,out,extent);
    if(child==5) {
        struct pf_map work={0};
        uint64_t code=resource;
        if(resize(out,64+(4<<20))||resize(&work,add(8<<20,n)))goto io_done;
        code=runtime_process_record_io_call(p->images.record_io,in,n,out->bytes,out->capacity,work.bytes,work.capacity);
        if(code==64&&magic(out->bytes,"PJIOR001")&&word(out->bytes,32)<=4<<20)
            *extent=64+word(out->bytes,32);
        else if(code<first_error)code=invalid;
io_done:
        release(&work);
        return code;
    }
    hia_image f=child==0?p->images.value:child==1?p->images.params:
                child==2?p->images.binding:child==6?p->images.record:child==7?p->images.profile:NULL;
    if(!f)return invalid;
    return pure(f,(unsigned)child,in,n,out,extent);
}
struct hia_preflight_request *runtime_observation_preflight_new(
    const struct hia_preflight_images *images,hia_config_query config,void *installed_owner) {
    if(!images||!config||!installed_owner)return NULL;
    if(!images->preflight||!images->value||!images->params||!images->binding||
       !images->directory||!images->mkdir||!images->error||!images->record_io||
       !images->record||!images->profile)return NULL;
    struct hia_preflight_request *p=calloc(1,sizeof(*p));
    if(!p)return NULL;
    p->images=*images;p->config=config;p->config_owner=installed_owner;
    atomic_flag_clear(&p->busy);
    return p;
}
static int enter(struct hia_preflight_request *p) {
    return !p||atomic_flag_test_and_set_explicit(&p->busy,memory_order_acquire);
}
static void leave(struct hia_preflight_request *p){atomic_flag_clear_explicit(&p->busy,memory_order_release);}
uint32_t runtime_observation_preflight_start(struct hia_preflight_request *p,const void *input,uint64_t n) {
    if(enter(p))return invalid;
    uint64_t code=invalid;
    if(p->state||!input||!n)goto done;
    if(resize(&p->input,n)||resize(&p->work,1024)||resize(&p->out,64)){code=resource;goto done;}
    memcpy(p->input.bytes,input,n);
    p->input_extent=n;p->state=1;p->code=wait_result;code=0;
done:leave(p);return (uint32_t)code;
}
/* One poll performs at most one child invocation. Completed bytes survive
 * delivery growth and parent output growth. There are no live local FDs
 * between polls; a retained result never causes a second physical read. */
uint32_t runtime_observation_preflight_poll(struct hia_preflight_request *p,struct hia_preflight_view *view) {
    if(!view||enter(p))return invalid;
    *view=(struct hia_preflight_view){0};
    uint64_t code=invalid;
    if(p->state==2||p->state==3)goto ready;
    if(p->state!=1)goto done;
    for(;;) {
        code=p->images.preflight(p->input.bytes,p->input_extent,p->out.bytes,p->out.capacity,p->work.bytes,p->work.capacity);
        if(code==grow_result) {
            if(grow(&p->out,&p->work)){code=resource;break;}
            continue;
        }
        if(code!=call_result)break;
        uint64_t *f=(void*)window(&p->work,256,112);
        if(!f||!magic(f,"PJOGA001")||f[3]>1||f[8]||f[9]||f[10]||f[11]||f[12]||f[13]){code=invalid;break;}
        unsigned char *in=window(&p->work,f[4],f[5]),*out=window(&p->work,f[6],f[7]);
        if(!in||!out){code=invalid;break;}
        if(f[3]==0) {
            if(f[1]!=p->steps+1||f[2]>7){code=invalid;break;}
            if(resize(&p->last_input,f[5])){code=resource;break;}
            memcpy(p->last_input.bytes,in,f[5]);
            p->last_sequence=f[1];p->last_child=f[2];p->last_input_extent=f[5];
            p->last_extent=0;
            p->last_code=execute_child(p,f[2],in,f[5],&p->last_extent);
            p->steps++;
            p->last_trace=(struct hia_preflight_trace){f[1],word(p->work.bytes,8),f[2],p->last_code,p->last_extent,0};
        } else {
            if(f[1]!=p->last_sequence||f[2]!=p->last_child||
               f[5]!=p->last_input_extent||memcmp(in,p->last_input.bytes,f[5])){code=invalid;break;}
            p->last_trace.delivery_only++;
        }
        f[8]=f[1];
        if(p->last_extent>f[7]){f[9]=delivery;f[12]=p->last_extent;}
        else {
            if(p->last_extent)memcpy(out,p->last_output.bytes,p->last_extent);
            f[9]=p->last_code;f[12]=p->last_extent;
        }
        code=wait_result;goto done;
    }
    p->extent=0;
    if(code==64) {
        if(p->out.capacity<64||!magic(p->out.bytes,"PJOGR001"))code=invalid;
        else {
            uint64_t used=64;
            for(unsigned i=24;i<=56;i+=8)used=add(used,word(p->out.bytes,i));
            if(used>p->out.capacity)code=invalid;else p->extent=used;
        }
    } else if(code<first_error)code=invalid;
    p->code=code;p->state=2;
ready:
    code=p->code;
    *view=(struct hia_preflight_view){p->extent?p->out.bytes:NULL,p->extent,code};
done:leave(p);return (uint32_t)code;
}
uint32_t runtime_observation_preflight_result(struct hia_preflight_request *p,void *out,uint64_t capacity,uint64_t *used) {
    if(!out||!used||enter(p))return invalid;
    *used=0;
    uint64_t code=invalid;
    if(p->state==2||p->state==3) {
        if(capacity<p->extent)code=short_result;
        else {if(p->extent)memcpy(out,p->out.bytes,p->extent);*used=p->extent;code=p->code;}
    }
    leave(p);return (uint32_t)code;
}
uint32_t runtime_observation_preflight_trace(struct hia_preflight_request *p,struct hia_preflight_trace *trace) {
    if(!trace||enter(p))return invalid;
    *trace=p->last_trace;leave(p);return 0;
}
/* Only actual handler-future destruction calls Drop. Cancellation
 * notification alone does not retire this continuation or another request. */
uint32_t runtime_observation_preflight_drop(struct hia_preflight_request *p) {
    if(enter(p))return invalid;
    uint64_t code=invalid;
    if(p->state==1||p->state==2) {p->state=3;p->code=cancelled;p->extent=0;code=0;}
    leave(p);return (uint32_t)code;
}
uint32_t runtime_observation_preflight_reset(struct hia_preflight_request *p) {
    if(enter(p))return invalid;
    if(p->state==1){leave(p);return invalid;}
    release(&p->input);release(&p->work);release(&p->out);release(&p->last_input);release(&p->last_output);
    p->state=0;p->code=0;p->extent=0;p->steps=0;p->input_extent=0;p->last_input_extent=0;
    p->last_sequence=p->last_child=p->last_code=p->last_extent=0;
    p->last_trace=(struct hia_preflight_trace){0};
    leave(p);return 0;
}
uint32_t runtime_observation_preflight_free(struct hia_preflight_request *p) {
    uint32_t code=runtime_observation_preflight_reset(p);
    if(code)return code;
    free(p);return 0;
}
