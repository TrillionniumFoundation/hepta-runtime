// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Test-only images and I/O callbacks. The unchanged original C carrier and
// new native carrier execute the same scripted ABI boundaries in this file.
// These controls do not replace the original installed/HIA qualification.
#define _GNU_SOURCE
#include <assert.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "observation_preflight_native_bridge.h"

#define INVALID UINT64_C(0xffffffff)
#define SHORT UINT64_C(0xfffffffe)
#define RESOURCE UINT64_C(0xfffffffc)
#define CALL UINT64_C(0xfffffff0)
#define GROW UINT64_C(0xffffffd0)
#define DELIVERY UINT64_C(0xffffffcd)
#define WAIT UINT64_C(0xffffffdf)
#define CANCELLED UINT64_C(0xfffffff7)
#define ERROR UINT64_C(0xffff0000)
#define MAX_BYTES 16384
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"%s backend=%d line=%d: %s\n",label,native_backend,__LINE__,#x);abort();} } while(0)

enum parent_mode { NORMAL, TERMINAL_ONLY, DELIVERY_RETRY, BAD_FRAME, BAD_PARENT_GROW };
enum child_mode { CHILD_OK, CHILD_STATUS_ONE, CHILD_BAD_MAGIC, CHILD_BAD_CODE,
    CHILD_BAD_STATUS, CHILD_RESOURCE, CHILD_ERROR, CHILD_HIGH_RETURN,
    CHILD_EXTENT_OVERFLOW, CHILD_WORK_GROW, CHILD_OUTPUT_GROW,
    CHILD_WORK_NONINCREASING, CHILD_OUTPUT_NONINCREASING,
    CHILD_GENERIC_WORK_GROW, CHILD_GENERIC_OUTPUT_GROW, CHILD_BAD_GENERIC_GROW };
struct spec {
    enum parent_mode mode;
    unsigned child,child_mode;
    unsigned mutation;
    uint64_t mutation_value;
    unsigned delivery_bad;
    uint64_t terminal_code,terminal_payload;
    unsigned terminal_bad_magic,terminal_overflow;
    unsigned config_input,config_reply;
    unsigned record_reply,directory_reply;
    unsigned drop_after_wait,busy_probe;
};
struct snapshot {
    uint64_t poll_count,polls[12],view_code[12],view_extent[12],view_present[12];
    struct hia_preflight_trace traces[12];
    uint64_t result_code,result_used,short_code,short_used;
    unsigned char output[MAX_BYTES];
    uint64_t parent_calls,child_calls,config_calls,record_calls,directory_calls,mkdir_calls;
    uint64_t reply_count,reply_code[12],reply_used[12],reply_bytes[12];
    unsigned char replies[12][MAX_BYTES];
};
static const char *label;
static int native_backend;
static struct spec current;
static struct snapshot observed;
static unsigned parent_cursor,child_cursor,directory_cursor;
static int previous_call;
static void *active;
static struct hia_runtime_statx_native_anchor anchor;
static unsigned char config_bytes[1024];
static unsigned char initial_wire[16];
static uint64_t word(const void *p,size_t n){uint64_t v;memcpy(&v,(const char *)p+n,8);return v;}
static void put(void *p,size_t n,uint64_t v){memcpy((char *)p+n,&v,8);}
static void magic(void *p,const char *s){memcpy(p,s,8);}
static uint32_t api_poll(void *p,struct hia_preflight_view *v){return native_backend?runtime_observation_preflight_poll_native(p,v):runtime_observation_preflight_poll(p,v);}
static uint32_t api_trace(void *p,struct hia_preflight_trace *v){return native_backend?runtime_observation_preflight_trace_native(p,v):runtime_observation_preflight_trace(p,v);}
static uint32_t api_start(void *p,const void *v,uint64_t n){return native_backend?runtime_observation_preflight_start_native(p,v,n):runtime_observation_preflight_start(p,v,n);}
static uint32_t api_result(void *p,void *v,uint64_t n,uint64_t *used){return native_backend?runtime_observation_preflight_result_native(p,v,n,used):runtime_observation_preflight_result(p,v,n,used);}
static uint32_t api_drop(void *p){return native_backend?runtime_observation_preflight_drop_native(p):runtime_observation_preflight_drop(p);}
static uint32_t api_reset(void *p){return native_backend?runtime_observation_preflight_reset_native(p):runtime_observation_preflight_reset(p);}
static uint32_t api_free(void *p){return native_backend?runtime_observation_preflight_free_native(p):runtime_observation_preflight_free(p);}

static uint64_t grow_frame(void *out,uint64_t capacity,unsigned kind,uint64_t need){
    CHECK(capacity>=32);memset(out,0,32);magic(out,"HGRWS002");put(out,8,kind);put(out,16,need);return GROW;
}
static void collect_reply(void *work,uint64_t capacity){
    if(!previous_call)return;
    uint64_t *f=(void *)((char *)work+256);CHECK(capacity>=368);
    CHECK(f[8]==f[1]);CHECK(f[10]==0&&f[11]==0&&f[13]==0);
    unsigned i=(unsigned)observed.reply_count++;CHECK(i<12);
    observed.reply_code[i]=f[9];observed.reply_used[i]=f[12];
    if(f[12]<=f[7]){
        CHECK(f[6]<=capacity&&f[12]<=capacity-f[6]&&f[12]<=MAX_BYTES);
        observed.reply_bytes[i]=f[12];memcpy(observed.replies[i],(char *)work+f[6],f[12]);
    }else CHECK(f[9]==DELIVERY);
    previous_call=0;
}
static uint64_t terminal(void *out,uint64_t capacity){
    if(current.terminal_code!=64)return current.terminal_code;
    uint64_t need=64+current.terminal_payload;
    if(capacity<need)return grow_frame(out,capacity,2,need);
    memset(out,0,(size_t)need);magic(out,current.terminal_bad_magic?"BADGR001":"PJOGR001");
    put(out,24,current.terminal_overflow?UINT64_MAX:current.terminal_payload);
    for(uint64_t i=64;i<need;i++)((unsigned char*)out)[i]=(unsigned char)(i*17+3);
    return 64;
}
static uint64_t parent(const void *input,uint64_t n,void *out,uint64_t capacity,void *work,uint64_t workspace){
    CHECK(n==sizeof(initial_wire)&&memcmp(input,initial_wire,n)==0);
    observed.parent_calls++;CHECK(observed.parent_calls<30);
    if(current.busy_probe){
        struct hia_preflight_view v;memset(&v,0xa5,sizeof(v));struct hia_preflight_view before=v;
        struct hia_preflight_trace t;memset(&t,0xa5,sizeof(t));struct hia_preflight_trace old=t;
        uint64_t used=123;unsigned char bytes[8];memset(bytes,0xa5,sizeof(bytes));
        CHECK(api_poll(active,&v)==INVALID&&memcmp(&v,&before,sizeof(v))==0);
        CHECK(api_trace(active,&t)==INVALID&&memcmp(&t,&old,sizeof(t))==0);
        CHECK(api_start(active,input,n)==INVALID&&api_drop(active)==INVALID&&api_reset(active)==INVALID&&api_free(active)==INVALID);
        CHECK(api_result(active,bytes,sizeof(bytes),&used)==INVALID&&used==123&&bytes[0]==0xa5);
    }
    collect_reply(work,workspace);
    if(current.mode==TERMINAL_ONLY)return terminal(out,capacity);
    if(current.mode==BAD_PARENT_GROW){
        uint64_t result=grow_frame(out,capacity,(unsigned)current.mutation,current.mutation_value);
        if(current.delivery_bad==1)put(out,24,1);
        if(current.delivery_bad==2)magic(out,"BADWS002");
        return result;
    }
    unsigned step=parent_cursor++;
    if(current.mode==DELIVERY_RETRY&&step==1)return grow_frame(out,capacity,1,32768);
    if(current.mode==DELIVERY_RETRY&&step==3)return grow_frame(out,capacity,2,16384);
    int delivery=current.mode==DELIVERY_RETRY&&step==2;
    if(step>0&&!delivery)return terminal(out,capacity);
    CHECK(workspace>=1024);put(work,8,77);
    uint64_t *f=(void *)((char *)work+256);memset(f,0,112);magic(f,"PJOGA001");
    f[1]=1;f[2]=current.child;f[3]=(uint64_t)delivery;f[4]=384;
    f[5]=current.child==3?24:8;f[6]=512;f[7]=delivery?12000:256;
    if(current.mode==DELIVERY_RETRY&&!delivery)f[7]=8;
    unsigned char *child_input=(unsigned char *)work+384;
    memset(child_input,0,24);magic(child_input,"INPUT001");
    if(current.child==3){magic(child_input,"HRCFGQ01");put(child_input,8,6);}
    if(current.config_input==1)put(child_input,8,16);
    if(current.config_input==2)put(child_input,8,7);
    if(current.config_input==3)put(child_input,16,1);
    if(current.config_input==4)child_input[0]^=1;
    if(current.config_input==5)f[5]=23;
    if(delivery){
        if(current.delivery_bad==1)f[1]=2;
        if(current.delivery_bad==2)f[2]=(current.child+1)%8;
        if(current.delivery_bad==3)f[5]--;
        if(current.delivery_bad==4)child_input[0]^=1;
    }
    if(current.mode==BAD_FRAME){CHECK(current.mutation<14);f[current.mutation]=current.mutation_value;}
    previous_call=1;return CALL;
}
static uint64_t pure(unsigned kind,const void *in,uint64_t n,void *out,uint64_t capacity,void *work,uint64_t workspace){
    (void)work;CHECK(in&&n==8);CHECK(kind==current.child||kind==8);
    observed.child_calls++;CHECK(observed.child_calls<10);
    unsigned iteration=child_cursor++;
    if(current.child_mode==CHILD_ERROR)return INVALID;
    if(current.child_mode==CHILD_HIGH_RETURN)return UINT64_C(0x100000020);
    if(current.child_mode==CHILD_GENERIC_WORK_GROW&&!iteration)return grow_frame(out,capacity,1,8192);
    if(current.child_mode==CHILD_GENERIC_OUTPUT_GROW&&!iteration)return grow_frame(out,capacity,2,8192);
    if(current.child_mode==CHILD_BAD_GENERIC_GROW)return grow_frame(out,capacity,3,8192);
    CHECK(capacity>=4096&&workspace>=4096);memset(out,0,(size_t)capacity);
    if(current.child_mode==CHILD_GENERIC_WORK_GROW)CHECK(workspace==8192);
    if(current.child_mode==CHILD_GENERIC_OUTPUT_GROW)CHECK(capacity==8192);
    uint64_t code=kind==0?32:kind==1?256:kind==2?64:kind==6?512:48;
    const char *tag=kind==0?"HJSVR002":kind==1?"PJOPR001":kind==2?"PJBOR001":kind==6?"PJRCR001":"PROFILE1";
    magic(out,current.child_mode==CHILD_BAD_MAGIC?"BADFRAME":tag);
    uint64_t status=current.child_mode==CHILD_STATUS_ONE?1:0;
    uint64_t payload=current.child_mode==CHILD_EXTENT_OVERFLOW?UINT64_MAX:13;
    if(current.child_mode==CHILD_BAD_STATUS)status=99;
    if(current.child_mode==CHILD_RESOURCE)status=4;
    if(kind==0)put(out,16,payload);
    if(kind==1){put(out,status==1?72:56,payload);if(status==0)put(out,64,7);}
    if(kind==2)put(out,24,payload);
    if(kind==6)put(out,56,payload);
    if(!iteration&&(current.child_mode==CHILD_WORK_GROW||current.child_mode==CHILD_OUTPUT_GROW||
       current.child_mode==CHILD_WORK_NONINCREASING||current.child_mode==CHILD_OUTPUT_NONINCREASING)){
        int wg=current.child_mode==CHILD_WORK_GROW||current.child_mode==CHILD_WORK_NONINCREASING;
        status=wg?2:3;
        uint64_t need=current.child_mode==CHILD_WORK_NONINCREASING?workspace:
            current.child_mode==CHILD_OUTPUT_NONINCREASING?capacity:8192;
        if(kind==0)put(out,24,need);
        if(kind==1)put(out,80,need);
        if(kind==6)put(out,64,need);
        if(kind==2){status=2;put(out,24,need-64);}
    }
    put(out,8,status);
    if(current.child_mode==CHILD_BAD_CODE)code++;
    return code;
}
#define PURE(name,kind) static uint64_t name(const void*i,uint64_t n,void*o,uint64_t c,void*w,uint64_t z){return pure(kind,i,n,o,c,w,z);}
PURE(value,0) PURE(params,1) PURE(binding,2) PURE(record,6) PURE(profile,7) PURE(error_image,8)
static uint64_t metadata(const void*i,uint64_t n,void*o,uint64_t c,void*w,uint64_t z){(void)i;(void)n;(void)o;(void)c;(void)w;(void)z;CHECK(0);return INVALID;}
static uint64_t io_image(const void*i,uint64_t n,void*o,uint64_t c,void*w,uint64_t z){(void)i;(void)n;(void)o;(void)c;(void)w;(void)z;CHECK(0);return INVALID;}
static uint64_t mkdir_image(const void*i,uint64_t n,void*o,uint64_t c,void*w,uint64_t z){
    (void)w;(void)z;CHECK(n==64&&c>=32&&memcmp(i,"HSHMKQ01",8)==0);observed.mkdir_calls++;
    memset(o,0,32);magic(o,"HSHMKR01");return 32;
}
uint32_t runtime_observation_audit_mkdir_native(hia_runtime_byte_image image,struct hia_runtime_statx_native_anchor*a,
    const void*i,uint64_t n,void*o,uint64_t c){
    CHECK(image==mkdir_image&&a==&anchor&&n==64&&c>=32&&memcmp(i,"PJAUMQ01",8)==0);
    observed.mkdir_calls++;memset(o,0,32);magic(o,"PJAUMR01");return 32;
}
static uint64_t directory(const void*i,uint64_t n,void*o,uint64_t c,void*w,uint64_t z){
    CHECK(i&&n==8);observed.directory_calls++;CHECK(observed.directory_calls<10);
    unsigned step=directory_cursor++;
    if(current.directory_reply==1)return UINT64_C(0x100000020);
    if(current.directory_reply==2)return 31;
    if(current.directory_reply==3)return grow_frame(o,c,0,8192);
    if(current.directory_reply==4&&!step)return grow_frame(o,c,1,8192);
    if(current.directory_reply==5&&!step)return grow_frame(o,c,2,8192);
    if((current.directory_reply==6||current.directory_reply==7)&&step==0){
        CHECK(z>=1024);uint64_t *f=(void*)((char*)w+256);memset(f,0,112);magic(f,"PJODA001");
        f[1]=1;f[2]=current.directory_reply==6?1:0;f[4]=384;f[5]=f[2]?8:64;f[6]=512;f[7]=256;
        memset((char*)w+384,0,64);magic((char*)w+384,f[2]?"INPUT001":native_backend?"PJAUMQ01":"HSHMKQ01");
        return CALL;
    }
    if((current.directory_reply==6||current.directory_reply==7)&&step==1){
        uint64_t *f=(void*)((char*)w+256);CHECK(f[8]==1&&f[9]==(current.directory_reply==6?48:32));
        CHECK(f[12]==f[9]);
    }
    CHECK(c>=32);memset(o,0,32);magic(o,current.directory_reply==8?"BADFGM01":"HRCFGM01");
    if(current.directory_reply==9)put(o,24,1);
    return 32;
}
static uint64_t io_common(hia_preflight_image image,const void*i,uint64_t n,void*o,uint64_t c,void*w,uint64_t z){
    CHECK(image==io_image&&i&&n==8&&o&&c==64+(4<<20)&&w&&z==(8<<20)+n);observed.record_calls++;
    if(current.record_reply==1)return RESOURCE;
    if(current.record_reply==2)return UINT64_C(0x100000040);
    memset(o,0,80);magic(o,current.record_reply==3?"BADOR001":"PJIOR001");
    put(o,32,current.record_reply==4?(4<<20)+1:16);
    return current.record_reply==5?63:64;
}
uint64_t runtime_process_record_io_call(hia_preflight_image image,const void*i,uint64_t n,void*o,uint64_t c,void*w,uint64_t z){return io_common(image,i,n,o,c,w,z);}
uint64_t runtime_process_record_io_native(hia_preflight_image image,hia_preflight_image meta,struct hia_runtime_statx_native_anchor*a,
    const void*i,uint64_t n,void*o,uint64_t c,void*w,uint64_t z){CHECK(meta==metadata&&a==&anchor);return io_common(image,i,n,o,c,w,z);}
static uint32_t query(void*owner,const void*i,uint64_t n,const void**o,uint64_t*used){
    CHECK(owner==&anchor&&n==24&&memcmp(i,"HRCFGQ01",8)==0&&(word(i,8)==6||word(i,8)==16)&&word(i,16)==0);
    observed.config_calls++;*o=config_bytes;*used=64;
    if(current.config_reply==1){*used=0;return (uint32_t)RESOURCE;}
    if(current.config_reply==2)return (uint32_t)RESOURCE;
    if(current.config_reply==3)return 63;
    if(current.config_reply==4){*o=NULL;return 64;}
    if(current.config_reply==5){*used=31;return 31;}
    return 64;
}
static struct hia_preflight_images old_images={parent,value,params,binding,directory,mkdir_image,error_image,io_image,record,profile};
static struct hia_preflight_native_images new_images={parent,value,params,binding,directory,mkdir_image,error_image,io_image,record,profile,metadata};
static void *create(void){return native_backend?(void*)runtime_observation_preflight_new_native(&new_images,query,&anchor,&anchor):
    (void*)runtime_observation_preflight_new(&old_images,query,&anchor);}
static struct snapshot run(const struct spec *spec,int backend){
    current=*spec;native_backend=backend;memset(&observed,0,sizeof(observed));parent_cursor=child_cursor=directory_cursor=0;previous_call=0;
    memset(config_bytes,0x3b,sizeof(config_bytes));magic(config_bytes,"HRCFGM01");
    for(unsigned i=0;i<sizeof(initial_wire);i++)initial_wire[i]=(unsigned char)(i*13+1);
    unsigned char input[16];memcpy(input,initial_wire,sizeof(input));
    active=create();CHECK(active);
    struct hia_preflight_view view;memset(&view,0xa5,sizeof(view));
    CHECK(api_poll(active,&view)==INVALID&&view.bytes==NULL&&view.count==0&&view.code==0);
    CHECK(api_start(active,NULL,16)==INVALID&&api_start(active,input,0)==INVALID);
    CHECK(api_start(active,input,UINT64_MAX)==RESOURCE);
    CHECK(api_start(active,input,sizeof(input))==0);memset(input,0xcc,sizeof(input));
    CHECK(api_start(active,input,sizeof(input))==INVALID&&api_reset(active)==INVALID&&api_free(active)==INVALID);
    uint64_t used=77;unsigned char bytes[MAX_BYTES];memset(bytes,0xa5,sizeof(bytes));
    CHECK(api_result(active,bytes,sizeof(bytes),&used)==INVALID&&used==0&&bytes[0]==0xa5);
    for(unsigned i=0;i<12;i++){
        uint32_t code=api_poll(active,&view);observed.polls[i]=code;observed.view_code[i]=view.code;
        observed.view_extent[i]=view.count;observed.view_present[i]=view.bytes!=NULL;
        CHECK(api_trace(active,&observed.traces[i])==0);observed.poll_count=i+1;
        memset(config_bytes,0xcc,sizeof(config_bytes));
        if(code!=WAIT)break;
        CHECK(view.bytes==NULL&&view.count==0&&view.code==0);
        if(current.drop_after_wait&&i==0)CHECK(api_drop(active)==0);
    }
    CHECK(observed.poll_count<12&&observed.polls[observed.poll_count-1]!=WAIT);
    CHECK(view.count<=MAX_BYTES);observed.short_used=9;
    if(view.count){
        observed.short_code=api_result(active,bytes,view.count-1,&observed.short_used);
        CHECK(observed.short_code==SHORT&&observed.short_used==0);
        for(unsigned i=0;i<sizeof(bytes);i++)CHECK(bytes[i]==0xa5);
    }
    observed.result_code=api_result(active,observed.output,sizeof(observed.output),&observed.result_used);
    CHECK(observed.result_code==(uint32_t)view.code&&observed.result_used==view.count);
    if(view.count)CHECK(memcmp(view.bytes,observed.output,(size_t)view.count)==0);
    uint64_t before=observed.parent_calls;CHECK(api_poll(active,&view)==observed.result_code&&observed.parent_calls==before);
    CHECK(api_reset(active)==0);struct hia_preflight_trace clear;CHECK(api_trace(active,&clear)==0);
    struct hia_preflight_trace zero={0};CHECK(memcmp(&clear,&zero,sizeof(clear))==0);
    CHECK(api_drop(active)==INVALID&&api_free(active)==0);active=NULL;return observed;
}
static unsigned cases;
static void compare(const char *name,struct spec s){
    label=name;struct snapshot *a=malloc(sizeof(*a)),*b=malloc(sizeof(*b));CHECK(a&&b);
    *a=run(&s,0);*b=run(&s,1);
    if(memcmp(a,b,sizeof(*a))){
        fprintf(stderr,"differential mismatch %s parent=%"PRIu64"/%"PRIu64" child=%"PRIu64"/%"PRIu64" poll=%"PRIu64"/%"PRIu64" last=%"PRIu64"/%"PRIu64"\n",
            name,a->parent_calls,b->parent_calls,a->child_calls,b->child_calls,a->poll_count,b->poll_count,a->result_code,b->result_code);abort();
    }
    if(s.mode==DELIVERY_RETRY){CHECK(a->child_calls==1||s.child==3);CHECK(a->config_calls==(s.child==3));}
    if(s.child==3&&s.mode==DELIVERY_RETRY&&!s.delivery_bad){
        CHECK(a->reply_count==2&&a->reply_code[0]==DELIVERY&&a->reply_code[1]==64&&a->reply_used[1]==64);
        CHECK(a->replies[1][8]==0x3b);
    }
    printf("{\"name\":\"%s\",\"status\":\"PASS\",\"polls\":%"PRIu64",\"parent_calls\":%"PRIu64",\"pure_child_calls\":%"PRIu64",\"final_code\":%"PRIu64",\"final_extent\":%"PRIu64"}\n",
        name,a->poll_count,a->parent_calls,a->child_calls,a->result_code,a->result_used);
    cases++;free(a);free(b);
}
static void constructors(void){
    label="constructors-and-null-api";native_backend=1;
    CHECK(runtime_observation_preflight_new_native(NULL,query,&anchor,&anchor)==NULL);
    CHECK(runtime_observation_preflight_new_native(&new_images,NULL,&anchor,&anchor)==NULL);
    CHECK(runtime_observation_preflight_new_native(&new_images,query,NULL,&anchor)==NULL);
    CHECK(runtime_observation_preflight_new_native(&new_images,query,&anchor,NULL)==NULL);
    struct hia_runtime_statx_native_anchor bad={0};CHECK(runtime_observation_preflight_new_native(&new_images,query,&anchor,&bad)==NULL);
    for(unsigned i=0;i<11;i++){
        struct hia_preflight_native_images copy=new_images;((hia_preflight_image*)&copy)[i]=NULL;
        CHECK(runtime_observation_preflight_new_native(&copy,query,&anchor,&anchor)==NULL);
    }
    for(unsigned i=0;i<10;i++){
        struct hia_preflight_images copy=old_images;((hia_preflight_image*)&copy)[i]=NULL;
        CHECK(runtime_observation_preflight_new(&copy,query,&anchor)==NULL);
    }
    for(int b=0;b<2;b++){
        native_backend=b;struct hia_preflight_view view={0};struct hia_preflight_trace trace={0};uint64_t used=0;char out[1];
        CHECK(api_start(NULL,out,1)==INVALID&&api_poll(NULL,&view)==INVALID&&api_trace(NULL,&trace)==INVALID);
        CHECK(api_result(NULL,out,1,&used)==INVALID&&api_drop(NULL)==INVALID&&api_reset(NULL)==INVALID&&api_free(NULL)==INVALID);
        active=create();CHECK(active);CHECK(api_poll(active,NULL)==INVALID&&api_trace(active,NULL)==INVALID);
        CHECK(api_result(active,NULL,0,&used)==INVALID&&api_result(active,out,1,NULL)==INVALID&&api_free(active)==0);
    }
    puts("{\"name\":\"constructors-and-null-api\",\"status\":\"PASS\"}");cases++;
}
int main(void){
    CHECK(sysconf(_SC_PAGESIZE)==4096);CHECK(hia_runtime_statx_native_init(&anchor)==0);constructors();
    char name[100];struct spec base={.mode=NORMAL,.child=0,.terminal_code=64};
    unsigned kinds[]={0,1,2,6,7};
    for(unsigned k=0;k<5;k++){
        for(unsigned m=0;m<=CHILD_BAD_GENERIC_GROW;m++){
            unsigned kind=kinds[k];
            if(kind==7&&m!=CHILD_OK&&m!=CHILD_ERROR&&m!=CHILD_HIGH_RETURN&&m!=CHILD_GENERIC_WORK_GROW&&m!=CHILD_GENERIC_OUTPUT_GROW&&m!=CHILD_BAD_GENERIC_GROW)continue;
            if(kind==2&&(m==CHILD_WORK_GROW||m==CHILD_WORK_NONINCREASING))continue;
            struct spec s=base;s.child=kind;s.child_mode=m;snprintf(name,sizeof(name),"pure-%u-mode-%u",kind,m);compare(name,s);
        }
    }
    for(unsigned i=0;i<14;i++){
        struct spec s=base;s.mode=BAD_FRAME;s.mutation=i;
        s.mutation_value=i==0?0:i==1?2:i==2?8:i==3?2:(i==4||i==6)?1025:(i==5||i==7)?UINT64_MAX:1;
        snprintf(name,sizeof(name),"parent-frame-word-%u",i);compare(name,s);
    }
    for(unsigned i=0;i<7;i++){
        struct spec s=base;s.mode=BAD_PARENT_GROW;s.mutation=i==0?0:i==1?3:i==2?1:2;
        s.mutation_value=i==2?1024:i==3?64:i==4?UINT64_MAX:8192;s.delivery_bad=i==5?1:i==6?2:0;
        snprintf(name,sizeof(name),"parent-grow-reject-%u",i);compare(name,s);
    }
    for(unsigned i=0;i<5;i++){
        struct spec s=base;s.mode=DELIVERY_RETRY;s.delivery_bad=i;s.terminal_payload=127;
        snprintf(name,sizeof(name),"retained-delivery-%u",i);compare(name,s);
    }
    for(unsigned i=0;i<6;i++){
        struct spec s=base;s.child=3;s.config_input=i;snprintf(name,sizeof(name),"installed-query-input-%u",i);compare(name,s);
        s=base;s.child=3;s.config_reply=i;snprintf(name,sizeof(name),"installed-query-output-%u",i);compare(name,s);
    }
    struct spec s=base;s.child=3;s.mode=DELIVERY_RETRY;s.terminal_payload=99;compare("configuration-copy-before-yield",s);
    for(unsigned i=0;i<6;i++){s=base;s.child=5;s.record_reply=i;snprintf(name,sizeof(name),"record-child-output-%u",i);compare(name,s);}
    for(unsigned i=0;i<10;i++){s=base;s.child=4;s.directory_reply=i;snprintf(name,sizeof(name),"directory-child-output-%u",i);compare(name,s);}
    uint64_t codes[]={0,63,64,65,INVALID,RESOURCE,UINT64_C(0x100000040),UINT64_MAX};
    for(unsigned i=0;i<sizeof(codes)/sizeof(codes[0]);i++){s=base;s.mode=TERMINAL_ONLY;s.terminal_code=codes[i];snprintf(name,sizeof(name),"parent-terminal-%u",i);compare(name,s);}
    s=base;s.mode=TERMINAL_ONLY;s.terminal_bad_magic=1;compare("parent-terminal-magic",s);
    s=base;s.mode=TERMINAL_ONLY;s.terminal_overflow=1;compare("parent-terminal-overflow",s);
    s=base;s.mode=TERMINAL_ONLY;s.terminal_payload=12000;compare("parent-output-growth-and-short-retry",s);
    s=base;s.drop_after_wait=1;compare("actual-future-drop-retains-no-effects",s);
    s=base;s.busy_probe=1;compare("same-owner-reentry-is-refused",s);
    printf("{\"status\":\"PASS\",\"comparison_cases\":%u,\"actual_hia_images_executed\":false,\"installed_owner_qualified\":false}\n",cases);
    return 0;
}
