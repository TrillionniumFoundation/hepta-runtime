// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Mechanical Linux effects and one shared statx availability cell.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "observation_audit_mkdir_carrier.h"
static uint64_t word(const void *p,size_t at){uint64_t x;memcpy(&x,(const char*)p+at,8);return x;}
static void put(void *p,size_t at,uint64_t x){memcpy((char*)p+at,&x,8);}
#ifdef HIA_OBSERVATION_AUDIT_OBSERVED
extern void hia_observation_audit_mkdir_observed(uint64_t,uint64_t,uint64_t);
#endif
uint32_t runtime_observation_audit_mkdir(
    hia_observation_audit_image image,struct hia_runtime_statx_cell *cell,
    const void *source,uint64_t bytes,void *out,uint64_t capacity){
    const uint64_t pending=0xfffffffdU,invalid=0xffffffffU,resource=0xfffffffcU;
    if(!image||!cell||!source||!out||bytes<64||memcmp(source,"PJAUMQ01",8))return (uint32_t)invalid;
    uint64_t length=word(source,24);
    if(length!=bytes-64)return (uint32_t)invalid;
    if(bytes>SIZE_MAX||length>(SIZE_MAX-522)/10)return (uint32_t)resource;
    if(capacity<32)return 0xfffffffeU;
    size_t work_bytes=512+10*((size_t)length+1);
    unsigned char *input=malloc((size_t)bytes),*work=calloc(1,work_bytes);
    unsigned char answer[32];
    uint64_t code=resource,sequence=0;
    if(!input||!work)goto done;
    memcpy(input,source,(size_t)bytes);memset(answer,0xa5,sizeof(answer));
    for(;;){
        code=image(input,bytes,answer,sizeof(answer),work,work_bytes);
        if(code!=pending)break;
        unsigned char *frame=work+96;
        uint64_t action=word(frame,16),position=word(frame,24),count=word(frame,32);
        if(memcmp(frame,"PJAUMFX1",8)||word(frame,8)!=sequence+1||action<1||action>6){
            code=invalid;break;
        }
        uint64_t combined=0;
        for(unsigned i=6;i<12;i++)combined|=word(frame,8*i);
        if(combined){code=invalid;break;}
#ifdef HIA_OBSERVATION_AUDIT_OBSERVED
        hia_observation_audit_mkdir_observed((uint64_t)syscall(SYS_gettid),sequence+1,action);
#endif
        uint64_t value=0,error=0,mode=0,argument=word(frame,40);
        if(action==5||action==6){
            if(position||count||(action==5&&argument)||(action==6&&(argument<1||argument>2))){
                code=invalid;break;
            }
            int result=action==5?hia_runtime_statx_load(cell,&value):hia_runtime_statx_store(cell,argument);
            if(result){code=invalid;break;}
        }else{
            unsigned char metadata[256]={0};
            long actual;
            if(action==3){
                if(position||count||argument!=4095){code=invalid;break;}
                actual=syscall(SYS_statx,0,NULL,0,4095,NULL);
            }else{
                if(position>=work_bytes||count>=work_bytes-position||
                   work[position+count]||memchr(work+position,0,(size_t)count)){
                    code=invalid;break;
                }
                const void *path=work+position;
                if(action==1&&argument==0777)actual=syscall(SYS_mkdir,path,0777);
                else if(action==2&&argument==4095){
                    actual=syscall(SYS_statx,-100,path,0,4095,metadata);
                    if(actual==0){uint16_t m;memcpy(&m,metadata+28,2);mode=m;}
                }else if(action==4&&argument==0){
                    actual=syscall(SYS_newfstatat,-100,path,metadata,0);
                    if(actual==0){uint32_t m;memcpy(&m,metadata+24,4);mode=m;}
                }else{code=invalid;break;}
            }
            if(actual==0)value=0;
            else if(actual==-1){error=(uint64_t)errno;value=0-error;}
            else{code=invalid;break;}
        }
        put(frame,48,1);put(frame,56,value);put(frame,64,error);put(frame,72,mode);
        put(input,8,2);put(input,16,0);sequence++;
    }
    if(code==32){
        if(memcmp(answer,"PJAUMR01",8)||word(answer,8)>2||word(answer,24))code=invalid;
        else memcpy(out,answer,32);
    }else if(code>UINT32_MAX||code<0xffff0000U)code=invalid;
done:
    free(input);free(work);return (uint32_t)code;
}

