// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Raw syscall and atomic effects only; HIA owns fallback, errors and FileAttr.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/stat.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "statx_metadata_carrier.h"
_Static_assert(sizeof(struct stat)==144,"fixed GNU x86_64 stat");
_Static_assert(offsetof(struct stat,st_dev)==0&&offsetof(struct stat,st_ino)==8&&
    offsetof(struct stat,st_nlink)==16&&offsetof(struct stat,st_mode)==24&&
    offsetof(struct stat,st_uid)==28&&offsetof(struct stat,st_gid)==32&&
    offsetof(struct stat,st_rdev)==40&&offsetof(struct stat,st_size)==48&&
    offsetof(struct stat,st_blksize)==56&&offsetof(struct stat,st_blocks)==64&&
    offsetof(struct stat,st_atim)==72&&offsetof(struct stat,st_mtim)==88&&
    offsetof(struct stat,st_ctim)==104,"fixed GNU x86_64 stat fields");
_Static_assert(sizeof(struct statx)==256&&offsetof(struct statx,stx_mask)==0&&
    offsetof(struct statx,stx_blksize)==4&&offsetof(struct statx,stx_nlink)==16&&
    offsetof(struct statx,stx_uid)==20&&offsetof(struct statx,stx_gid)==24&&
    offsetof(struct statx,stx_mode)==28&&offsetof(struct statx,stx_ino)==32&&
    offsetof(struct statx,stx_size)==40&&offsetof(struct statx,stx_blocks)==48&&
    offsetof(struct statx,stx_atime)==64&&offsetof(struct statx,stx_btime)==80&&
    offsetof(struct statx,stx_ctime)==96&&offsetof(struct statx,stx_mtime)==112&&
    offsetof(struct statx,stx_rdev_major)==128&&offsetof(struct statx,stx_rdev_minor)==132&&
    offsetof(struct statx,stx_dev_major)==136&&offsetof(struct statx,stx_dev_minor)==140,
    "fixed Linux statx fields");
static uint64_t word(const void *p,size_t at){uint64_t x;memcpy(&x,(const char*)p+at,8);return x;}
static void put(void *p,size_t at,uint64_t x){memcpy((char*)p+at,&x,8);}
#ifdef HIA_OBSERVATION_AUDIT_OBSERVED
extern void hia_statx_metadata_observed(uint64_t,uint64_t,uint64_t);
#endif
uint32_t runtime_statx_metadata(hia_runtime_byte_image image,
    struct hia_runtime_statx_cell *cell,uint64_t mode,int descriptor,
    const void *path,uint64_t path_bytes,void *out,uint64_t capacity){
    const uint64_t pending=0xfffffffdU,invalid=0xffffffffU,resource=0xfffffffcU;
    if(!image||cell!=hia_runtime_statx_global()||!out||(!path&&path_bytes)||
       mode>2||(mode==0&&path_bytes))return (uint32_t)invalid;
    if(capacity<224)return 0xfffffffeU;
    if(path_bytes>SIZE_MAX-1025)return (uint32_t)resource;
    size_t bytes=64+(size_t)path_bytes,work_bytes=1025+(size_t)path_bytes;
    unsigned char *input=calloc(1,bytes),*work=calloc(1,work_bytes);
    unsigned char answer[224];uint64_t code=resource,sequence=0;
    if(!input||!work)goto done;
    memcpy(input,"PJRSMQ01",8);put(input,8,1);put(input,16,mode);
    put(input,24,(uint64_t)(int64_t)descriptor);put(input,32,path_bytes);
    if(path_bytes)memcpy(input+64,path,(size_t)path_bytes);
    for(;;){
        code=image(input,bytes,answer,sizeof(answer),work,work_bytes);
        if(code!=pending)break;
        unsigned char *frame=work+128;
        uint64_t action=word(frame,16),fd=word(frame,24),at=word(frame,32);
        uint64_t count=word(frame,40),flags=word(frame,48),mask=word(frame,56);
        if(memcmp(frame,"PJRSMFX1",8)||word(frame,8)!=sequence+1||action<1||action>6||
           word(frame,64)||word(frame,72)||word(frame,80)||word(frame,88)){
            code=invalid;break;
        }
#ifdef HIA_OBSERVATION_AUDIT_OBSERVED
        hia_statx_metadata_observed((uint64_t)syscall(SYS_gettid),sequence+1,action);
#endif
        uint64_t value=0,error=0,extent=0;
        if(action==5||action==6){
            if(fd||at||count||flags||(action==5&&mask)||(action==6&&(mask<1||mask>2))){
                code=invalid;break;
            }
            int result=action==5?hia_runtime_statx_load(cell,&value):hia_runtime_statx_store(cell,mask);
            if(result){code=invalid;break;}
        }else{
            long result;
            if(action==2){
                if(fd||at||count||flags||mask!=4095){code=invalid;break;}
                result=syscall(SYS_statx,0,NULL,0,4095,NULL);
            }else{
                if(fd!=(uint64_t)(int64_t)descriptor){code=invalid;break;}
                if(action==3){
                    if(mode||at||count||flags||mask){code=invalid;break;}
                    result=syscall(SYS_fstat,descriptor,work+256);extent=144;
                }else{
                    uint64_t expected_flags=mode==0?4096:mode==2?256:0;
                    if(at!=1024||count!=path_bytes||flags!=expected_flags||
                       work[1024+path_bytes]||memchr(work+1024,0,(size_t)path_bytes)){
                        code=invalid;break;
                    }
                    if(action==1&&mask==4095){
                        result=syscall(SYS_statx,descriptor,work+1024,(int)flags,4095,work+256);extent=256;
                    }else if(action==4&&mode&&mask==0){
                        result=syscall(SYS_newfstatat,descriptor,work+1024,work+256,(int)flags);extent=144;
                    }else{code=invalid;break;}
                }
            }
            if(result==0)value=0;
            else if(result==-1){error=(uint64_t)errno;value=0-error;extent=0;}
            else{code=invalid;break;}
        }
        put(frame,64,1);put(frame,72,value);put(frame,80,error);put(frame,88,extent);
        put(input,8,2);sequence++;
    }
    if(code==224){
        if(memcmp(answer,"PJRSMR01",8)||word(answer,8)>2||word(answer,24)>1)code=invalid;
        else memcpy(out,answer,sizeof(answer));
    }else if(code>UINT32_MAX||code<0xffff0000U)code=invalid;
done:
    free(input);free(work);return (uint32_t)code;
}
