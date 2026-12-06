// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Qualification-only observation and malformed child replies. Not shipped.
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include "borrowed_bytes_carrier.h"
static pthread_mutex_t mutex=PTHREAD_MUTEX_INITIALIZER;
static uint64_t count,rows[1024][4],overflow;
static hia_runtime_byte_image original;
static uint64_t fault;
static void record(uint64_t kind,uint64_t tid,uint64_t sequence,uint64_t action){
    pthread_mutex_lock(&mutex);
    if(count<1024){
        rows[count][0]=kind;rows[count][1]=tid;rows[count][2]=sequence;rows[count][3]=action;count++;
    }else overflow=1;
    pthread_mutex_unlock(&mutex);
}
void hia_observation_audit_observed(uint64_t identity,uint64_t action,uint64_t token){
    record(0,identity,token,action);
}
void hia_observation_audit_mkdir_observed(uint64_t tid,uint64_t sequence,uint64_t action){
    record(1,tid,sequence,action);
}
void hia_statx_metadata_observed(uint64_t tid,uint64_t sequence,uint64_t action){
    record(2,tid,sequence,action);
}
uint64_t hia_test_metadata_log(void *output,uint64_t capacity){
    pthread_mutex_lock(&mutex);
    uint64_t bytes=count*sizeof(rows[0]);
    if(overflow||!output||capacity<bytes)bytes=UINT64_MAX;
    else memcpy(output,rows,(size_t)bytes);
    pthread_mutex_unlock(&mutex);return bytes;
}
int hia_test_metadata_configure(hia_runtime_byte_image image,uint64_t mode){
    if(!image||mode>9)return -1;
    /* The qualification waits for all real workers before changing this
     * private fixture. Production has neither this wrapper nor a setter. */
    original=image;fault=mode;return 0;
}
static void put(void *p,uint64_t at,uint64_t value){memcpy((char*)p+at,&value,8);}
uint64_t hia_test_metadata_image(const void *s,uint64_t sn,void *o,uint64_t on,void *w,uint64_t wn){
    uint64_t value=original(s,sn,o,on,w,wn);
    if(value!=224||!fault)return value;
    if(fault==1)put(o,16,5); /* A success may not carry an errno. */
    else if(fault>=2&&fault<=4){
        memset((char*)o+24,0,200);put(o,8,1);put(o,16,fault==2?0:fault==3?4096:13);
        if(fault==4)put(o,32,1); /* A failed child may not publish a stat prefix. */
    }else if(fault==5){memset((char*)o+16,0,208);put(o,8,2);}
    else if(fault==6)put(o,200,1);
    else if(fault==7)return UINT64_C(0x1000000e0);
    else if(fault==8)return UINT64_C(0xfffffffc);
    else if(fault==9)return UINT64_C(0xfffffffe);
    return value;
}
