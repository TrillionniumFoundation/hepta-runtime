// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Test carrier only. No public object links these blocking observations.
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed=PTHREAD_COND_INITIALIZER;
static uint64_t action_gate,token_gate,entered,released,blocked,expired;
static uint64_t tids[64],sync_entered,sync_released,sync_mode,sync_tid;
static uint64_t return_count[64],return_codes[64][16],return_bytes[64];
static unsigned char return_output[64][512];
static void *return_owner[64];
static uint64_t reentry_enabled,reentry_seen,reentry_code,reentry_before,reentry_after;
extern const void *jobs_audit_output(void *);
extern uint64_t jobs_audit_invoke(void *,const void *,uint64_t);
extern uint64_t jobs_audit_pending_token(void *);
void hia_observation_audit_return_observed(uint64_t identity,uint64_t code,void *owner){
    if(!identity||identity>64)return;
    const void *output=code>=32&&code<0xffff0000ULL?jobs_audit_output(owner):NULL;
    pthread_mutex_lock(&lock);
    uint64_t index=identity-1,count=return_count[index]++;
    return_owner[index]=owner;
    if(count<16)return_codes[index][count]=code;
    if(output){
        uint64_t bytes=code<sizeof(return_output[index])?code:sizeof(return_output[index]);
        memcpy(return_output[index],output,(size_t)bytes);return_bytes[index]=bytes;
    }
    pthread_mutex_unlock(&lock);
}
uint64_t hia_test_return_count(uint64_t identity){
    pthread_mutex_lock(&lock);uint64_t x=identity&&identity<=64?return_count[identity-1]:0;
    pthread_mutex_unlock(&lock);return x;
}
uint64_t hia_test_return_code(uint64_t identity,uint64_t index){
    pthread_mutex_lock(&lock);uint64_t x=identity&&identity<=64&&index<16?return_codes[identity-1][index]:UINT64_MAX;
    pthread_mutex_unlock(&lock);return x;
}
uint64_t hia_test_return_output(uint64_t identity,void *output,uint64_t capacity){
    pthread_mutex_lock(&lock);uint64_t n=identity&&identity<=64?return_bytes[identity-1]:0;
    if(n&&output&&capacity>=n)memcpy(output,return_output[identity-1],(size_t)n);
    pthread_mutex_unlock(&lock);return n;
}
void hia_test_reentry_arm(uint64_t enabled){
    pthread_mutex_lock(&lock);reentry_enabled=enabled;reentry_seen=reentry_code=reentry_before=reentry_after=0;
    pthread_mutex_unlock(&lock);
}
uint64_t hia_test_reentry_value(uint64_t index){
    pthread_mutex_lock(&lock);uint64_t value=index==0?reentry_seen:index==1?reentry_code:index==2?reentry_before:reentry_after;
    pthread_mutex_unlock(&lock);return value;
}
int64_t hia_test_spurious_wake(void *owner){
    /* Exact fixed pump JA_LOCK offset. Wake only, never mutate the lease. */
    return syscall(SYS_futex,(unsigned char*)owner+64,FUTEX_WAKE_PRIVATE,INT_MAX,NULL,NULL,0);
}
static struct timespec deadline(void){
    struct timespec result;clock_gettime(CLOCK_REALTIME,&result);result.tv_sec+=10;return result;
}
int hia_test_arm(uint64_t action,uint64_t token){
    pthread_mutex_lock(&lock);
    int result=blocked?EBUSY:0;
    if(!result){
        action_gate=action;token_gate=token;entered=released=expired=0;
        memset(return_count,0,sizeof(return_count));memset(return_codes,0,sizeof(return_codes));
        memset(return_bytes,0,sizeof(return_bytes));memset(return_output,0,sizeof(return_output));
        memset(return_owner,0,sizeof(return_owner));
    }
    pthread_mutex_unlock(&lock);return result;
}
int hia_test_release(uint64_t mask){
    pthread_mutex_lock(&lock);released|=mask;pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&lock);return 0;
}
uint64_t hia_test_entered(void){pthread_mutex_lock(&lock);uint64_t x=entered;pthread_mutex_unlock(&lock);return x;}
uint64_t hia_test_blocked(void){pthread_mutex_lock(&lock);uint64_t x=blocked;pthread_mutex_unlock(&lock);return x;}
uint64_t hia_test_expired(void){pthread_mutex_lock(&lock);uint64_t x=expired;pthread_mutex_unlock(&lock);return x;}
uint64_t hia_test_tid(uint64_t identity){
    pthread_mutex_lock(&lock);uint64_t x=identity&&identity<=64?tids[identity-1]:0;
    pthread_mutex_unlock(&lock);return x;
}
void hia_observation_audit_observed(uint64_t identity,uint64_t action,uint64_t token){
    if(!identity||identity>64)return;
    pthread_mutex_lock(&lock);tids[identity-1]=(uint64_t)syscall(SYS_gettid);
    if(action==3&&reentry_enabled&&!reentry_seen){
        reentry_seen=1;
        reentry_before=jobs_audit_pending_token(return_owner[identity-1]);
        reentry_code=jobs_audit_invoke(return_owner[identity-1],NULL,0);
        reentry_after=jobs_audit_pending_token(return_owner[identity-1]);
    }
    if(action==action_gate&&(!token_gate||token==token_gate)){
        uint64_t bit=UINT64_C(1)<<(identity-1);entered|=bit;blocked++;
        struct timespec until=deadline();pthread_cond_broadcast(&changed);
        while(!(released&bit)){
            int result=pthread_cond_timedwait(&changed,&lock,&until);
            if(result){expired++;break;}
        }
        blocked--;
    }
    pthread_mutex_unlock(&lock);
}
int hia_test_sync_arm(uint64_t mode){
    pthread_mutex_lock(&lock);sync_mode=mode;sync_entered=sync_released=sync_tid=0;
    pthread_mutex_unlock(&lock);return 0;
}
void hia_test_sync_release(void){
    pthread_mutex_lock(&lock);sync_released=1;pthread_cond_broadcast(&changed);pthread_mutex_unlock(&lock);
}
uint64_t hia_test_sync_entered(void){pthread_mutex_lock(&lock);uint64_t x=sync_entered;pthread_mutex_unlock(&lock);return x;}
uint64_t hia_test_sync_tid(void){pthread_mutex_lock(&lock);uint64_t x=sync_tid;pthread_mutex_unlock(&lock);return x;}
int64_t hia_observation_audit_sync_observed(int descriptor){
    (void)descriptor;pthread_mutex_lock(&lock);sync_entered++;sync_tid=(uint64_t)syscall(SYS_gettid);
    uint64_t mode=sync_mode;int64_t result=mode==2?-EIO:0;
    if(mode==1){
        struct timespec until=deadline();
        while(!sync_released){
            int status=pthread_cond_timedwait(&changed,&lock,&until);
            if(status){expired++;result=-status;break;}
        }
    }
    pthread_mutex_unlock(&lock);return result;
}
void hia_observation_audit_mkdir_observed(uint64_t tid,uint64_t sequence,uint64_t action){
    (void)tid;(void)sequence;(void)action;
}
void hia_statx_metadata_observed(uint64_t tid,uint64_t sequence,uint64_t action){
    (void)tid;(void)sequence;(void)action;
}
