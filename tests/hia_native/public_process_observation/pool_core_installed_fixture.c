// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
/* TEST ONLY. Actual installed Profile/Root/agent plus Core, in the complete
 * retained engine. No public selector or externally supplied capability. */
#include "pool_core_verification_native_bridge.h"

#define F_CORE 1008
#define F_STOP 1024
#define F_SERIAL 1040
#define F_REQUEST 1280
#define F_SCHEDULE 2112
#define F_WAIT UINT64_C(0xffffffdf)
#define F_BUSY UINT64_C(0xfffffff9)

static uint64_t schedule_budget(void *p) {
    uint64_t *s=p;__atomic_add_fetch(s+2,1,__ATOMIC_RELAXED);
    return __atomic_load_n(s,__ATOMIC_ACQUIRE);
}
static uint64_t schedule_start(void *p) {
    uint64_t *s=p;__atomic_add_fetch(s+3,1,__ATOMIC_RELAXED);
    return __atomic_load_n(s+1,__ATOMIC_ACQUIRE);
}
uint64_t pool_core_fixture_query_enter(void *raw) {
    uint64_t *lease=raw;
    for(;;) {
        uint64_t before=0;
        if(__atomic_compare_exchange_n(lease,&before,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED)) {
            __atomic_add_fetch(lease+1,1,__ATOMIC_RELAXED);return 0;
        }
        if(before!=1)return POOL_INVALID;
        long rc=pc_syscall(202,(long)lease,128,1,0,0,0);
        if(rc && rc!=-4 && rc!=-11)return POOL_INVALID;
    }
}
uint64_t pool_core_fixture_query_leave(void *raw) {
    uint64_t *lease=raw;
    if(__atomic_load_n(lease,__ATOMIC_ACQUIRE)!=1)return POOL_INVALID;
    __atomic_add_fetch(lease+2,1,__ATOMIC_RELAXED);
    __atomic_store_n(lease,0,__ATOMIC_RELEASE);
    return pc_syscall(202,(long)lease,129,1,0,0,0)<0?POOL_INVALID:0;
}
static int write_all(const void *p,uint64_t n) {
    const unsigned char *s=p;
    while(n){long k=pc_syscall(1,1,(long)s,(long)n,0,0,0);if(k==-4)continue;if(k<=0 || (uint64_t)k>n)return 0;s+=k;n-=(uint64_t)k;}
    return 1;
}
uint64_t pool_core_fixture_run_native(unsigned char *f,const struct pool_core_verification_images *images) {
    uint64_t engine=pc_word(f+72),slot=0,rc=0,n=0;const void *data=NULL;
    if(engine>1 || pc_word(f+88)!=64)return POOL_INVALID;
    uint64_t q[8];pc_copy(q,(const void *)(uintptr_t)pc_word(f+24),64);
    if(q[0]!=UINT64_C(0x3130515456435048) || q[1]>10 || q[2]>=32 || q[7])return POOL_INVALID;
    slot=q[2];
    struct pool_core_verification_native **core=(void *)(f+F_CORE+engine*8);
    struct pool_core_verification_request **request=(void *)(f+F_REQUEST+(engine*32+slot)*8);
    _Atomic uint64_t *stop=(void *)(f+F_STOP+engine*8);
    uint64_t *schedule=(void *)(f+F_SCHEDULE+engine*64);
    uint64_t snapshot[5]={0};
    if(q[1]==0) {
        if(*core || q[2] || q[3] || q[4] || q[5] || q[6])return POOL_INVALID;
        struct pool_validation_native_serial *serial=(void *)(f+F_SERIAL);
        rc=pool_validation_native_serial_init(serial);if(rc)return rc;
        schedule[0]=1;schedule[1]=0;
        struct pool_core_select_capability select={schedule,schedule_budget,schedule_start};
        rc=runtime_pool_core_verification_new_native(images,(const void *)(uintptr_t)pc_word(f+512+engine*8),
            (void *)(uintptr_t)pc_word(f+880+engine*8),(void *)(f+544),stop,serial,&select,core);
    } else if(q[1]==1) {
        if(!*core || *request || q[6])return POOL_INVALID;
        rc=runtime_pool_core_verification_start_native(*core,q[3],q[4],q[5],request);
    } else if(q[1]==2 || q[1]==3) {
        if(!*request || q[3] || q[4] || q[5] || q[6])return POOL_INVALID;
        if(q[1]==2)rc=runtime_pool_core_verification_poll_native(*request);
        else rc=runtime_pool_core_verification_result_native(*request,&data,&n);
        if(q[1]==2 && rc>=64 && rc<UINT64_C(0xffffff00)) {
            uint64_t read=runtime_pool_core_verification_result_native(*request,&data,&n);
            if(read!=rc || n!=rc || data==NULL)return POOL_INVALID;
        }
    } else if(q[1]==4 || q[1]==5) {
        if(!*request || q[3] || q[4] || q[5] || q[6])return POOL_INVALID;
        if(q[1]==4)rc=runtime_pool_core_verification_drop_native(*request);
        else {rc=runtime_pool_core_verification_free_request_native(*request);if(!rc)*request=NULL;}
    } else if(q[1]==6) {
        if(!*core || q[2] || q[3] || q[4] || q[5] || q[6])return POOL_INVALID;
        rc=runtime_pool_core_verification_snapshot_native(*core,&snapshot[0],&snapshot[1]);
        snapshot[2]=schedule[2];snapshot[3]=schedule[3];snapshot[4]=(uint64_t)(int64_t)runtime_pool_core_verification_wake_fd_native(*core);
        data=snapshot;n=sizeof(snapshot);
    } else if(q[1]==7) {
        if(!*core || q[2] || q[3]!=1 || q[4] || q[5] || q[6])return POOL_INVALID;
        atomic_store_explicit(stop,1,memory_order_release);
    } else if(q[1]==8) {
        if(!*core || q[2] || q[3] || q[4] || q[5] || q[6])return POOL_INVALID;
        rc=runtime_pool_core_verification_free_native(*core);if(!rc)*core=NULL;
    } else if(q[1]==9) {
        if(!*core || q[2] || q[3]>1 || q[4]>1 || q[5] || q[6])return POOL_INVALID;
        /* Explicit private test scheduler observations, never public bytes. */
        __atomic_store_n(schedule,q[3],__ATOMIC_RELEASE);__atomic_store_n(schedule+1,q[4],__ATOMIC_RELEASE);
    } else {
        if(q[2] || q[3] || q[4] || q[5] || q[6])return POOL_INVALID;
        snapshot[0]=pc_word(f+F_CORE);snapshot[1]=pc_word(f+F_CORE+8);
        data=snapshot;n=16;
    }
    uint64_t header[13]={UINT64_C(0x3230525846534648),engine,1003,rc,n,
        __atomic_load_n((uint64_t *)(f+856),__ATOMIC_ACQUIRE),__atomic_load_n((uint64_t *)(f+864),__ATOMIC_ACQUIRE),
        0,0,0,0,0,n};
    if(!write_all(header,sizeof(header)) || (n && !write_all(data,n)))return POOL_INVALID;
    return 0;
}
uint64_t pool_core_fixture_cleanup_native(unsigned char *f) {
    uint64_t low=0,high=0;if(pc_clock(&low,&high))return POOL_INVALID;
    uint64_t until=low+UINT64_C(30000000000);if(until<low)return POOL_INVALID;
    for(unsigned engine=0;engine<2;++engine) {
        struct pool_core_verification_native **core=(void *)(f+F_CORE+engine*8);
        if(!*core)continue;
        atomic_store_explicit((_Atomic uint64_t *)(f+F_STOP+engine*8),1,memory_order_release);
        for(unsigned i=0;i<32;++i) {
            struct pool_core_verification_request **r=(void *)(f+F_REQUEST+(engine*32+i)*8);
            if(*r){if(runtime_pool_core_verification_free_request_native(*r))return POOL_INVALID;*r=NULL;}
        }
        for(;;) {
            uint64_t rc=runtime_pool_core_verification_free_native(*core);
            if(!rc){*core=NULL;break;}
            if(rc!=F_BUSY || pc_clock(&low,&high) || high || low>=until)return POOL_INVALID;
            const uint64_t nap[2]={0,1000000};long k=pc_syscall(35,(long)nap,0,0,0,0,0);
            if(k && k!=-4)return POOL_INVALID;
        }
    }
    return 0;
}
