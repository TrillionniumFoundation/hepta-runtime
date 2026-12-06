// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
/* TEST ONLY: actual already spawned children, raw syscalls and FIFO waiters.
 * This capability is deliberately NOT the production Tokio reaper/driver.
 * It proves outer OwnedChild methods with real kernel children; it cannot be
 * used as evidence for Child spawn, SignalReaper, timer-wheel or scheduler. */
#include "pool_owned_child_native_bridge.h"
#define TEST_MAGIC UINT64_C(0x3154534554434f48)
#define T_INVALID UINT64_C(0xffffffff)
#define T_RESOURCE UINT64_C(0xfffffffc)
#define T_LIMIT UINT64_C(0x7fffffffffffffff)
struct test_node {const void *key;uint64_t ordinal,held,timer,sec,nanos;};
struct test_context {
    uint64_t self,magic,pid,fd,done,status,next_ordinal,log_count;
    struct pool_map map;
    struct test_node nodes[128];
    const void *held;
    uint64_t logs[16384][4];
};
static struct test_context *test_valid(void *raw) {
    struct test_context *c=raw;
    return c && c->self==(uint64_t)(uintptr_t)c && c->magic==TEST_MAGIC?c:NULL;
}
static struct test_node *test_node(struct test_context *c,const void *key,int create) {
    struct test_node *free_node=NULL;
    for(unsigned i=0;i<128;++i){if(c->nodes[i].key==key)return &c->nodes[i];if(!c->nodes[i].key && !free_node)free_node=&c->nodes[i];}
    if(!create || !free_node || c->next_ordinal==UINT64_MAX)return NULL;
    free_node->key=key;free_node->ordinal=++c->next_ordinal;return free_node;
}
static uint64_t test_log(struct test_context *c,uint64_t op,const void *key,uint64_t x,uint64_t y) {
    if(c->log_count==16384)return T_RESOURCE;
    struct test_node *n=test_node(c,key,0);uint64_t *row=c->logs[c->log_count++];row[0]=op;row[1]=n?n->ordinal:0;row[2]=x;row[3]=y;return 0;
}
static uint64_t test_lock(void *raw,const void *key) {
    struct test_context *c=test_valid(raw);if(!c || !key)return T_INVALID;
    struct test_node *n=test_node(c,key,1);if(!n)return T_RESOURCE;
    uint64_t first=n->ordinal;
    for(unsigned i=0;i<128;++i)if(c->nodes[i].key && c->nodes[i].ordinal<first)first=c->nodes[i].ordinal;
    uint64_t pending=c->held!=NULL || first!=n->ordinal;
    if(!pending){c->held=key;n->held=1;}
    uint64_t rc=test_log(c,1,key,pending,0);return rc?rc:pending;
}
static uint64_t test_cancel(void *raw,const void *key) {
    struct test_context *c=test_valid(raw);if(!c)return T_INVALID;
    struct test_node *n=test_node(c,key,0);if(!n)return 0;
    if(n->timer)return T_INVALID;
    uint64_t rc=test_log(c,2,key,n->held,0);if(rc)return rc;
    if(c->held==key)c->held=NULL;
    pc_zero(n,sizeof(*n));return 0;
}
static uint64_t test_wait_actual(struct test_context *c,uint64_t out[4]) {
    pc_zero(out,32);
    if(c->done){out[0]=1;out[1]=c->status;return 0;}
    int status=0;long ret=pc_syscall(61,(long)c->pid,(long)&status,1,0,0,0);
    if(ret<0){out[0]=2;out[2]=(uint64_t)-ret;return 0;}
    if(ret==0)return 0;
    if((uint64_t)ret!=c->pid)return T_INVALID;
    c->done=1;c->status=(uint64_t)(int64_t)status;out[0]=1;out[1]=c->status;return 0;
}
static uint64_t test_try(void *raw,const void *key,uint64_t out[4]) {
    struct test_context *c=test_valid(raw);if(!c || c->held!=key)return T_INVALID;
    uint64_t rc=test_wait_actual(c,out);if(rc)return rc;return test_log(c,3,key,out[0],out[2]?out[2]:out[1]);
}
static uint64_t test_wait(void *raw,const void *key,uint64_t out[4]) {
    struct test_context *c=test_valid(raw);if(!c || c->held!=key || !c->fd)return T_INVALID;
    pc_zero(out,32);
    if(c->done){out[0]=1;out[1]=c->status;return test_log(c,4,key,1,out[1]);}
    struct {int fd;short events,revents;} p={(int)c->fd-1,1,0};
    long ret=pc_syscall(7,(long)&p,1,0,0,0,0);
    if(ret<0){out[0]=2;out[2]=(uint64_t)-ret;return test_log(c,4,key,2,out[2]);}
    if(ret){uint64_t rc=test_wait_actual(c,out);if(rc)return rc;}
    return test_log(c,4,key,out[0],out[2]?out[2]:out[1]);
}
static uint64_t test_kill(void *raw,const void *key) {
    struct test_context *c=test_valid(raw);if(!c || c->held!=key)return T_INVALID;
    uint64_t ret=c->done?0:(uint64_t)pc_syscall(62,(long)c->pid,9,0,0,0,0);
    uint64_t rc=test_log(c,5,key,ret,0);return rc?rc:ret;
}
static uint64_t test_budget(void *raw) {return test_valid(raw)?1:T_INVALID;}
static uint64_t test_now(uint64_t *sec,uint64_t *ns) {
    long t[2];if(pc_syscall(228,1,(long)t,0,0,0,0) || t[0]<0 || t[1]<0 || t[1]>=1000000000)return T_RESOURCE;
    *sec=(uint64_t)t[0];*ns=(uint64_t)t[1];return 0;
}
static uint64_t test_timer_new(void *raw,const void *key,uint64_t sec,uint64_t ns) {
    struct test_context *c=test_valid(raw);if(!c || c->held!=key || ns>=1000000000)return T_INVALID;
    struct test_node *n=test_node(c,key,0);if(!n || n->timer)return T_INVALID;
    uint64_t s,t;if(test_now(&s,&t))return T_RESOURCE;
    uint64_t carry=t+ns>=1000000000;
    if(sec>UINT64_C(0x7fffffffffffffff)-s || carry>UINT64_C(0x7fffffffffffffff)-s-sec) {
        if(test_now(&s,&t))return T_RESOURCE;
        sec=UINT64_C(86400)*365*30;ns=0;carry=0;
    }
    n->sec=s+sec+carry;n->nanos=(t+ns)%1000000000;n->timer=1;
    return test_log(c,6,key,sec,ns);
}
static uint64_t test_timer_poll(void *raw,const void *key,uint64_t unconstrained) {
    struct test_context *c=test_valid(raw);if(!c || c->held!=key || unconstrained>1)return T_INVALID;
    struct test_node *n=test_node(c,key,0);if(!n || !n->timer)return T_INVALID;
    uint64_t s,t;if(test_now(&s,&t))return T_RESOURCE;
    uint64_t elapsed=s>n->sec || (s==n->sec && t>=n->nanos);
    uint64_t rc=test_log(c,7,key,elapsed,unconstrained);return rc?rc:elapsed;
}
static uint64_t test_timer_drop(void *raw,const void *key) {
    struct test_context *c=test_valid(raw);if(!c)return T_INVALID;
    struct test_node *n=test_node(c,key,0);if(!n)return T_INVALID;
    uint64_t rc=test_log(c,8,key,n->timer,0);if(rc)return rc;n->timer=0;return 0;
}
uint64_t owned_child_test_context_new(uint64_t pid,struct pool_owned_child_capability *out) {
    if(!out || pid==0 || pid>UINT64_C(4294967295))return T_INVALID;
    pc_zero(out,sizeof(*out));struct pool_map m={0};if(pc_map_grow(&m,sizeof(struct test_context),sizeof(struct test_context)))return T_RESOURCE;
    struct test_context *c=(void *)m.data;c->self=(uint64_t)(uintptr_t)c;c->magic=TEST_MAGIC;c->pid=pid;c->map=m;
    long fd=pc_syscall(434,(long)pid,2048,0,0,0,0);
    if(fd<0){pc_map_drop(&m);return T_RESOURCE;}c->fd=(uint64_t)fd+1;
    *out=(struct pool_owned_child_capability){c,pid,test_lock,test_cancel,test_try,test_wait,test_kill,test_budget,test_timer_new,test_timer_poll,test_timer_drop};return 0;
}
uint64_t owned_child_test_bind(struct pool_owned_child_native *owner,const struct pool_process_identity_images *images,
    struct hia_runtime_statx_native_anchor *anchor,uint64_t pid,uint64_t wrong) {
    if(wrong>1)return T_INVALID;
    struct pool_native_result result={0};
    uint64_t rc=runtime_pool_process_identity_native(images,anchor,pid,&result);if(rc)return rc;
    if(result.extent<128 || pc_word(result.bytes+8)){runtime_pool_process_identity_result_free_native(&result);return T_INVALID;}
    if(!wrong)rc=runtime_pool_owned_child_bind_native(owner,&result);
    else {
        struct pool_map m={0};struct pool_native_result altered={0};
        if(pc_map_grow(&m,result.extent,T_LIMIT))rc=T_RESOURCE;
        else {pc_copy(m.data,result.bytes,result.extent);pc_put(m.data+32,pc_word(m.data+32)+1);altered.extent=result.extent;
            if(pc_map_readonly(&m))rc=T_RESOURCE;
            else{pc_result_take(&altered,&m);rc=runtime_pool_owned_child_bind_native(owner,&altered);pc_result_free(&altered);}
            pc_map_drop(&m);}
    }
    uint64_t freed=runtime_pool_process_identity_result_free_native(&result);return rc?rc:freed;
}
uint64_t owned_child_test_reap(void *raw,uint64_t *status) {
    struct test_context *c=test_valid(raw);if(!c || !status || c->held)return T_INVALID;
    if(!c->done){long rc=pc_syscall(62,(long)c->pid,9,0,0,0,0);if(rc && rc!=-3)return T_RESOURCE;}
    uint64_t s,t;if(test_now(&s,&t))return T_RESOURCE;uint64_t until=s+3;
    while(!c->done){uint64_t out[4];uint64_t rc=test_wait_actual(c,out);if(rc || out[0]==2)return T_RESOURCE;
        if(c->done)break;
        uint64_t now,ns;if(test_now(&now,&ns) || now>=until)return T_RESOURCE;
        long wait[2]={0,1000000};(void)pc_syscall(35,(long)wait,0,0,0,0,0);}
    *status=c->status;return 0;
}
uint64_t owned_child_test_log(void *raw,const void **p,uint64_t *n) {
    if(p)*p=NULL;
    if(n)*n=0;
    struct test_context *c=test_valid(raw);if(!c || !p || !n)return T_INVALID;
    *p=c->logs;*n=c->log_count*32;return 0;
}
uint64_t owned_child_test_context_free(void *raw) {
    struct test_context *c=test_valid(raw);if(!c || !c->done || c->held)return T_INVALID;
    for(unsigned i=0;i<128;++i)if(c->nodes[i].key)return T_INVALID;
    uint64_t token=c->fd;c->fd=0;(void)pc_syscall(3,(long)token-1,0,0,0,0,0);struct pool_map m=c->map;pc_map_drop(&m);return 0;
}
