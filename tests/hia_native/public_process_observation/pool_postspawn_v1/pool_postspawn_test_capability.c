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

// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
/* TEST ONLY. The caller appends this after the complete original test Child
 * capability TU. A serial current-observation hook matches the original
 * Waiting::run_with FnMut test seam; it is absent from production. */
#include "pool_postspawn_native_bridge.h"
struct postspawn_test_scheduler {
    uint64_t self,mode,empty_samples,error,cancelled,stopped,selection,key;
    uint64_t deadline_low,deadline_high,request_low,request_high,samples,budget_pending;
    struct test_context *child;
    struct pool_map allocation;
};
static struct postspawn_test_scheduler *postspawn_test_current;
static struct postspawn_test_scheduler *pst_valid(void *raw) {
    struct postspawn_test_scheduler *s=raw;
    return s && s->self==(uint64_t)(uintptr_t)s && s->allocation.data==raw && test_valid(s->child)?s:NULL;
}
static uint64_t pst_cancelled(void *raw) {struct postspawn_test_scheduler *s=pst_valid(raw);return s?s->cancelled:T_INVALID;}
static uint64_t pst_stopped(void *raw) {struct postspawn_test_scheduler *s=pst_valid(raw);return s?s->stopped:T_INVALID;}
static uint64_t pst_new(void *raw,const void *key,uint64_t kind,uint64_t low,uint64_t high) {
    struct postspawn_test_scheduler *s=pst_valid(raw);if(!s || !key || s->selection || kind<1 || kind>2)return T_INVALID;
    uint64_t rc=test_log(s->child,101,key,kind,low);if(rc)return rc;
    s->selection=kind;s->key=(uint64_t)(uintptr_t)key;s->deadline_low=low;s->deadline_high=high;
    return 0;
}
static uint64_t pst_drop(void *raw,const void *key) {
    struct postspawn_test_scheduler *s=pst_valid(raw);if(!s || !s->selection || s->key!=(uint64_t)(uintptr_t)key)return T_INVALID;
    uint64_t rc=test_log(s->child,102,key,s->selection,0);if(rc)return rc;s->selection=0;return 0;
}
static uint64_t pst_budget(void *raw,const void *key) {
    struct postspawn_test_scheduler *s=pst_valid(raw);if(!s || !s->selection || s->key!=(uint64_t)(uintptr_t)key)return T_INVALID;
    if(s->budget_pending){--s->budget_pending;return 0;}return 1;
}
static uint64_t pst_cancel_poll(void *raw,const void *key) {
    struct postspawn_test_scheduler *s=pst_valid(raw);return s && s->selection && s->key==(uint64_t)(uintptr_t)key?s->cancelled:T_INVALID;
}
static uint64_t pst_stop_poll(void *raw,const void *key) {
    struct postspawn_test_scheduler *s=pst_valid(raw);return s && s->selection && s->key==(uint64_t)(uintptr_t)key?s->stopped:T_INVALID;
}
static uint64_t pst_timer(void *raw,const void *key,uint64_t unconstrained) {
    struct postspawn_test_scheduler *s=pst_valid(raw);if(!s || !s->selection || s->key!=(uint64_t)(uintptr_t)key || unconstrained>1)return T_INVALID;
    uint64_t low,high;if(pc_clock(&low,&high))return T_RESOURCE;
    return high>s->deadline_high || (high==s->deadline_high && low>=s->deadline_low);
}
uint64_t postspawn_test_scheduler_new(void *child,uint64_t mode,uint64_t empties,uint64_t error,uint64_t lo,uint64_t hi,struct pool_postspawn_scheduler *out) {
    if(!out || !test_valid(child) || postspawn_test_current)return T_INVALID;
    struct pool_map m={0};if(pc_map_grow(&m,sizeof(struct postspawn_test_scheduler),sizeof(struct postspawn_test_scheduler)))return T_RESOURCE;
    struct postspawn_test_scheduler *s=(void *)m.data;s->self=(uint64_t)(uintptr_t)s;s->allocation=m;s->child=child;
    s->mode=mode;s->empty_samples=empties;s->error=error;s->request_low=lo;s->request_high=hi;
    s->cancelled=mode==1;s->stopped=mode==2;
    *out=(struct pool_postspawn_scheduler){s,pst_cancelled,pst_stopped,pst_new,pst_drop,pst_budget,pst_cancel_poll,pst_stop_poll,pst_timer};
    postspawn_test_current=s;return 0;
}
uint64_t postspawn_test_scheduler_view(void *raw,uint64_t out[5]) {
    struct postspawn_test_scheduler *s=pst_valid(raw);if(!s || !out)return T_INVALID;
    out[0]=s->samples;out[1]=s->selection;out[2]=s->cancelled;out[3]=s->stopped;out[4]=s->key;return 0;
}
uint64_t postspawn_test_scheduler_budget(void *raw,uint64_t n) {
    struct postspawn_test_scheduler *s=pst_valid(raw);if(!s)return T_INVALID;s->budget_pending=n;return 0;
}
uint64_t postspawn_test_scheduler_free(void *raw) {
    struct postspawn_test_scheduler *s=pst_valid(raw);if(!s || s->selection || postspawn_test_current!=s)return T_INVALID;
    postspawn_test_current=NULL;struct pool_map m=s->allocation;pc_map_drop(&m);return 0;
}
uint64_t postspawn_test_make_anchor(const struct pool_native_result *actual,uint64_t mode,struct pool_native_result *out) {
    if(!actual || !out || actual->extent<128 || pc_word(actual->bytes+8))return T_INVALID;
    uint64_t n=mode==3?actual->extent:128;struct pool_map m={0};
    if(pc_map_grow(&m,n,T_LIMIT))return T_RESOURCE;
    pc_copy(m.data,actual->bytes,n);pc_put(m.data+64,n-128);
    if(mode==4)pc_put(m.data+40,pc_word(m.data+40)^1);
    if(mode==5)pc_put(m.data+48,pc_word(m.data+48)^1);
    if(mode==6)pc_put(m.data+56,pc_word(m.data+56)^1);
    if(pc_map_readonly(&m)){pc_map_drop(&m);return T_RESOURCE;}
    out->extent=n;pc_result_take(out,&m);return 0;
}
/* Only the postspawn TU's identity call is renamed by a test-only compiler
 * macro. This function executes the real original identity owner first. */
uint64_t postspawn_test_identity(const struct pool_process_identity_images *images,struct hia_runtime_statx_native_anchor *anchor,uint64_t pid,struct pool_native_result *out) {
    struct postspawn_test_scheduler *s=pst_valid(postspawn_test_current);
    if(!s || s->child->pid!=pid || s->child->held!=(const void *)(uintptr_t)s->key || s->selection)return T_INVALID;
    struct pool_native_result actual={0};uint64_t rc=runtime_pool_process_identity_native(images,anchor,pid,&actual);if(rc)return rc;
    if(actual.extent<128 || pc_word(actual.bytes+8)){runtime_pool_process_identity_result_free_native(&actual);return T_INVALID;}
    ++s->samples;
    const unsigned char wrong_argv[]="unexpected-nonempty-argv";
    uint64_t n=actual.extent;int empty=s->mode==7 || s->samples<=s->empty_samples;
    if(empty)n=128;
    if(s->mode==12)n=128+sizeof(wrong_argv);
    struct pool_map m={0};if(pc_map_grow(&m,n,T_LIMIT)){runtime_pool_process_identity_result_free_native(&actual);return T_RESOURCE;}
    pc_copy(m.data,actual.bytes,s->mode==12?128:n);pc_put(m.data+64,n-128);
    if(s->mode>=8 && s->mode<=11){unsigned at=s->mode==8?32:s->mode==9?40:s->mode==10?48:56;pc_put(m.data+at,pc_word(m.data+at)^1);}
    if(s->mode==12)pc_copy(m.data+128,wrong_argv,sizeof(wrong_argv));
    if(s->mode==13)s->cancelled=1;
    if(s->mode==14)s->stopped=1;
    if(s->mode==15) {
        for(;;){uint64_t lo,hi;if(pc_clock(&lo,&hi)){rc=T_RESOURCE;break;}
            if(hi>s->request_high || (hi==s->request_high && lo>=s->request_low))break;
            long t[2]={0,1000000};(void)pc_syscall(35,(long)t,0,0,0,0,0);}
        long t[2]={0,2000000};(void)pc_syscall(35,(long)t,0,0,0,0,0);
    }
    if(s->mode==16) {
        uint64_t request[2]={UINT64_C(0x3130515245444d48),s->error};
        struct pool_map w={0},o={0};
        if(pc_map_grow(&w,65536,T_LIMIT) || pc_map_grow(&o,4096,T_LIMIT))rc=T_RESOURCE;
        else {
            uint64_t code=images->error_text(request,16,o.data,o.capacity,w.data,w.capacity);
            if(code<24 || code>4096 || pc_word(o.data)!=UINT64_C(0x3130525245444d48) || pc_word(o.data+8)!=s->error || pc_word(o.data+16)!=code-24)rc=T_INVALID;
            else {
                n=128+code-24;pc_map_drop(&m);
                if(pc_map_grow(&m,n,T_LIMIT))rc=T_RESOURCE;
                else {pc_put(m.data,UINT64_C(0x31303052494f5048));pc_put(m.data+8,1);pc_put(m.data+16,1);pc_put(m.data+24,s->error);pc_put(m.data+72,code-24);pc_copy(m.data+128,o.data+24,code-24);}
            }
        }
        pc_map_drop(&w);pc_map_drop(&o);
    }
    uint64_t freed=runtime_pool_process_identity_result_free_native(&actual);if(!rc)rc=freed;
    if(!rc && pc_map_readonly(&m))rc=T_RESOURCE;
    if(rc){pc_map_drop(&m);return rc;}
    out->extent=n;pc_result_take(out,&m);return 0;
}

/* TEST ONLY: actual descriptor-zero controls; not a production reaper. */
uint64_t postspawn_test_internal_fd(void *raw) {
    struct test_context *c=test_valid(raw);return c && c->fd?c->fd-1:T_INVALID;
}
uint64_t postspawn_test_move_internal_fd(void *raw,uint64_t minimum) {
    struct test_context *c=test_valid(raw);if(!c || !c->fd || minimum<3 || minimum>1024)return T_INVALID;
    long old=(long)c->fd-1;
    long next=pc_syscall(72,old,1030,(long)minimum,0,0,0);
    if(next<0)return T_RESOURCE;
    c->fd=(uint64_t)next+1;
    long rc=pc_syscall(3,old,0,0,0,0,0);
    return rc==0?0:T_RESOURCE;
}
