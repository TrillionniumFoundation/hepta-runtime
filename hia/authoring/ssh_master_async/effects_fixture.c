/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Private framing and observation only. The linked HIA/assembly object performs
 * all master/root/control/group policy and actual syscalls on its owned worker. */
#define _GNU_SOURCE
#include "effects.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
extern void ssh_root_hia(void),ssh_master_owner_hia(void),ssh_master_wire_hia(void);
extern void ssh_master_control_hia(void),ssh_original_group_hia(void);
extern void root_worker_fixture_observe(void *,const void *,size_t);
struct observer {uint64_t fd,index;_Atomic uint64_t hold,held,release;uint64_t error,calls,tid;};
static struct hia_master_root_parent parent;
static struct hia_root_worker worker;
static struct hia_root_continuation root;
static struct hia_master_effects effects,copy;
static struct hia_master_root_view parent_view,before_view;
static struct hia_master_effect_view effect_view;
static struct observer observations[4];
static unsigned char input[65664],initial[65664],mutated[83200];
static size_t initial_length;
static volatile sig_atomic_t flags;
static int held_checked,bound_checked,eof_seen;
static uint64_t tid,main_tid,request_count;
static const char *directory;
static uint64_t u(const void *p,size_t at){uint64_t x;memcpy(&x,(const char*)p+at,8);return x;}
static void q(void *p,size_t at,uint64_t x){memcpy((char*)p+at,&x,8);}
static uint64_t now(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return(uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec;}
static void notify(int n){flags|=n==SIGUSR1?1:2;}
static void write_all(int fd,const void *p,size_t n){const char *v=p;while(n){ssize_t z=write(fd,v,n);if(z<0&&errno==EINTR)continue;assert(z>0);v+=z;n-=(size_t)z;}}
static size_t read_exact(void *p,size_t n){char *v=p;size_t got=0;while(got<n){ssize_t z=read(0,v+got,n-got);if(z<0&&errno==EINTR)continue;assert(z>=0);if(!z)break;got+=(size_t)z;}return got;}
static int file(const char *name){char p[4096];int k=snprintf(p,sizeof(p),"%s/%s",directory,name);assert(k>0&&(size_t)k<sizeof(p));int fd=open(p,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);assert(fd>=0);return fd;}
static void save(const char *name,const void *data,size_t size){int fd=file(name);write_all(fd,data,size);assert(!close(fd));}
static void view(void){intptr_t r=ssh_master_root_view(&parent,sizeof(parent),&parent_view,sizeof(parent_view));assert(r>=0&&r<=5&&parent_view.status==(uint64_t)r);}
static void original_advance(unsigned kind){memset(input,0,128);memcpy(input,initial,56);q(input,8,kind);uint64_t t=now();q(input,72,t/1000000000);q(input,80,t%1000000000);}
static void inspect_pending(void){
    if(!held_checked&&atomic_load(&observations[2].held)){
        struct hia_root_worker_view w;assert(!ssh_root_worker_view(&worker,sizeof(worker),&w,sizeof(w)));
        assert(w.pending==1&&w.requested>w.received&&w.original_tid==tid);
        assert(ssh_root_worker_close(&worker,sizeof(worker))==-16);
        assert(ssh_master_root_retire(&parent,sizeof(parent))==-16);
        assert(ssh_root_worker_queue(&worker,sizeof(worker),3,NULL,0)==-16);
        assert(ssh_master_effects_step(&effects,sizeof(effects))==-22);
        assert(ssh_master_effects_view(&effects,sizeof(effects),&effect_view,sizeof(effect_view))==-16);
        atomic_store(&observations[2].release,1);
        assert(syscall(SYS_futex,&observations[2].release,129,1,NULL,NULL,0)>=0);
        held_checked=1;
    }
    if(!bound_checked&&parent_view.status==2&&u(parent_view.output,8)==2){
        memcpy(&before_view,&parent_view,sizeof(parent_view));
        memcpy(mutated,parent_view.output,sizeof(mutated));mutated[16]^=1;
        assert(ssh_master_root_bound_ack(&parent,sizeof(parent),0,NULL,0,mutated)==-22);
        memcpy(mutated,parent_view.output,sizeof(mutated));mutated[sizeof(mutated)-1]^=1;
        assert(ssh_master_root_bound_ack(&parent,sizeof(parent),0,NULL,0,mutated)==-22);
        view();assert(!memcmp(&before_view,&parent_view,sizeof(parent_view)));bound_checked=1;
    }
}
static void drive(void){
    uint64_t until=now()+UINT64_C(12000000000);
    for(;;){
        view();inspect_pending();
        assert(!ssh_master_root_flags(&parent,sizeof(parent),(uint64_t)flags));
        if(parent_view.status==0||parent_view.status>=3)break;
        intptr_t r=ssh_master_async_poll(&effects,sizeof(effects));
        if(r<0){fprintf(stderr,"async poll failed %ld parent=%llu\n",(long)r,(unsigned long long)parent_view.status);abort();}
        assert(r<=5&&now()<until);
        struct hia_root_worker_view w;assert(!ssh_root_worker_view(&worker,sizeof(worker),&w,sizeof(w)));
        struct pollfd pf[2]={{(int)w.eventfd,POLLIN,0},{0,POLLHUP,0}};
        int ready=poll(pf,2,1);assert(ready>=0||errno==EINTR);
        if(pf[1].revents&POLLHUP){eof_seen=1;flags|=2;}
    }
    assert(parent_view.status==0&&parent_view.hia_result>=256&&parent_view.hia_result<=512);
}
int main(int argc,char **argv){
    assert(argc==2&&sizeof(effect_view)==83328);
    directory=argv[1];main_tid=(uint64_t)syscall(SYS_gettid);
    assert(getuid()==geteuid()&&geteuid()!=0);
    struct sigaction sa;memset(&sa,0,sizeof(sa));sa.sa_handler=notify;sigemptyset(&sa.sa_mask);
    assert(!sigaction(SIGUSR1,&sa,NULL)&&!sigaction(SIGUSR2,&sa,NULL));
    const char *names[4]={"owned-parent.bin","owned-root.bin","owned-effects.bin","owned-group.bin"};
    for(unsigned i=0;i<4;++i)observations[i].fd=(uint64_t)file(names[i]);
    atomic_store(&observations[2].hold,1);
    struct hia_root_observer ro={root_worker_fixture_observe,&observations[1]};
    assert(!ssh_root_worker_new(&worker,sizeof(worker),&root,sizeof(root),(void*)ssh_root_hia,&ro));
    struct hia_root_worker_view w;assert(!ssh_root_worker_view(&worker,sizeof(worker),&w,sizeof(w)));
    tid=w.original_tid;assert(tid&&tid!=main_tid&&w.requested==0);
    struct hia_master_effect_binding eb={&worker,&parent,(void*)ssh_master_wire_hia,(void*)ssh_master_control_hia,
        (void*)ssh_original_group_hia,{root_worker_fixture_observe,&observations[2]},
        {root_worker_fixture_observe,&observations[3]}};
    assert(!ssh_master_effects_init(&effects,sizeof(effects),&eb));
    assert(!ssh_root_worker_bind_effects(&worker,sizeof(worker),&effects,sizeof(effects)));
    assert(ssh_root_worker_bind_effects(&worker,sizeof(worker),&effects,sizeof(effects))==-16);
    memcpy(&copy,&effects,sizeof(copy));assert(ssh_master_async_poll(&copy,sizeof(copy))==-22);
    char info[512];int n=snprintf(info,sizeof(info),"{\"pid\":%ld,\"main_tid\":%llu,\"worker_tid\":%llu,\"eventfd\":%lld}\n",
        (long)getpid(),(unsigned long long)main_tid,(unsigned long long)tid,(long long)w.eventfd);
    assert(n>0&&(size_t)n<sizeof(info));save("owned-identity.json",info,(size_t)n);
    for(;;){
        size_t length=0;uint64_t frame=0;
        if(eof_seen){assert(request_count);original_advance(1);length=128;}
        else{
            size_t got=read_exact(&frame,8);assert(got==0||got==8);
            if(!got){assert(request_count);eof_seen=1;original_advance(1);length=128;}
            else{assert(frame>=128&&frame<=sizeof(input));assert(read_exact(input,(size_t)frame)==frame);length=(size_t)frame;}
        }
        if(!request_count){
            memcpy(initial,input,length);initial_length=length;assert(initial_length>=128);
            struct hia_master_root_binding pb={&worker,&root,{root_worker_fixture_observe,&observations[0]}};
            intptr_t r=ssh_master_root_start(&parent,sizeof(parent),(void*)ssh_master_owner_hia,input,length,&pb);
            assert(r==0||r==1);
            assert(!ssh_root_worker_view(&worker,sizeof(worker),&w,sizeof(w))&&w.requested==0);
            assert(observations[1].calls==0&&observations[2].calls==0&&observations[3].calls==0);
        }else assert(ssh_master_root_advance(&parent,sizeof(parent),input,length)>=0);
        ++request_count;drive();
        uint64_t size=parent_view.span;assert(size==parent_view.hia_result);
        write_all(1,&size,8);write_all(1,parent_view.output,(size_t)size);
        if(u(parent_view.output,8)==2)break;
    }
    assert(!ssh_master_effects_view(&effects,sizeof(effects),&effect_view,sizeof(effect_view)));
    assert(effect_view.status==0&&effect_view.ticket==0&&effect_view.wait_fd==-1&&effect_view.error==0);
    assert(held_checked&&bound_checked);
    assert(!ssh_master_effects_retireable(&effects,sizeof(effects)));
    assert(!ssh_root_worker_view(&worker,sizeof(worker),&w,sizeof(w)));
    assert(w.requested==w.completed&&w.completed==w.received&&w.pending==0);
    assert(w.original_tid==tid&&effect_view.delivered==effect_view.worker_steps);
    uint64_t stack=w.stack;int eventfd=(int)w.eventfd;uint64_t until=now()+UINT64_C(3000000000);
    for(;;){intptr_t r=ssh_master_root_retire(&parent,sizeof(parent));assert(r==4||r==5);if(r==5)break;assert(now()<until);struct timespec d={0,1000000};while(nanosleep(&d,&d)<0)assert(errno==EINTR);}
    assert(!ssh_root_worker_view(&worker,sizeof(worker),&w,sizeof(w)));
    assert(w.joined==1&&w.original_tid==0&&w.stack==0&&w.eventfd==-1);
    unsigned char vec;errno=0;assert(mincore((void*)(uintptr_t)stack,4096,&vec)==-1&&errno==ENOMEM);
    errno=0;assert(fcntl(eventfd,F_GETFD)==-1&&errno==EBADF);
    save("owned-worker-terminal.bin",&w,sizeof(w));save("owned-effects-terminal.bin",&effect_view,sizeof(effect_view));
    view();save("owned-parent-terminal.bin",&parent_view,sizeof(parent_view));
    for(unsigned i=0;i<4;++i){assert(!observations[i].error);assert(observations[i].calls>0);
        assert(observations[i].tid==(i?tid:main_tid));assert(!close((int)observations[i].fd));}
    char report[2048];n=snprintf(report,sizeof(report),
        "{\"status\":\"OWNED_MASTER_EFFECTS_PASS\",\"worker_tid\":%llu,\"main_tid\":%llu,\"accepted\":%llu,\"received\":%llu,"
        "\"root_hia_calls\":%llu,\"parent_hia_calls\":%llu,\"effect_hia_calls\":%llu,\"group_hia_calls\":%llu,"
        "\"nonroot_worker_steps\":%llu,\"nonroot_delivered\":%llu,\"held_ticket_close_refused\":true,"
        "\"caller_thread_effect_refused\":true,\"complete_bound_ack_mutations_refused\":2,\"native_clear_tid_joined\":true,"
        "\"complete_master_async_integrated\":false,\"public_hub_integrated\":false,\"production_activated\":false}\n",
        (unsigned long long)tid,(unsigned long long)main_tid,(unsigned long long)w.requested,(unsigned long long)w.received,
        (unsigned long long)observations[1].calls,(unsigned long long)observations[0].calls,
        (unsigned long long)observations[2].calls,(unsigned long long)observations[3].calls,
        (unsigned long long)effect_view.worker_steps,(unsigned long long)effect_view.delivered);
    assert(n>0&&(size_t)n<sizeof(report));save("owned-summary.json",report,(size_t)n);return 0;
}
