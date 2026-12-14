/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* All filesystem choices and effects remain in the admitted HIA/native worker.
 * C supplies independent fixture paths, socket entries and observations only. */
#define _GNU_SOURCE
#include "worker.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
extern void ssh_root_hia(void);
extern void root_worker_fixture_observe(void *, const void *, size_t);
enum { COUNT = 32, EMPTY = 64 };
static struct hia_root_worker workers[COUNT], empty[EMPTY], invalid, foreign;
static struct hia_root_continuation roots[COUNT], unused[EMPTY], invalid_root;
struct observer { uint64_t fd, index; _Atomic uint64_t hold, held, release; uint64_t error, calls, tid; };
static struct observer observers[COUNT];
static uint64_t tids[COUNT], tickets[COUNT], accepted, completed, steps, root_calls, parent_mask_checks;
static int notifications[COUNT], api;
static struct hia_root_worker_reply last[COUNT];
static char parent[] = "/tmp/hrw-parallel-XXXXXX";
static uint64_t u(const void *p, size_t at) { uint64_t v; memcpy(&v,(const char *)p+at,8);return v; }
static void put(void *p,size_t at,uint64_t v) { memcpy((char *)p+at,&v,8); }
static uint64_t now(void) { struct timespec v;assert(!clock_gettime(CLOCK_MONOTONIC,&v));return (uint64_t)v.tv_sec*1000000000+(uint64_t)v.tv_nsec; }
static void write_all(int fd,const void *p,size_t n) {
    const char *b=p;while(n){ssize_t k=write(fd,b,n);if(k<0&&errno==EINTR)continue;assert(k>0);b+=k;n-=(size_t)k;}
}
static void journal(unsigned i,uint64_t kind,uint64_t ticket,uint64_t command,const void *p,size_t n) {
    uint64_t head[8]={UINT64_C(0x313030304a575248),kind,i,(uintptr_t)&workers[i],(uintptr_t)&roots[i],ticket,command,n};
    write_all(api,head,sizeof(head));if(n)write_all(api,p,n);
}
static intptr_t guarded_new(struct hia_root_worker *w,size_t wn,struct hia_root_continuation *r,size_t rn,
                            void *code,const struct hia_root_observer *observer) {
    uint64_t before=0,after=0;
    assert(syscall(SYS_rt_sigprocmask,2,NULL,&before,8)==0);
    intptr_t result=ssh_root_worker_new(w,wn,r,rn,code,observer);
    assert(syscall(SYS_rt_sigprocmask,2,NULL,&after,8)==0&&before==after);
    if(!result){
        assert(u(w->bytes,296)==0&&u(w->bytes,288)==before);
        assert(u(w->bytes,304)==(uint64_t)syscall(SYS_gettid));
        ++parent_mask_checks;
    }
    return result;
}
static struct hia_root_worker_view info(unsigned i) {
    struct hia_root_worker_view out;assert(!ssh_root_worker_view(&workers[i],sizeof(workers[i]),&out,sizeof(out)));
    assert(out.worker==(uintptr_t)&workers[i]&&out.root==(uintptr_t)&roots[i]);return out;
}
static size_t request(unsigned char *out,unsigned i,int remove) {
    memset(out,0,4224);memcpy(out,"HSMRQ001",8);put(out,8,(uint64_t)remove);put(out,16,i+1);
    put(out,24,0x9111);put(out,32,(uintptr_t)&roots[i]);put(out,40,(uint64_t)geteuid());
    size_t n=remove?0:strlen(parent);put(out,48,n);memcpy(out+128,parent,n);return 128+n;
}
static uint64_t queue(unsigned i,uint64_t command,const void *data,size_t size) {
    intptr_t ticket=ssh_root_worker_queue(&workers[i],sizeof(workers[i]),command,data,size);assert(ticket>0);
    assert((uint64_t)ticket==tickets[i]+1);tickets[i]=(uint64_t)ticket;++accepted;
    journal(i,0,(uint64_t)ticket,command,data,size);return (uint64_t)ticket;
}
static struct hia_root_worker_reply take(unsigned i,uint64_t ticket) {
    uint64_t deadline=now()+UINT64_C(5000000000);struct hia_root_worker_reply reply;
    for(;;){
        intptr_t r=ssh_root_worker_poll(&workers[i],sizeof(workers[i]),ticket,&reply,sizeof(reply));
        if(!r){break;}assert(r==2&&now()<deadline);
        struct pollfd p={notifications[i],POLLIN,0};int got=poll(&p,1,20);assert(got>=0||(got<0&&errno==EINTR));
        uint64_t value;while(read(notifications[i],&value,8)==8){}assert(errno==EAGAIN);
    }
    assert(reply.worker==(uintptr_t)&workers[i]&&reply.ticket==ticket&&reply.original_tid==tids[i]);
    assert(reply.notification_errno==0&&observers[i].error==0&&observers[i].tid==tids[i]);
    journal(i,1,ticket,reply.command,&reply,sizeof(reply));++completed;last[i]=reply;
    assert(ssh_root_worker_poll(&workers[i],sizeof(workers[i]),ticket,&reply,sizeof(reply))==-2);
    return last[i];
}
static void done(unsigned i) {
    struct hia_root_worker_view before=info(i);int fd=(int)before.eventfd;uintptr_t stack=before.stack;
    assert(before.requested==before.completed&&before.completed==before.received);
    assert(ssh_root_worker_close(&workers[i],sizeof(workers[i]))==2);
    assert(ssh_root_worker_queue(&workers[i],sizeof(workers[i]),HIA_ROOT_STEP,NULL,0)==-108);
    uint64_t deadline=now()+UINT64_C(5000000000);
    for(;;){intptr_t r=ssh_root_worker_join(&workers[i],sizeof(workers[i]));if(!r){break;}assert(r==2&&now()<deadline);
        struct timespec delay={0,1000000};nanosleep(&delay,NULL);}
    struct hia_root_worker_view after=info(i);
    assert(after.original_tid==0&&after.joined==1&&after.eventfd==-1&&after.stack==0&&after.stack_bytes==0);
    assert(after.pending==3&&after.accepting==0&&after.diagnostic_errno==0);
    errno=0;assert(fcntl(fd,F_GETFD)==-1&&errno==EBADF);
    unsigned char vector;errno=0;assert(mincore((void *)stack,4096,&vector)==-1&&errno==ENOMEM);
    assert(ssh_root_worker_join(&workers[i],sizeof(workers[i]))==0);
}
int main(int argc,char **argv) {
    assert(argc==2&&sizeof(struct hia_root_worker_reply)==4352&&sizeof(struct hia_root_worker_view)==128);
    char path[4096];int n=snprintf(path,sizeof(path),"%s/api.bin",argv[1]);assert(n>0&&(size_t)n<sizeof(path));
    api=open(path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);assert(api>=0);assert(mkdtemp(parent));
    assert(ssh_root_worker_new(&invalid,sizeof(invalid),&invalid_root,sizeof(invalid_root),NULL,NULL)==-22);
    assert(ssh_root_worker_new(&invalid,sizeof(invalid),(void *)&invalid,sizeof(invalid_root),(void *)ssh_root_hia,NULL)==-22);
    for(size_t j=0;j<sizeof(invalid.bytes);++j)assert(invalid.bytes[j]==0);
    for(unsigned i=0;i<COUNT;++i){
        n=snprintf(path,sizeof(path),"%s/root-%u.bin",argv[1],i);assert(n>0&&(size_t)n<sizeof(path));
        int fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);assert(fd>=0);
        observers[i].fd=(uint64_t)fd;observers[i].index=i;
        struct hia_root_observer observer={root_worker_fixture_observe,&observers[i]};
        assert(!guarded_new(&workers[i],sizeof(workers[i]),&roots[i],sizeof(roots[i]),(void *)ssh_root_hia,&observer));
        uint64_t startup=now()+UINT64_C(5000000000);
        while(!atomic_load((_Atomic uint64_t *)(workers[i].bytes+72))){
            assert(now()<startup);struct timespec delay={0,1000000};nanosleep(&delay,NULL);
        }
        assert(u(workers[i].bytes,312)==UINT64_C(0xfffffffffffbfeff));
        struct hia_root_worker_view v=info(i);assert(v.accepting==1&&v.pending==0&&v.requested==0&&v.original_tid);
        tids[i]=v.original_tid;notifications[i]=(int)v.eventfd;
        for(unsigned j=0;j<i;++j)assert(tids[j]!=tids[i]&&notifications[j]!=notifications[i]);
    }
    memcpy(&foreign,&workers[0],sizeof(foreign));struct hia_root_worker_view copied;
    assert(ssh_root_worker_view(&foreign,sizeof(foreign),&copied,sizeof(copied))==-22);
    unsigned char input[4224];size_t size=request(input,COUNT-1,0);put(input,16,0);
    struct hia_root_worker_reply invalid_reply=take(COUNT-1,queue(COUNT-1,HIA_ROOT_START,input,size));
    assert(invalid_reply.result==-22&&invalid_reply.view_result==-22);
    for(size_t j=0;j<sizeof(roots[COUNT-1].bytes);++j)assert(roots[COUNT-1].bytes[j]==0);
    atomic_store(&observers[0].hold,1);
    for(unsigned i=0;i<COUNT;++i){size=request(input,i,0);queue(i,HIA_ROOT_START,input,size);}
    uint64_t deadline=now()+UINT64_C(5000000000);
    while(!atomic_load(&observers[0].held)){assert(now()<deadline);struct timespec delay={0,1000000};nanosleep(&delay,NULL);}
    struct hia_root_worker_view held=info(0);assert(held.pending==1&&held.completed==0);
    assert(ssh_root_worker_close(&workers[0],sizeof(workers[0]))==-16);
    assert(ssh_root_worker_join(&workers[0],sizeof(workers[0]))==-16);
    assert(ssh_root_worker_queue(&workers[0],sizeof(workers[0]),HIA_ROOT_STEP,NULL,0)==-16);
    atomic_store(&observers[0].release,1);assert(syscall(SYS_futex,&observers[0].release,129,1,NULL,NULL,0)>=0);
    deadline=now()+UINT64_C(5000000000);
    while(info(0).pending!=2){assert(now()<deadline);struct timespec delay={0,1000000};nanosleep(&delay,NULL);}
    assert(ssh_root_worker_close(&workers[0],sizeof(workers[0]))==-16);
    assert(ssh_root_worker_queue(&workers[0],sizeof(workers[0]),HIA_ROOT_STEP,NULL,0)==-16);
    for(unsigned i=0;i<COUNT;++i){
        struct hia_root_worker_reply r=take(i,tickets[i]);assert(r.result==2&&r.root.calls==1&&r.root.syscall_attempts==0);
    }
    for(;;){
        unsigned pending=0;
        for(unsigned i=0;i<COUNT;++i)if(last[i].result==2){queue(i,HIA_ROOT_STEP,NULL,0);++pending;}
        if(!pending)break;
        for(unsigned i=0;i<COUNT;++i)if(last[i].result==2){
            struct hia_root_worker_reply before=last[i],after=take(i,tickets[i]);
            assert(after.result==0||after.result==2);assert(after.root.calls==before.root.calls+1);
            assert(after.root.syscall_attempts==before.root.syscall_attempts+1);++steps;
        }
    }
    char directories[COUNT][128];
    for(unsigned i=0;i<COUNT;++i){
        assert(u(last[i].root.output,8)==0&&u(last[i].root.output,64)==2);
        size_t length=(size_t)u(last[i].root.output,88);assert(length<sizeof(directories[i]));
        memcpy(directories[i],last[i].root.output+128,length);directories[i][length]=0;
        struct stat st;assert(!lstat(directories[i],&st));assert(S_ISDIR(st.st_mode)&&(st.st_mode&0777)==0700);
        assert((uint64_t)st.st_dev==u(last[i].root.output,72)&&(uint64_t)st.st_ino==u(last[i].root.output,80));
        for(unsigned j=0;j<i;++j)assert(strcmp(directories[i],directories[j]));
        assert(ssh_root_worker_close(&workers[i],sizeof(workers[i]))==-16);
        if(i%2){struct sockaddr_un a={.sun_family=AF_UNIX};n=snprintf(a.sun_path,sizeof(a.sun_path),"%s/c",directories[i]);
            assert(n>0&&(size_t)n<sizeof(a.sun_path));int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);assert(fd>=0);
            assert(!bind(fd,(void *)&a,(socklen_t)(offsetof(struct sockaddr_un,sun_path)+(size_t)n+1)));assert(!close(fd));}
    }
    /* A terminal STEP is an accepted no-effect observation, not another call. */
    struct hia_root_worker_reply before=last[0],same=take(0,queue(0,HIA_ROOT_STEP,NULL,0));
    assert(same.result==0&&!memcmp(&same.root,&before.root,sizeof(same.root)));
    for(unsigned i=0;i<COUNT;++i){size=request(input,i,1);queue(i,HIA_ROOT_ADVANCE,input,size);}
    for(unsigned i=0;i<COUNT;++i)assert(take(i,tickets[i]).result==2);
    for(;;){
        unsigned pending=0;
        for(unsigned i=0;i<COUNT;++i)if(last[i].result==2){queue(i,HIA_ROOT_STEP,NULL,0);++pending;}
        if(!pending)break;
        for(unsigned i=0;i<COUNT;++i)if(last[i].result==2){
            struct hia_root_worker_reply old=last[i],after=take(i,tickets[i]);
            assert(after.result==0||after.result==2);assert(after.root.calls==old.root.calls+1);
            assert(after.root.syscall_attempts==old.root.syscall_attempts+1);++steps;
        }
    }
    for(unsigned i=0;i<COUNT;++i){
        assert(u(last[i].root.output,8)==0&&u(last[i].root.output,64)==3);
        struct stat st;errno=0;assert(lstat(directories[i],&st)==-1&&errno==ENOENT);
        root_calls+=observers[i].calls;assert(observers[i].error==0);
        done(i);assert(!close((int)observers[i].fd));
    }
    /* Repeated close-before-native-wait exercises the stop-marker ordering. */
    for(unsigned i=0;i<EMPTY;++i){
        assert(!guarded_new(&empty[i],sizeof(empty[i]),&unused[i],sizeof(unused[i]),(void *)ssh_root_hia,NULL));
        assert(ssh_root_worker_close(&empty[i],sizeof(empty[i]))==2);deadline=now()+UINT64_C(5000000000);
        for(;;){intptr_t r=ssh_root_worker_join(&empty[i],sizeof(empty[i]));if(!r){break;}assert(r==2&&now()<deadline);
            struct timespec delay={0,1000000};nanosleep(&delay,NULL);}
        assert(u(empty[i].bytes,72)==1&&u(empty[i].bytes,312)==UINT64_C(0xfffffffffffbfeff));
        for(size_t j=0;j<sizeof(unused[i].bytes);++j)assert(unused[i].bytes[j]==0);
    }
    assert(parent_mask_checks==COUNT+EMPTY);assert(accepted==completed&&accepted>steps);assert(!rmdir(parent));assert(!close(api));
    printf("{\"status\":\"ROOT_OWNED_WORKER_PASS\",\"roots\":32,\"socket_entries\":16,\"native_threads\":96,"
        "\"empty_close_join_cycles\":64,\"accepted_tickets\":%llu,\"delivered_tickets\":%llu,\"native_calls\":%llu,"
        "\"one_effect_steps\":%llu,\"original_tids\":[",(unsigned long long)accepted,(unsigned long long)completed,
        (unsigned long long)root_calls,(unsigned long long)steps);
    for(unsigned i=0;i<COUNT;++i)printf("%s%llu",i?",":"",(unsigned long long)tids[i]);
    puts("],\"inflight_close_refused\":true,\"unreceived_close_refused\":true,\"owned_root_close_refused\":true,"
        "\"invalid_start_delivered\":true,\"terminal_step_has_no_effect\":true,\"all_roots_retired\":true,"
        "\"all_native_clear_tid_joined\":true,\"all_eventfds_closed\":true,\"all_stacks_unmapped\":true}");
    return 0;
}
