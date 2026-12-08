/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Private fixture. Root effects are actual; spawn refusals below are explicitly
 * synthetic receipts. No SSH master or public hub is claimed by this domain. */
#define _GNU_SOURCE
#include "parent.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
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
extern void ssh_root_hia(void),ssh_master_owner_hia(void);
extern uint64_t ssh_master_wire_hia(const void *,size_t,void *,size_t,void *,size_t);
extern void root_worker_fixture_observe(void *,const void *,size_t);
enum { COUNT=8 };
struct observer { uint64_t fd,index; _Atomic uint64_t hold,held,release; uint64_t error,calls,tid; };
static struct hia_master_root_parent parents[COUNT],duplicate,copied;
static struct hia_root_worker workers[COUNT];
static struct hia_root_continuation roots[COUNT];
static struct hia_master_root_view views[COUNT];
static struct observer parent_observers[COUNT],root_observers[COUNT];
static uint64_t statuses[COUNT],tids[COUNT],flags[COUNT],physical_roots,parent_calls,root_calls;
static int notifications[COUNT],closed[COUNT];
static char directory[COUNT][128];
static unsigned char initial[COUNT][1024],wire_output[83200];
static size_t lengths[COUNT];
static uint64_t u(const void *p,size_t at){uint64_t v;memcpy(&v,(const char*)p+at,8);return v;}
static void q(void *p,size_t at,uint64_t v){memcpy((char*)p+at,&v,8);}
static uint64_t now(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return(uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec;}
static void wait_ms(int ms){struct timespec d={0,(long)ms*1000000};while(nanosleep(&d,&d)<0)assert(errno==EINTR);}
static void put_file(const char *base,const char *name,unsigned index,const void *p,size_t n){
    char path[4096];int k=snprintf(path,sizeof(path),"%s/%s-%u.bin",base,name,index);assert(k>0&&(size_t)k<sizeof(path));
    int fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);assert(fd>=0);
    const char *b=p;while(n){ssize_t z=write(fd,b,n);if(z<0&&errno==EINTR)continue;assert(z>0);b+=z;n-=(size_t)z;}
    assert(!close(fd));
}
static int observation_file(const char *base,const char *name,unsigned index){
    char path[4096];int n=snprintf(path,sizeof(path),"%s/%s-%u.bin",base,name,index);assert(n>0&&(size_t)n<sizeof(path));
    int fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);assert(fd>=0);return fd;
}
static void view(unsigned i){
    intptr_t s=ssh_master_root_view(&parents[i],sizeof(parents[i]),&views[i],sizeof(views[i]));
    assert(s>=0&&s<=5&&views[i].status==(uint64_t)s&&views[i].self==(uintptr_t)&parents[i]);
    assert(views[i].worker==(uintptr_t)&workers[i]&&views[i].root==(uintptr_t)&roots[i]);
    statuses[i]=(uint64_t)s;
}
static size_t request(unsigned char *out,unsigned i){
    size_t n=strlen(directory[i]);const unsigned char target[7]={'t','a','r',0,'g','e','t'};
    uint64_t instant=now(),deadline=instant+UINT64_C(5000000000);
    if(i==4)deadline=instant;
    if(i==5)deadline=instant+UINT64_C(1000000);
    memset(out,0,1024);memcpy(out,"HSMOQ001",8);q(out,16,i+1);q(out,24,0x9911);q(out,32,0x9912);
    q(out,40,(uintptr_t)&roots[i]);q(out,48,(uint64_t)geteuid());q(out,56,deadline/1000000000);q(out,64,deadline%1000000000);
    q(out,72,instant/1000000000);q(out,80,instant%1000000000);q(out,88,n);q(out,96,sizeof(target));
    if(i==6)q(out,120,1);
    memcpy(out+128,directory[i],n);memcpy(out+128+n,target,sizeof(target));
    if(i==1)memcpy(out+128+n,"targetx",sizeof(target));
    return 128+n+sizeof(target);
}
int main(int argc,char **argv){
    assert(argc==2&&sizeof(struct hia_master_root_view)==83328);
    for(unsigned i=0;i<COUNT;++i){
        int n=snprintf(directory[i],sizeof(directory[i]),"/tmp/hmp-%u-XXXXXX",i);
        assert(n>0&&(size_t)n<sizeof(directory[i])&&mkdtemp(directory[i]));
        parent_observers[i].fd=(uint64_t)observation_file(argv[1],"parent",i);
        root_observers[i].fd=(uint64_t)observation_file(argv[1],"root",i);
        struct hia_root_observer ro={root_worker_fixture_observe,&root_observers[i]};
        assert(!ssh_root_worker_new(&workers[i],sizeof(workers[i]),&roots[i],sizeof(roots[i]),(void*)ssh_root_hia,&ro));
        struct hia_root_worker_view w;assert(!ssh_root_worker_view(&workers[i],sizeof(workers[i]),&w,sizeof(w)));
        tids[i]=w.original_tid;notifications[i]=(int)w.eventfd;assert(tids[i]>0&&w.requested==0);
        struct hia_master_root_binding binding={&workers[i],&roots[i],{root_worker_fixture_observe,&parent_observers[i]}};
        lengths[i]=request(initial[i],i);put_file(argv[1],"initial",i,initial[i],lengths[i]);
        intptr_t result=ssh_master_root_start(&parents[i],sizeof(parents[i]),(void*)ssh_master_owner_hia,initial[i],lengths[i],&binding);
        assert(result==(i==4?0:i==6?3:1));
        assert(root_observers[i].calls==0&&parent_observers[i].calls==1);
        assert(!ssh_root_worker_view(&workers[i],sizeof(workers[i]),&w,sizeof(w))&&w.requested==0);
        if(i==0){
            assert(ssh_master_root_start(&duplicate,sizeof(duplicate),(void*)ssh_master_owner_hia,initial[i],lengths[i],&binding)==-16);
            memcpy(&copied,&parents[i],sizeof(copied));assert(ssh_master_root_poll(&copied,sizeof(copied))==-22);
        }
        assert(ssh_master_root_flags(&parents[i],sizeof(parents[i]),4)==-22);
        if(i==2||i==3){
            flags[i]=i==2?1:2;assert(!ssh_master_root_flags(&parents[i],sizeof(parents[i]),flags[i]));
            assert(!ssh_master_root_flags(&parents[i],sizeof(parents[i]),0));
        }
        view(i);
        if(result==1){
            assert(ssh_master_root_retire(&parents[i],sizeof(parents[i]))==-16);
            assert(ssh_master_root_ack(&parents[i],sizeof(parents[i]),0,NULL,0)==-16);
        }
    }
    wait_ms(20);
    uint64_t deadline=now()+UINT64_C(8000000000);unsigned finished=0;
    while(finished<COUNT){
        assert(now()<deadline);
        for(unsigned i=0;i<COUNT;++i){
            if(closed[i])continue;
            view(i);assert(views[i].flags==flags[i]);
            if(statuses[i]==1){
                intptr_t r=ssh_master_root_poll(&parents[i],sizeof(parents[i]));assert(r==0||r==1||r==2);
                view(i);
            }
            if(statuses[i]==2){
                assert(views[i].output[0]=='H');uint64_t op=u(views[i].output,8),length=u(views[i].output,24);
                assert(op==2||op==3);
                if(op==2){
                    uint64_t work=0;memset(wire_output,0,sizeof(wire_output));
                    uint64_t code=ssh_master_wire_hia(views[i].output+64,(size_t)length,wire_output,sizeof(wire_output),&work,8);
                    if(code==UINT64_C(0xffffffff)){
                        assert(i==0||i==7);
                        assert(ssh_master_root_ack(&parents[i],sizeof(parents[i]),(int64_t)code,NULL,0)==1);
                    }else{
                        assert(i==1&&code>=64&&code<=sizeof(wire_output));
                        assert(ssh_master_root_ack(&parents[i],sizeof(parents[i]),(int64_t)code,wire_output,(size_t)code)==2);
                    }
                }else{
                    assert(i==1);unsigned char failure[64]={0};memcpy(failure,"HSMPS001",8);
                    q(failure,8,1);q(failure,32,UINT64_MAX);q(failure,40,UINT64_MAX);q(failure,48,2);
                    assert(ssh_master_root_ack(&parents[i],sizeof(parents[i]),0,failure,sizeof(failure))==1);
                }
                view(i);
            }
            if(statuses[i]==0||statuses[i]==3){
                if(i==6){assert(statuses[i]==3&&views[i].hia_result==UINT64_C(0xffffffff)&&root_observers[i].calls==0);}
                else{
                    assert(statuses[i]==0&&!memcmp(views[i].output,"HSMOR001",8)&&u(views[i].output,8)==2);
                    uint64_t reason=i==0||i==7?3:i==1?4:i==2?5:i==3?6:1;
                    assert(u(views[i].output,96)==reason&&u(views[i].output,64)==0);
                    if(i==4)assert(root_observers[i].calls==0&&u(views[i].output,88)==0);
                    else{assert(root_observers[i].calls>0&&u(views[i].output,88)==3);++physical_roots;}
                    put_file(argv[1],"terminal",i,views[i].output,(size_t)views[i].span);
                }
                put_file(argv[1],"view",i,&views[i],sizeof(views[i]));
                struct hia_root_worker_view before;assert(!ssh_root_worker_view(&workers[i],sizeof(workers[i]),&before,sizeof(before)));
                assert(before.requested==before.completed&&before.completed==before.received&&before.pending==0);
                uint64_t stack=before.stack;int fd=(int)before.eventfd;
                intptr_t r;do{r=ssh_master_root_retire(&parents[i],sizeof(parents[i]));assert((r==4||r==5)&&now()<deadline);if(r==4)wait_ms(1);}while(r==4);
                struct hia_root_worker_view after;assert(!ssh_root_worker_view(&workers[i],sizeof(workers[i]),&after,sizeof(after)));
                assert(after.joined==1&&after.original_tid==0&&after.stack==0&&after.eventfd==-1);
                unsigned char min;errno=0;assert(mincore((void*)(uintptr_t)stack,4096,&min)==-1&&errno==ENOMEM);
                errno=0;assert(fcntl(fd,F_GETFD)==-1&&errno==EBADF);
                assert(ssh_master_root_retire(&parents[i],sizeof(parents[i]))==5);
                assert(!parent_observers[i].error&&!root_observers[i].error);
                if(root_observers[i].calls)assert(root_observers[i].tid==tids[i]);
                parent_calls+=parent_observers[i].calls;root_calls+=root_observers[i].calls;
                assert(!close((int)parent_observers[i].fd)&&!close((int)root_observers[i].fd));
                put_file(argv[1],"worker-terminal",i,&after,sizeof(after));
                assert(!rmdir(directory[i]));closed[i]=1;++finished;
            }
        }
        if(finished<COUNT){struct pollfd p[COUNT];for(unsigned i=0;i<COUNT;++i)p[i]=(struct pollfd){closed[i]?-1:notifications[i],POLLIN,0};int r=poll(p,COUNT,1);assert(r>=0||(r<0&&errno==EINTR));}
    }
    assert(physical_roots==6);
    printf("{\"status\":\"MASTER_PARENT_ROOT_WORKER_PASS\",\"parents\":8,\"physical_roots\":%llu,\"parent_native_calls\":%llu,\"root_native_calls\":%llu,\"native_workers_joined\":8,\"no_initial_worker_tickets\":true,\"pending_retirement_refused\":true,\"duplicate_parent_claim_refused\":true,\"copied_parent_identity_refused\":true,\"original_cancel_stop_sticky\":true,\"expired_initial_has_no_root\":true,\"synthetic_nochild_spawn_failures\":1,\"physical_master_spawn_executed\":false,\"public_hub_integrated\":false,\"original_tids\":[",(unsigned long long)physical_roots,(unsigned long long)parent_calls,(unsigned long long)root_calls);
    for(unsigned i=0;i<COUNT;++i){printf("%s%llu",i?",":"",(unsigned long long)tids[i]);}
    puts("]}");return 0;
}
