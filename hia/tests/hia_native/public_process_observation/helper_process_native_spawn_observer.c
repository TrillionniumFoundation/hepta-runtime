/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Qualification only. The five original spawn syscall boundaries are forwarded
 * to their real Linux syscalls or to the same named exception used by the
 * retained LD_PRELOAD oracle. This object is absent from the production image.
 * It neither executes HIA policy nor uses libc, errno TLS, or pthread state. */
#include <stddef.h>
#include <stdint.h>

struct frame { long number,arg[6]; };
struct trace { uint64_t tag,pid,tid,fd,arg;int64_t result,error; };
struct kernel_sigaction { uint64_t handler,flags,restorer,mask; };
static char mode[48];
static int trace_fd=-1,pair_read=-1,pair_write=-1;
static unsigned int initialized,recv_once,wait_once,write_once;
static long parent_pid,child_pid;

static long raw(long n,long a,long b,long c,long d,long e,long f){
    register long r10 __asm__("r10")=d;
    register long r8 __asm__("r8")=e;
    register long r9 __asm__("r9")=f;
    long result;
    __asm__ volatile("syscall":"=a"(result):"a"(n),"D"(a),"S"(b),"d"(c),
        "r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory","cc");
    return result;
}
static int is_mode(const char *wanted){
    size_t i=0;
    for(;wanted[i]&&mode[i]&&wanted[i]==mode[i];i++){}
    return wanted[i]==mode[i];
}
static int error(long value){return value<0&&(unsigned long)value>=(unsigned long)-4095?(int)-value:0;}
static void record(uint64_t tag,int fd,uint64_t arg,long result){
    int e=error(result);
    struct trace row={tag,(uint64_t)raw(39,0,0,0,0,0,0),(uint64_t)raw(186,0,0,0,0,0,0),
        (uint64_t)(long)fd,arg,e?-1:result,e};
    if(trace_fd>=0)(void)raw(1,trace_fd,(long)&row,sizeof row,0,0,0);
}
static _Noreturn void terminate(int code){
    (void)raw(231,code,0,0,0,0,0);
    __builtin_trap();
}

/* Explicit initialization replaces only the old observer constructor. It runs
 * once on the qualification's ordinary Python thread, before a native owner is
 * created; the child inherits this exact test state through the real fork. */
uint32_t test_helper_spawn_initialize(const char *selected,const char *path){
    if(initialized||!selected||!path)return 0xffffffffU;
    size_t n=0;while(selected[n]){if(n+1>=sizeof mode)return 0xffffffffU;n++;}
    if(!n)return 0xffffffffU;
    for(size_t i=0;i<=n;i++)mode[i]=selected[i];
    long fd=raw(257,-100,(long)path,1|64|128|1024|524288,0600,0,0);
    if(fd<0)return (uint32_t)-fd;
    trace_fd=(int)fd;parent_pid=raw(39,0,0,0,0,0,0);initialized=1;return 0;
}

long test_helper_spawn_syscall(const struct frame *f){
    if(!initialized)terminate(94);
    long n=f->number,a=f->arg[0],b=f->arg[1],c=f->arg[2],d=f->arg[3],e=f->arg[4],g=f->arg[5];
    if(n==53){
        long r=raw(n,a,b,c,d,e,g);
        if(r==0&&a==1&&(b&15)==5){
            const int *fds=(const int *)d;pair_read=fds[0];pair_write=fds[1];
            record(1,pair_read,(uint64_t)(long)pair_write,r);
        }
        return r;
    }
    if(n==57){
        long r=raw(n,a,b,c,d,e,g);
        if(r>0){child_pid=r;record(2,0,0,r);}
        return r;
    }
    if(n==45){
        int target=a==pair_read&&raw(39,0,0,0,0,0,0)==parent_pid;
        if(target&&!recv_once&&(is_mode("recv-eintr")||is_mode("recv-eio"))){
            recv_once=1;long r=is_mode("recv-eintr")?-4:-5;record(3,(int)a,(uint64_t)c,r);return r;
        }
        long r=raw(n,a,b,c,d,e,g);
        if(target&&r==8&&is_mode("recv-short"))r=4;
        if(target)record(3,(int)a,(uint64_t)c,r);
        return r;
    }
    if(n==61){
        int target=a==child_pid&&a>0;
        if(target&&!wait_once&&is_mode("wait-eintr")){
            wait_once=1;record(4,(int)a,(uint64_t)c,-4);return -4;
        }
        if(target&&!wait_once&&is_mode("wait-echild")){
            wait_once=1;int taken=0;long r;
            do{r=raw(61,a,(long)&taken,0,0,0,0);}while(r==-4);
            record(5,(int)a,0,r);
        }
        long r=raw(n,a,b,c,d,e,g);
        if(target)record(4,(int)a,(uint64_t)c,r);
        return r;
    }
    if(n==1){
        int target=a==pair_write&&raw(39,0,0,0,0,0,0)!=parent_pid&&c==8;
        if(target&&!write_once){
            write_once=1;uint64_t mask=0;struct kernel_sigaction disposition={0};
            if(raw(14,0,0,(long)&mask,8,0,0)!=0)terminate(96);
            if(raw(13,13,0,(long)&disposition,8,0,0)!=0)terminate(97);
            record(8,(int)a,mask,(long)disposition.handler);
            if(is_mode("write-eintr")||is_mode("write-eio")){
                long r=is_mode("write-eintr")?-4:-5;record(6,(int)a,(uint64_t)c,r);return r;
            }
            if(is_mode("write-short")){
                long r=raw(1,a,b,4,0,0,0);record(6,(int)a,(uint64_t)c,r);return r;
            }
            if(is_mode("write-zero")){record(6,(int)a,(uint64_t)c,0);return 0;}
            if(is_mode("write-pipe")||is_mode("write-signal")){
                long r=raw(48,a,1,0,0,0,0);record(7,(int)a,1,r);
            }
            if(is_mode("write-signal")){
                record(10,(int)a,13,0);
                long r=raw(234,raw(39,0,0,0,0,0,0),raw(186,0,0,0,0,0,0),13,0,0,0);
                record(11,(int)a,13,r);if(r<0)terminate(95);
            }
        }
        long r=raw(n,a,b,c,d,e,g);
        if(target)record(6,(int)a,(uint64_t)c,r);
        return r;
    }
    /* The shared stream site also performs plain read. Nothing is injected at
     * that boundary, and clone/exit/unmap are never rewritten by the author. */
    return raw(n,a,b,c,d,e,g);
}
