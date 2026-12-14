/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* Ordinary-user, isolated-process observer. No HIA policy is implemented here.
 * Only the named syscall boundary is controlled; all other operations execute
 * the original Linux syscall. The original module and its tests are unchanged. */
static char mode[48];
static int trace_fd=-1,pair_read=-1,pair_write=-1,recv_once=0,wait_once=0,write_once=0;
static pid_t parent_pid,child_pid;
static pid_t (*real_fork)(void);
struct trace {uint64_t tag,pid,tid,fd,arg;int64_t result,error;};
static void record(uint64_t tag,int fd,uint64_t arg,long result,int error) {
    struct trace row={tag,(uint64_t)syscall(SYS_getpid),(uint64_t)syscall(SYS_gettid),(uint64_t)fd,arg,result,error};
    int saved=errno;if(trace_fd>=0)(void)syscall(SYS_write,trace_fd,&row,sizeof row);errno=saved;
}
__attribute__((constructor)) static void initialize(void) {
    const char *s=getenv("HIA_HELPER_SPAWN_CASE");if(s){size_t n=strlen(s);if(n>=sizeof mode)_exit(98);memcpy(mode,s,n+1);}
    s=getenv("HIA_HELPER_SPAWN_TRACE");if(s)trace_fd=(int)syscall(SYS_openat,AT_FDCWD,s,O_WRONLY|O_CREAT|O_EXCL|O_APPEND|O_CLOEXEC,0600);
    parent_pid=(pid_t)syscall(SYS_getpid);real_fork=dlsym(RTLD_NEXT,"fork");if(!real_fork)_exit(99);
}
int socketpair(int domain,int type,int protocol,int fds[2]) {
    int r=(int)syscall(SYS_socketpair,domain,type,protocol,fds);
    if(r==0&&domain==AF_UNIX&&(type&15)==SOCK_SEQPACKET){pair_read=fds[0];pair_write=fds[1];record(1,fds[0],fds[1],r,0);}
    return r;
}
pid_t fork(void) {
    pid_t p=real_fork();int e=errno;
    if(p>0){child_pid=p;record(2,0,0,p,0);}errno=e;return p;
}
ssize_t recv(int fd,void *buffer,size_t count,int flags) {
    int target=fd==pair_read&&(pid_t)syscall(SYS_getpid)==parent_pid;
    if(target&&!recv_once&&(!strcmp(mode,"recv-eintr")||!strcmp(mode,"recv-eio"))) {
        recv_once=1;int e=!strcmp(mode,"recv-eintr")?EINTR:EIO;record(3,fd,count,-1,e);errno=e;return -1;
    }
    long r=syscall(SYS_recvfrom,fd,buffer,count,flags,NULL,NULL);int e=r<0?errno:0;
    if(target&&r==8&&!strcmp(mode,"recv-short")){r=4;}
    if(target){record(3,fd,count,r,e);}errno=e;return r;
}
pid_t waitpid(pid_t pid,int *status,int options) {
    int target=pid==child_pid&&pid>0;
    if(target&&!wait_once&&!strcmp(mode,"wait-eintr")) {
        wait_once=1;record(4,pid,options,-1,EINTR);errno=EINTR;return -1;
    }
    if(target&&!wait_once&&!strcmp(mode,"wait-echild")) {
        wait_once=1;int taken=0;long r;
        do{r=syscall(SYS_wait4,pid,&taken,0,NULL);}while(r<0&&errno==EINTR);
        record(5,pid,0,r,r<0?errno:0);
    }
    long r=syscall(SYS_wait4,pid,status,options,NULL);int e=r<0?errno:0;
    if(target){record(4,pid,options,r,e);}errno=e;return (pid_t)r;
}
ssize_t write(int fd,const void *buffer,size_t count) {
    int target=fd==pair_write&&(pid_t)syscall(SYS_getpid)!=parent_pid&&count==8;
    if(target&&!write_once) {
        write_once=1;
        uint64_t mask=0;struct sigaction disposition;
        if(syscall(SYS_rt_sigprocmask,SIG_BLOCK,NULL,&mask,8)!=0)_exit(96);
        if(sigaction(SIGPIPE,NULL,&disposition)!=0)_exit(97);
        record(8,fd,mask,(long)disposition.sa_handler,0);
        if(!strcmp(mode,"write-eintr")||!strcmp(mode,"write-eio")) {
            int e=!strcmp(mode,"write-eintr")?EINTR:EIO;record(6,fd,count,-1,e);errno=e;return -1;
        }
        if(!strcmp(mode,"write-short")) {
            long r=syscall(SYS_write,fd,buffer,4);int e=r<0?errno:0;record(6,fd,count,r,e);errno=e;return r;
        }
        if(!strcmp(mode,"write-zero")){record(6,fd,count,0,0);return 0;}
        if(!strcmp(mode,"write-pipe")||!strcmp(mode,"write-signal")) {
            long r=syscall(SYS_shutdown,fd,SHUT_WR);record(7,fd,SHUT_WR,r,r<0?errno:0);
        }
        if(!strcmp(mode,"write-signal")) {
            record(10,fd,SIGPIPE,0,0);
            long r=syscall(SYS_tgkill,syscall(SYS_getpid),syscall(SYS_gettid),SIGPIPE);
            record(11,fd,SIGPIPE,r,r<0?errno:0);if(r<0)_exit(95);
        }
    }
    long r=syscall(SYS_write,fd,buffer,count);int e=r<0?errno:0;
    if(target){record(6,fd,count,r,e);}errno=e;return r;
}
