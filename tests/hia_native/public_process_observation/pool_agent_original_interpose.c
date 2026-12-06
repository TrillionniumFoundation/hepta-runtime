// Test-only original Rust syscall faults. This library is never a production
// carrier or a replacement agent_snapshot; the complete original function is
// executed with one declared mechanical observation changed per process.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static _Atomic int agent_fd = -1, fired = 0, received = 0, stamps = 0;
static int mode(const char *value) {
    const char *selected=getenv("HIA_POOL_AGENT_TEST_FAULT");
    return selected && strcmp(selected,value)==0;
}
static int once(const char *value) {
    int expected=0;
    if (!mode(value) || !atomic_compare_exchange_strong(&fired,&expected,1)) return 0;
    const char *path=getenv("HIA_POOL_AGENT_TEST_LOG");
    if (path) {
        int fd=(int)syscall(SYS_openat,AT_FDCWD,path,O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC,0600);
        if (fd>=0) { (void)syscall(SYS_write,fd,value,strlen(value)); (void)syscall(SYS_write,fd,"\n",1); (void)syscall(SYS_close,fd); }
    }
    return 1;
}
int socket(int domain,int type,int protocol) {
    int (*real)(int,int,int)=dlsym(RTLD_NEXT,"socket");
    if (domain==AF_UNIX && (type&15)==SOCK_STREAM && once("socket-emfile")) {errno=EMFILE;return -1;}
    int fd=real(domain,type,protocol);
    if (fd>=0 && domain==AF_UNIX && (type&15)==SOCK_STREAM) {
        atomic_store(&agent_fd,fd);
        if (mode("record-socket-fd0")) {
            if (fd!=0) _exit(93);
            (void)once("record-socket-fd0");
        }
    }
    return fd;
}
int connect(int fd,const struct sockaddr *address,socklen_t size) {
    int (*real)(int,const struct sockaddr *,socklen_t)=dlsym(RTLD_NEXT,"connect");
    if (fd==atomic_load(&agent_fd)) {
        if (once("connect-eintr")) {errno=EINTR;return -1;}
        if (once("connect-eagain")) {errno=EAGAIN;return -1;}
        if (once("connect-refused")) {errno=ECONNREFUSED;return -1;}
        int rc=real(fd,address,size);
        if (rc==0 && once("connect-in-progress")) {errno=EINPROGRESS;return -1;}
        return rc;
    }
    return real(fd,address,size);
}
int getsockopt(int fd,int level,int option,void *value,socklen_t *size) {
    int (*real)(int,int,int,void *,socklen_t *)=dlsym(RTLD_NEXT,"getsockopt");
    if (fd!=atomic_load(&agent_fd) || level!=SOL_SOCKET) return real(fd,level,option,value,size);
    if (option==SO_ERROR && once("take-error-eio")) {errno=EIO;return -1;}
    if (option==SO_PEERCRED && once("peer-failed")) {errno=EIO;return -1;}
    int rc=real(fd,level,option,value,size);
    if (!rc && option==SO_ERROR && once("take-error-value")) *(int *)value=ECONNREFUSED;
    if (!rc && option==SO_PEERCRED) {
        if (once("peer-short")) *size=8;
        if (once("peer-foreign")) ((struct ucred *)value)->uid=geteuid()+1;
        if (once("peer-negative-pid")) ((struct ucred *)value)->pid=-1;
    }
    return rc;
}
ssize_t send(int fd,const void *buffer,size_t size,int flags) {
    ssize_t (*real)(int,const void *,size_t,int)=dlsym(RTLD_NEXT,"send");
    if (fd==atomic_load(&agent_fd)) {
        if (once("write-eintr")) {errno=EINTR;return -1;}
        if (once("write-epipe")) {errno=EPIPE;return -1;}
        if (once("write-zero")) return 0;
    }
    return real(fd,buffer,size,flags);
}
ssize_t recv(int fd,void *buffer,size_t size,int flags) {
    ssize_t (*real)(int,void *,size_t,int)=dlsym(RTLD_NEXT,"recv");
    if (fd==atomic_load(&agent_fd)) {
        if (once("read-eintr")) {errno=EINTR;return -1;}
        if (once("read-timed-out")) {errno=ETIMEDOUT;return -1;}
        if (once("read-zero")) return 0;
        if (atomic_load(&received)>=4 && once("body-read-eintr")) {errno=EINTR;return -1;}
        ssize_t count=real(fd,buffer,size,flags);
        if (count>0) atomic_fetch_add(&received,(int)count);
        return count;
    }
    return real(fd,buffer,size,flags);
}
static void stamp_delay(const char *name) {
    if (!name || strcmp(name,"agent")) return;
    int ordinal=atomic_fetch_add(&stamps,1);
    if ((ordinal==1 && once("post-stamp-delay")) || (ordinal==0 && once("pre-stamp-delay"))) {
        struct timespec delay={0,60000000};
        while (syscall(SYS_nanosleep,&delay,&delay)<0 && errno==EINTR) {}
    }
}
int fstatat(int fd,const char *name,struct stat *value,int flags) {
    int (*real)(int,const char *,struct stat *,int)=dlsym(RTLD_NEXT,"fstatat");
    stamp_delay(name);return real(fd,name,value,flags);
}
int fstatat64(int fd,const char *name,struct stat64 *value,int flags) {
    int (*real)(int,const char *,struct stat64 *,int)=dlsym(RTLD_NEXT,"fstatat64");
    stamp_delay(name);return real(fd,name,value,flags);
}
int close(int fd) {
    int (*real)(int)=dlsym(RTLD_NEXT,"close");
    int expected=fd;atomic_compare_exchange_strong(&agent_fd,&expected,-1);
    return real(fd);
}
