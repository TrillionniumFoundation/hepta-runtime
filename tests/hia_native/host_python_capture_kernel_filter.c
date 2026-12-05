#define _GNU_SOURCE
#include <stddef.h>
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
int capture_test_filter(int mode) {
    struct sock_filter code[64];unsigned n=0;
#define ADD(x) code[n++]=(struct sock_filter)x
#define DENY(number,error) do { ADD(BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(number),0,1)); ADD(BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|(error))); } while(0)
    if(mode<0||mode>5)return -EINVAL;
    if(!mode)return 0;
    ADD(BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)));
    ADD(BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_X86_64,1,0));
    ADD(BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS));
    ADD(BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)));
    if(mode==2) {
        ADD(BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_close_range,0,3));
        ADD(BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])));
        ADD(BPF_JUMP(BPF_JMP|BPF_JGT|BPF_K,3,0,1));
        ADD(BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|ENOSYS));
        ADD(BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)));
    } else {DENY(SYS_close_range,ENOSYS);}
    if(mode==3||mode==5) {DENY(SYS_openat,ENOENT);DENY(SYS_open,ENOENT);}
    if(mode==4) {DENY(SYS_getdents64,EINTR);}
    if(mode==5) {DENY(SYS_prlimit64,EPERM);}
    ADD(BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW));
    struct sock_fprog program={(unsigned short)n,code};
    if(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return -errno;
    if(prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program))return -errno;
    return 0;
}
