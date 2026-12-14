/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* An explicit private kernel filter causes actual child execve errors. It
 * does not manufacture a wait, a HIA ACK, or any original runtime result. */
static unsigned postfork_error;
static int postfork_armed,postfork_observed;
static unsigned char postfork_control[256],postfork_wait[160];
static void postfork_arm(void){
    assert(hook_mode==7&&hook_phase==3&&!hook_flags&&!hook_done);
    assert(!postfork_armed&&!postfork_observed&&spawn_failure_kind>=1&&spawn_failure_kind<=3);
    assert(parent_view.status==2&&!parent_view.ticket&&u(&parent,232320+16)==3);
    assert(effect_view.status==1&&!effect_view.ticket&&u(&effects,72)==3);
    assert(!u(&effects,376)&&!u(&effects,368)&&!u(&effects,296));
    for(unsigned i=1048032;i<1048576;++i)assert(!((unsigned char*)&effects)[i]);
    postfork_error=spawn_failure_kind==1?ENOENT:spawn_failure_kind==2?ENOEXEC:EACCES;
    memcpy(postfork_control,"HSPFX001",8);
    q(postfork_control,8,postfork_error);q(postfork_control,16,main_tid);q(postfork_control,24,tid);
    q(postfork_control,32,u(&effects,88));q(postfork_control,48,spawn_failure_fd_mask());
    assert((u(postfork_control,48)&3)==3);
    struct sock_filter filter[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_X86_64,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_execve,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|postfork_error),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
    struct sock_fprog program={.len=sizeof(filter)/sizeof(filter[0]),.filter=filter};
    assert(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)==0);
    /* TSYNC applies to the existing original worker; its real forked child
     * inherits this one private error source. No runtime boundary is patched. */
    assert(syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_TSYNC,&program)==0);
    postfork_armed=1;hook_done=1;
}
static void postfork_before_poll(void){
    if(!postfork_armed||postfork_observed)return;
    if(parent_view.status!=1||parent_view.ticket||u(&parent,232320+16)!=11)return;
    assert(u(&parent,232320+232)==4&&u(&parent,232320+240)==postfork_error);
    assert(!u(&parent,232320+184)&&!u(&parent,232320+152)&&!u(&parent,232320+160));
    assert(!u(&effects,64)&&!u(&effects,256)&&u(&effects,360)==2);
    assert(u(&effects,376)>0&&u(&effects,376)==u(&effects,352));
    assert(u(&worker,80)==u(&worker,88)&&u(&worker,88)==u(&worker,192)&&!u(&worker,96));
    assert(u(&worker,80)==u(&effects,376));
    memcpy(postfork_wait,(unsigned char*)&effects+1048032,sizeof(postfork_wait));
    memcpy(spawn_failure_witness,(unsigned char*)&effects+1048192,sizeof(spawn_failure_witness));
    assert(!memcmp(postfork_wait,"HSPFW001",8)&&u(postfork_wait,8)==1&&u(postfork_wait,24)==96);
    assert(u(postfork_wait,16)>0&&u(postfork_wait,16)==u(postfork_wait,64));
    assert(u(postfork_wait,32)==u(&effects,376)&&u(postfork_wait,40)==(uintptr_t)&parent);
    assert(u(postfork_wait,48)==(uintptr_t)&worker&&u(postfork_wait,56)==(uintptr_t)&effects);
    assert(u(postfork_wait,64+8)==(uintptr_t)&effects+250128);
    assert(u(postfork_wait,64+16)==u(&parent,232320+48));
    assert(u(postfork_wait,64+24)==1&&!u(postfork_wait,64+32));
    assert(u(postfork_wait,64+40)==u(postfork_wait,16));
    assert(u(postfork_wait,64+64)==(127U<<8)&&u(postfork_wait,64+72)==postfork_error);
    assert(!memcmp(spawn_failure_witness,"HSPFA001",8)&&u(spawn_failure_witness,40)==u(&effects,376));
    assert(u(spawn_failure_witness,48)==u(postfork_control,32));
    assert(u(spawn_failure_witness,64)==UINT64_C(0xffffffdf)&&u(spawn_failure_witness,72)==2);
    unsigned char *child=(unsigned char*)&effects+250128;
    for(unsigned at=0;at<96;at+=8){
        uint64_t expected=u(postfork_wait,64+at);
        if(at==0||at==8||at==40)expected=0;
        if(at==48||at==56)expected=UINT64_MAX;
        assert(u(child,at)==expected);
    }
    q(postfork_control,40,u(&effects,376));q(postfork_control,56,spawn_failure_fd_mask());
    q(postfork_control,64,u(postfork_wait,16));q(postfork_control,72,u(&parent,232320+24));
    assert(u(postfork_control,48)==u(postfork_control,56));
    assert(u(postfork_control,72)==u(postfork_control,32)+1);
    postfork_observed=1;
    save("postfork-control.bin",postfork_control,sizeof(postfork_control));
    save("postfork-wait.bin",postfork_wait,sizeof(postfork_wait));
    save("spawn-failure-witness.bin",spawn_failure_witness,sizeof(spawn_failure_witness));
    save("spawn-failure-child.bin",child,96);
    save("spawn-failure-return.bin",(unsigned char*)&effects+389744,64);
    save("spawn-failure-parent-before-root.bin",&parent_view,sizeof(parent_view));
}
static void postfork_finish(void){
    assert(hook_mode==7&&postfork_armed&&postfork_observed&&hook_done&&!flags);
    assert(!memcmp(postfork_wait,(unsigned char*)&effects+1048032,160));
    assert(!memcmp(spawn_failure_witness,(unsigned char*)&effects+1048192,384));
    assert(!u(&effects,368)&&u(&effects,376)==u(postfork_control,40));
    save("postfork-wait-terminal.bin",(unsigned char*)&effects+1048032,160);
    save("spawn-failure-witness-terminal.bin",(unsigned char*)&effects+1048192,384);
    save("spawn-failure-child-terminal.bin",(unsigned char*)&effects+250128,96);
    save("spawn-failure-return-terminal.bin",(unsigned char*)&effects+389744,64);
}
