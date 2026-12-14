/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Private process limits cause real worker pipe/fork failures. No ACK is synthesized. */
static unsigned spawn_failure_kind;
static int spawn_failure_armed,spawn_failure_restored,spawn_failure_resource;
static struct rlimit spawn_failure_saved,spawn_failure_limited;
static unsigned char spawn_failure_resource_record[256],spawn_failure_witness[384];
static uint64_t spawn_failure_fd_mask(void){
    uint64_t mask=0;
    for(unsigned i=0;i<64;++i){errno=0;int r=fcntl((int)i,F_GETFD);
        if(r>=0)mask|=UINT64_C(1)<<i;else assert(errno==EBADF);}
    return mask;
}
static void spawn_failure_arm(void){
    assert(hook_mode==6&&hook_phase==3&&!hook_flags&&!hook_done);
    assert(!spawn_failure_armed&&!spawn_failure_restored&&spawn_failure_kind>=1&&spawn_failure_kind<=3);
    assert(parent_view.status==2&&!parent_view.ticket&&u(&parent,232320+16)==3);
    assert(effect_view.status==1&&effect_view.ticket==0&&u(&effects,72)==3);
    assert(!u(&effects,376)&&!u(&effects,368)&&!u(&effects,296));
    for(unsigned i=0;i<384;++i)assert(!((unsigned char*)&effects)[1048192+i]);
    uint64_t fds=spawn_failure_fd_mask();assert((fds&3)==3);
    spawn_failure_resource=spawn_failure_kind==3?RLIMIT_NPROC:RLIMIT_NOFILE;
    assert(!getrlimit(spawn_failure_resource,&spawn_failure_saved));
    spawn_failure_limited=spawn_failure_saved;
    if(spawn_failure_kind==1)spawn_failure_limited.rlim_cur=2;
    else if(spawn_failure_kind==2){
        unsigned free_count=0,bound=0;
        for(unsigned i=0;i<64;++i)if(!(fds&(UINT64_C(1)<<i))&&++free_count==2){bound=i+1;break;}
        assert(free_count==2&&bound>=2);
        spawn_failure_limited.rlim_cur=(rlim_t)bound;
        unsigned holes=0;for(unsigned i=0;i<bound;++i)holes+=!(fds&(UINT64_C(1)<<i));assert(holes==2);
    }else spawn_failure_limited.rlim_cur=0;
    assert(spawn_failure_limited.rlim_cur<=spawn_failure_saved.rlim_cur);
    assert(spawn_failure_limited.rlim_cur<=spawn_failure_saved.rlim_max);
    memcpy(spawn_failure_resource_record,"HSPFR001",8);
    q(spawn_failure_resource_record,8,spawn_failure_kind);q(spawn_failure_resource_record,16,(uint64_t)spawn_failure_resource);
    q(spawn_failure_resource_record,24,main_tid);q(spawn_failure_resource_record,32,tid);
    q(spawn_failure_resource_record,40,(uint64_t)spawn_failure_saved.rlim_cur);
    q(spawn_failure_resource_record,48,(uint64_t)spawn_failure_saved.rlim_max);
    q(spawn_failure_resource_record,56,(uint64_t)spawn_failure_limited.rlim_cur);
    q(spawn_failure_resource_record,64,(uint64_t)spawn_failure_limited.rlim_max);
    q(spawn_failure_resource_record,88,u(&effects,88));
    q(spawn_failure_resource_record,104,spawn_failure_kind==3?EAGAIN:EMFILE);
    q(spawn_failure_resource_record,112,fds);
    assert(!setrlimit(spawn_failure_resource,&spawn_failure_limited));
    struct rlimit observed;assert(!getrlimit(spawn_failure_resource,&observed));
    assert(observed.rlim_cur==spawn_failure_limited.rlim_cur&&observed.rlim_max==spawn_failure_limited.rlim_max);
    spawn_failure_armed=1;hook_done=1;
}
static void spawn_failure_restore(void){
    if(!spawn_failure_armed||spawn_failure_restored)return;
    if(parent_view.status!=1||parent_view.ticket||u(&parent,232320+16)!=11)return;
    assert(u(&parent,232320+232)==4&&u(&parent,232320+240)==u(spawn_failure_resource_record,104));
    assert(!u(&parent,232320+184)&&!u(&parent,232320+152)&&!u(&parent,232320+160));
    assert(!u(&effects,64)&&!u(&effects,256)&&u(&effects,360)==2);
    assert(u(&effects,376)>0&&u(&effects,376)==u(&effects,352));
    assert(u(&worker,80)==u(&worker,88)&&u(&worker,88)==u(&worker,192)&&!u(&worker,96));
    assert(u(&worker,80)==u(&effects,376));
    assert(u(&effects,389712)==UINT64_MAX&&u(&effects,389720)==UINT64_MAX);
    memcpy(spawn_failure_witness,(unsigned char*)&effects+1048192,sizeof(spawn_failure_witness));
    assert(!memcmp(spawn_failure_witness,"HSPFA001",8)&&u(spawn_failure_witness,40)==u(&effects,376));
    assert(u(spawn_failure_witness,48)==u(spawn_failure_resource_record,88));
    assert(u(spawn_failure_witness,64)==UINT64_C(0xffffffdf)&&u(spawn_failure_witness,72)==2);
    assert(!setrlimit(spawn_failure_resource,&spawn_failure_saved));
    struct rlimit observed;assert(!getrlimit(spawn_failure_resource,&observed));
    assert(observed.rlim_cur==spawn_failure_saved.rlim_cur&&observed.rlim_max==spawn_failure_saved.rlim_max);
    uint64_t fds=spawn_failure_fd_mask();assert(fds==u(spawn_failure_resource_record,112));
    q(spawn_failure_resource_record,72,(uint64_t)observed.rlim_cur);
    q(spawn_failure_resource_record,80,(uint64_t)observed.rlim_max);
    q(spawn_failure_resource_record,96,u(&effects,376));
    q(spawn_failure_resource_record,120,fds);q(spawn_failure_resource_record,128,u(&parent,232320+24));
    assert(u(spawn_failure_resource_record,128)==u(spawn_failure_resource_record,88)+1);
    spawn_failure_restored=1;
    save("spawn-failure-resource.bin",spawn_failure_resource_record,sizeof(spawn_failure_resource_record));
    save("spawn-failure-witness.bin",spawn_failure_witness,sizeof(spawn_failure_witness));
    save("spawn-failure-child.bin",(unsigned char*)&effects+250128,96);
    save("spawn-failure-return.bin",(unsigned char*)&effects+389744,64);
    save("spawn-failure-parent-before-root.bin",&parent_view,sizeof(parent_view));
}
static void spawn_failure_finish(void){
    if(hook_mode!=6){
        for(unsigned i=0;i<384;++i)assert(!((unsigned char*)&effects)[1048192+i]);
        return;
    }
    assert(spawn_failure_armed&&spawn_failure_restored&&hook_done&&!flags);
    assert(!memcmp(spawn_failure_witness,(unsigned char*)&effects+1048192,384));
    assert(!u(&effects,368)&&u(&effects,376)==u(spawn_failure_resource_record,96));
    save("spawn-failure-witness-terminal.bin",(unsigned char*)&effects+1048192,384);
    save("spawn-failure-child-terminal.bin",(unsigned char*)&effects+250128,96);
    save("spawn-failure-return-terminal.bin",(unsigned char*)&effects+389744,64);
}
