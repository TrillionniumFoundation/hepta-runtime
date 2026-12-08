
static unsigned hook_phase,hook_flags,hook_mode,hook_hazard,hook_markers;
static int hook_done,hook_late_done,hook_held_checked,queue_bound_checked,hook_race_active;
static pthread_t hook_thread;
static uint64_t hook_flagger_tid,step_serial,hook_requested;
static int prequeue_steps_fd;
static struct hia_master_prequeue_view pq_view;
static void prequeue_accepted_hook(void);
static void prequeue_snapshot(unsigned char *data){
    struct hia_root_worker_view w;
    assert(!ssh_master_prequeue_view(&parent,sizeof(parent),&pq_view,sizeof(pq_view)));
    assert(!ssh_root_worker_view(&worker,sizeof(worker),&w,sizeof(w)));
    assert(pq_view.enabled==1&&pq_view.last_ticket==w.requested);
    assert((pq_view.gate>>2)==(w.requested&1));
    memcpy(data,&pq_view,128);memcpy(data+128,&w,128);
}
static void prequeue_marker(void){
    ++hook_markers;
    unsigned char state[256];prequeue_snapshot(state);
    hook_requested=u(state+128,56);
    char name[128];
    int n=snprintf(name,sizeof(name),"prequeue-hook-%u-root.bin",hook_markers);
    assert(n>0&&(size_t)n<sizeof(name));save(name,&root,sizeof(root));
    n=snprintf(name,sizeof(name),"prequeue-hook-%u-parent.bin",hook_markers);
    assert(n>0&&(size_t)n<sizeof(name));save(name,&parent_view,sizeof(parent_view));
    n=snprintf(name,sizeof(name),"prequeue-hook-%u-state.bin",hook_markers);
    assert(n>0&&(size_t)n<sizeof(name));save(name,state,sizeof(state));
    n=snprintf(name,sizeof(name),"prequeue-hook-%u.ready",hook_markers);
    assert(n>0&&(size_t)n<sizeof(name));save(name,"READY001",8);
    unsigned char permission=0;assert(read_exact(&permission,1)==1&&permission==1);
}
static void prequeue_publish(void){
    assert(!ssh_master_root_flags(&parent,sizeof(parent),hook_flags));
    flags|=(sig_atomic_t)hook_flags;hook_done=1;
}
static void *prequeue_flagger(void *unused){
    (void)unused;hook_flagger_tid=(uint64_t)syscall(SYS_gettid);
    assert(hook_flagger_tid!=main_tid&&hook_flagger_tid!=tid);
    uint64_t until=now()+UINT64_C(3000000000);
    while(!atomic_load(&observations[0].held)){
        assert(now()<until);struct timespec delay={0,100000};nanosleep(&delay,NULL);
    }
    assert(u(&worker,80)==hook_requested&&u(&worker,96)==0);
    assert(!ssh_master_root_flags(&parent,sizeof(parent),hook_flags));
    assert(u(&worker,80)==hook_requested&&u(&worker,96)==0);
    atomic_store(&observations[0].release,1);
    assert(syscall(SYS_futex,&observations[0].release,129,1,NULL,NULL,0)>=0);
    return NULL;
}
static void prequeue_bound_refusals(void){
    if(queue_bound_checked||parent_view.status!=2||parent_view.ticket)return;
    struct hia_root_worker_view w,before;
    assert(!ssh_root_worker_view(&worker,sizeof(worker),&before,sizeof(before)));
    if(before.pending)return;
    memcpy(&before_view,&parent_view,sizeof(before_view));
    memcpy(mutated,parent_view.output,sizeof(mutated));mutated[16]^=1;
    assert(ssh_master_root_bound_queue(&parent,sizeof(parent),&worker,mutated)==-22);
    memcpy(mutated,parent_view.output,sizeof(mutated));mutated[sizeof(mutated)-1]^=1;
    assert(ssh_master_root_bound_queue(&parent,sizeof(parent),&worker,mutated)==-22);
    assert(!ssh_root_worker_view(&worker,sizeof(worker),&w,sizeof(w)));
    assert(!memcmp(&before,&w,sizeof(w)));view();assert(!memcmp(&before_view,&parent_view,sizeof(parent_view)));
    queue_bound_checked=1;
}
static void prequeue_accepted_hook(void){
    if(!hook_mode||hook_done||(hook_mode!=3&&hook_mode!=4))return;
    unsigned index=hook_mode==3?2u:1u;
    if(!atomic_load(&observations[index].held))return;
    struct hia_root_worker_view w;
    assert(!ssh_root_worker_view(&worker,sizeof(worker),&w,sizeof(w)));
    assert(w.pending==1&&w.requested>w.received);
    prequeue_marker();
    assert(ssh_root_worker_close(&worker,sizeof(worker))==-16);
    assert(ssh_master_root_retire(&parent,sizeof(parent))==-16);
    assert(ssh_master_effects_step(&effects,sizeof(effects))==-22);
    hook_held_checked=1;prequeue_publish();
    if(index==1){
        atomic_store(&observations[index].release,1);
        assert(syscall(SYS_futex,&observations[index].release,129,1,NULL,NULL,0)>=0);
    }
}
static void prequeue_before_poll(void){
    prequeue_bound_refusals();
    if(!hook_mode)return;
    uint64_t phase=u(&parent,232320+16);
    if(hook_done){
        if(hook_mode==4&&hook_hazard&&!hook_late_done&&phase==11&&parent_view.status==1&&!parent_view.ticket){
            prequeue_marker();hook_late_done=1;
        }
        return;
    }
    if(hook_mode==3||hook_mode==4)return;
    if(phase!=hook_phase||(parent_view.status!=1&&parent_view.status!=2)||parent_view.ticket)return;
    if(hook_mode==5&&request_count<2)return;
    struct hia_root_worker_view w;
    assert(!ssh_root_worker_view(&worker,sizeof(worker),&w,sizeof(w)));
    if(w.pending)return;
    if(parent_view.status==2){
        intptr_t v=ssh_master_effects_view(&effects,sizeof(effects),&effect_view,sizeof(effect_view));
        assert(v==0||v==1);
        if(v==0)assert(ssh_master_effects_prepare(&effects,sizeof(effects))==1);
        assert(ssh_master_effects_view(&effects,sizeof(effects),&effect_view,sizeof(effect_view))==1);
        assert(effect_view.ticket==0);
    }
    prequeue_marker();
    if(hook_mode==2){
        atomic_store(&observations[0].held,0);atomic_store(&observations[0].release,0);
        atomic_store(&observations[0].hold,1);
        assert(!pthread_create(&hook_thread,NULL,prequeue_flagger,NULL));hook_race_active=1;
    }else prequeue_publish();
}
static void prequeue_after_poll(intptr_t result,const unsigned char *before,uint64_t calls){
    if(hook_race_active){
        assert(!pthread_join(hook_thread,NULL));hook_race_active=0;
        flags|=(sig_atomic_t)hook_flags;hook_done=1;
        struct hia_root_worker_view w;assert(!ssh_root_worker_view(&worker,sizeof(worker),&w,sizeof(w)));
        assert(w.requested==hook_requested);
    }
    unsigned char record[640]={0};
    memcpy(record,"HSPQS001",8);q(record,8,sizeof(record));q(record,16,++step_serial);
    q(record,24,calls);q(record,32,observations[0].calls);q(record,40,(uint64_t)result);
    q(record,48,main_tid);q(record,56,(uint64_t)(uintptr_t)&parent);
    q(record,64,(uint64_t)(uintptr_t)&worker);q(record,72,(uint64_t)(uintptr_t)&effects);
    q(record,80,hook_done);q(record,88,hook_flagger_tid);q(record,96,u(&effects,368));q(record,104,u(&effects,376));
    memcpy(record+128,before,256);prequeue_snapshot(record+384);
    assert(u(record+512,56)==u(record+256,56)||u(record+512,56)==u(record+256,56)+1);
    uint64_t size=sizeof(record);write_all(prequeue_steps_fd,&size,8);write_all(prequeue_steps_fd,record,sizeof(record));
}
static void prequeue_finish(void){
    assert(!hook_mode||hook_done);
    assert(!hook_mode||hook_mode!=4||!hook_hazard||hook_late_done);
    assert(!close(prequeue_steps_fd));
    assert(!ssh_master_prequeue_view(&parent,sizeof(parent),&pq_view,sizeof(pq_view)));
    save("prequeue-gate-terminal.bin",&pq_view,sizeof(pq_view));
    save("prequeue-master-scalar-terminal.bin",(unsigned char*)&parent+232320,512);
    save("prequeue-cancel-receipt.bin",(unsigned char*)&parent+412544,256);
    save("prequeue-effects-header-terminal.bin",&effects,512);
    char report[2048];int n=snprintf(report,sizeof(report),
        "{\"status\":\"PREQUEUE_OBSERVED\",\"mode\":%u,\"phase\":%u,\"flags\":%u,\"hazard\":%u,"
        "\"hook_done\":%s,\"hook_markers\":%u,\"flagger_tid\":%llu,\"steps\":%llu,"
        "\"held_acceptance_observed\":%s,\"bound_queue_mutations_refused\":%u,"
        "\"native_cancelled_selections\":%llu,\"actual_spawn_admitted_ticket\":%llu,"
        "\"gate\":%llu,\"last_ticket\":%llu,\"complete_master_async_integrated\":false,"
        "\"public_hub_integrated\":false,\"production_activated\":false}\n",
        hook_mode,hook_phase,hook_flags,hook_hazard,hook_done?"true":"false",hook_markers,
        (unsigned long long)hook_flagger_tid,(unsigned long long)step_serial,
        (held_checked||hook_held_checked)?"true":"false",queue_bound_checked?2u:0u,
        (unsigned long long)u(&effects,368),(unsigned long long)u(&effects,376),
        (unsigned long long)pq_view.gate,(unsigned long long)pq_view.last_ticket);
    assert(n>0&&(size_t)n<sizeof(report));save("prequeue-summary.json",report,(size_t)n);
}
