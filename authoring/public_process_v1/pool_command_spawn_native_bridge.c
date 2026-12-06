// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
/* Fixed Linux AMD64 std spawn transport. All flow and cleanup belong to HIA. */
#define pc_syscall cs_syscall
#define pc_copy cs_copy
#define pc_zero cs_zero
#define pc_equal cs_equal
#define pc_word cs_word
#define pc_put cs_put
#define pc_span cs_span
#define pc_cstring cs_cstring
#define pc_map_drop cs_map_drop
#define pc_map_grow cs_map_grow
#define pc_map_readonly cs_map_readonly
#define pc_clock cs_clock
#define pc_metadata_frame cs_metadata_frame
#define pc_metadata_stamp cs_metadata_stamp
#define pc_result_take cs_result_take
#define pc_result_free cs_result_free
#include "pool_command_spawn_native_bridge.h"
#include <stdatomic.h>

#define CS_MAGIC UINT64_C(0x31504e5753504348)
#define CS_TRANSFER UINT64_C(0x31524e5753504348)
#define CS_REQUEST UINT64_C(0x3130305153435048)
#define CS_RESPONSE UINT64_C(0x3130305253435048)
#define CS_EFFECT UINT64_C(0x3130305853435048)
#define CS_ACK UINT64_C(0x3130304153435048)
#define CS_GROW UINT64_C(0x3230305357524748)
#define CS_LIMIT UINT64_C(0x7fffffffffffffff)
#define CS_RESOURCE UINT64_C(0xfffffffc)
#define CS_BUSY UINT64_C(0xfffffff9)

struct pool_std_spawn_transfer {
    uint64_t self,magic;
    struct pool_map allocation;
    uint64_t pid,fd[3],consumed;
    _Atomic uint32_t busy;
};
struct pool_command_spawn {
    uint64_t self,magic;
    struct pool_map allocation,input,work,output,pointers;
    pool_image policy;
    struct pool_std_spawn_transfer *transfer;
    uint64_t argc,mode,fd[8],pid,reaped,is_child;
    uint64_t ready,poisoned,started,taken,pointers_ready;
    _Atomic uint32_t busy;
};

/* The kernel handler is SIG_DFL; the restorer is present because this is the
 * fixed GNU/Linux signal() convention. It is never a libc or TLS entry. */
__asm__(".text\n.hidden pool_command_spawn_sigreturn\n"
        ".type pool_command_spawn_sigreturn,@function\n"
        "pool_command_spawn_sigreturn:\nmov $15,%rax\nsyscall\nud2\n"
        ".size pool_command_spawn_sigreturn,.-pool_command_spawn_sigreturn\n");
extern __attribute__((visibility("hidden"))) void pool_command_spawn_sigreturn(void);

static int cs_valid(const struct pool_command_spawn *r) {
    return r && r->self==(uint64_t)(uintptr_t)r && r->magic==CS_MAGIC &&
        r->allocation.data==(const void *)r && r->policy && r->argc && r->mode>=1 && r->mode<=2;
}
static int cs_transfer_valid(const struct pool_std_spawn_transfer *t) {
    return t && t->self==(uint64_t)(uintptr_t)t && t->magic==CS_TRANSFER &&
        t->allocation.data==(const void *)t && t->pid>0 && t->pid<=INT32_MAX && t->consumed<=1;
}
static uint64_t cs_enter(struct pool_command_spawn *r) {
    if(!cs_valid(r))return POOL_INVALID;
    uint32_t expected=0;
    return atomic_compare_exchange_strong_explicit(&r->busy,&expected,1,memory_order_acquire,memory_order_relaxed)?0:CS_BUSY;
}
static void cs_leave(struct pool_command_spawn *r) {atomic_store_explicit(&r->busy,0,memory_order_release);}
static int cs_fd_token(uint64_t value) {return value && value<=UINT64_C(2147483648);}
static int cs_error(uint64_t value) {return value>=POOL_ERROR_MIN;}
static long cs_close_token(uint64_t *value) {
    if(!*value)return 0;
    uint64_t fd=*value-1;
    *value=0;
    return cs_syscall(3,(long)fd,0,0,0,0,0);
}
static void cs_close_all(struct pool_command_spawn *r) {
    for(unsigned i=0;i<8;i++)(void)cs_close_token(r->fd+i);
}
static int cs_string_at(const struct pool_command_spawn *r,uint64_t at) {
    uint64_t end=cs_word(r->work.data+184);
    if(at<2048 || end>r->work.capacity || at>=end)return 0;
    for(uint64_t i=at;i<end;i++)if(r->work.data[i]==0)return 1;
    return 0;
}
static int cs_prepare_pointers(struct pool_command_spawn *r) {
    if(r->pointers_ready)return 1;
    uint64_t argv=cs_word(r->work.data+64),argc=cs_word(r->work.data+72);
    uint64_t env=cs_word(r->work.data+80),shell=cs_word(r->work.data+88);
    if(argc!=r->argc || !cs_span(r->work.capacity,argv,(argc+1)*8) ||
        !cs_span(r->work.capacity,shell,(argc+2)*8) || !cs_span(r->work.capacity,env,40) ||
        cs_word(r->work.data+argv+argc*8) || cs_word(r->work.data+shell+(argc+1)*8) ||
        cs_word(r->work.data+env+32))return 0;
    unsigned char **p=(void *)r->pointers.data;
    for(uint64_t i=0;i<argc;i++) {
        uint64_t at=cs_word(r->work.data+argv+i*8);
        if(!cs_string_at(r,at))return 0;
        p[i]=r->work.data+at;
    }
    p[argc]=NULL;
    uint64_t atp=argc+1;
    for(uint64_t i=0;i<argc+1;i++) {
        uint64_t at=cs_word(r->work.data+shell+i*8);
        if(!cs_string_at(r,at))return 0;
        p[atp+i]=r->work.data+at;
    }
    p[atp+argc+1]=NULL;
    atp+=argc+2;
    for(unsigned i=0;i<4;i++) {
        uint64_t at=cs_word(r->work.data+env+i*8);
        if(!cs_string_at(r,at))return 0;
        p[atp+i]=r->work.data+at;
    }
    p[atp+4]=NULL;
    r->pointers_ready=1;
    return 1;
}
static _Noreturn void cs_exit(long status) {
    (void)cs_syscall(231,status,0,0,0,0,0);
    for(;;)__asm__ volatile("ud2");
}
static _Noreturn void cs_abort_child(void) {
    uint64_t mask=UINT64_C(1)<<5;
    (void)cs_syscall(14,1,(long)&mask,0,8,0,0);
    long pid=cs_syscall(39,0,0,0,0,0,0),tid=cs_syscall(186,0,0,0,0,0,0);
    (void)cs_syscall(234,pid,tid,6,0,0,0);
    cs_exit(134);
}
static uint64_t cs_action(struct pool_command_spawn *r) {
    if(r->work.capacity<2048)return POOL_INVALID;
    uint64_t a[16];cs_copy(a,r->work.data+256,sizeof(a));
    if(a[0]!=CS_EFFECT || !a[1] || a[2]<1 || a[2]>16)return POOL_INVALID;
    for(unsigned i=5;i<16;i++)if(a[i])return POOL_INVALID;
    uint64_t kind=a[2],x=a[3],y=a[4],n=0;
    int fds[2]={-1,-1};
    int status=0;
    uint64_t reply[2]={0,0};
    long raw=0;
    if(kind==1) {
        if(r->is_child || (x!=1 && x!=3) || y!=(x-1)/2 || r->fd[x])return POOL_INVALID;
        char path[10];cs_put(path,UINT64_C(0x6c756e2f7665642f));path[8]='l';path[9]=0;
        raw=cs_syscall(257,-100,(long)path,(long)(UINT64_C(0x80000)+y),0666,0,0);
        if(raw>=0) {
            if((uint64_t)raw>INT32_MAX)return POOL_INVALID;
            r->fd[x]=(uint64_t)raw+1;
        }
    }else if(kind==2) {
        if(r->is_child || (x!=0 && x!=2 && x!=4) || y!=(x==0?1u:0u) || r->fd[x] || r->fd[x+1])return POOL_INVALID;
        raw=cs_syscall(293,(long)fds,0x80000,0,0,0,0);
        if(raw==0) {
            if(fds[0]<0 || fds[1]<0 || fds[0]==fds[1])return POOL_INVALID;
            r->fd[x]=(uint64_t)(y?fds[1]:fds[0])+1;
            r->fd[x+1]=(uint64_t)(y?fds[0]:fds[1])+1;
            reply[0]=r->fd[x];reply[1]=r->fd[x+1];n=16;
        }
    }else if(kind==3) {
        if(r->is_child || x || y || r->fd[6] || r->fd[7])return POOL_INVALID;
        raw=cs_syscall(53,1,5|0x80000,0,(long)fds,0,0);
        if(raw==0) {
            if(fds[0]<0 || fds[1]<0 || fds[0]==fds[1])return POOL_INVALID;
            r->fd[6]=(uint64_t)fds[0]+1;r->fd[7]=(uint64_t)fds[1]+1;
            reply[0]=r->fd[6];reply[1]=r->fd[7];n=16;
        }
    }else if(kind==4) {
        if(r->is_child || x || y || r->pid || !r->fd[6] || !r->fd[7] || !cs_prepare_pointers(r))return POOL_INVALID;
        raw=cs_syscall(57,0,0,0,0,0,0);
        if(raw==0)r->is_child=1;
        else if(raw>0) {
            if((uint64_t)raw>INT32_MAX)return POOL_INVALID;
            r->pid=(uint64_t)raw;
        }
    }else if(kind==5) {
        if(x>7 || !cs_fd_token(y) || r->fd[x]!=y || cs_word(r->work.data+512+x*8)!=0)return POOL_INVALID;
        raw=cs_close_token(r->fd+x);
    }else if(kind==6) {
        if(!r->is_child || y>2 || x!=y*2+1 || !cs_fd_token(r->fd[x]))return POOL_INVALID;
        raw=cs_syscall(33,(long)r->fd[x]-1,(long)y,0,0,0,0);
    }else if(kind==7) {
        if(!r->is_child || x || y)return POOL_INVALID;
        uint64_t action[4]={0,UINT64_C(0x14000000),(uint64_t)(uintptr_t)pool_command_spawn_sigreturn,UINT64_C(1)<<12};
        raw=cs_syscall(13,13,(long)action,0,8,0,0);
    }else if(kind==8) {
        if(!r->is_child || x || y)return POOL_INVALID;
        raw=cs_syscall(157,1,9,0,0,0,0);
    }else if(kind==9) {
        if(!r->is_child || x || y)return POOL_INVALID;
        raw=cs_syscall(110,0,0,0,0,0,0);
    }else if(kind==10) {
        if(!r->is_child || x>1 || y || !r->pointers_ready)return POOL_INVALID;
        char **all=(void *)r->pointers.data;
        char **argv=all+(x?r->argc+1:0),**env=all+2*r->argc+3;
        raw=cs_syscall(59,(long)argv[0],(long)argv,(long)env,0,0,0);
    }else if(kind==11) {
        if(r->is_child || x!=6 || y || !cs_fd_token(r->fd[6]) || !r->pid)return POOL_INVALID;
        raw=cs_syscall(45,(long)r->fd[6]-1,(long)reply,8,0,0,0);
        if(raw>=0) {
            if(raw>8)return POOL_INVALID;
            n=(uint64_t)raw;
        }
    }else if(kind==12) {
        if(r->is_child || x!=r->pid || !x || y || r->reaped)return POOL_INVALID;
        raw=cs_syscall(61,(long)x,(long)&status,0,0,0,0);
        if(raw>0) {
            if((uint64_t)raw!=r->pid)return POOL_INVALID;
            r->reaped=1;reply[0]=(uint64_t)(int64_t)status;n=8;
        }
    }else if(kind==13) {
        if(!r->is_child || x!=7 || y==0 || y>4095 || !cs_fd_token(r->fd[7]))return POOL_INVALID;
        unsigned char message[8];
        message[0]=(unsigned char)(y>>24);message[1]=(unsigned char)(y>>16);
        message[2]=(unsigned char)(y>>8);message[3]=(unsigned char)y;
        message[4]='N';message[5]='O';message[6]='E';message[7]='X';
        raw=cs_syscall(1,(long)r->fd[7]-1,(long)message,8,0,0,0);
    }else if(kind==14) {
        if(!r->is_child || (x!=1 && x!=127) || y)return POOL_INVALID;
        cs_exit((long)x);
    }else if(kind==15) {
        if(!r->is_child || x || y)return POOL_INVALID;
        cs_abort_child();
    }else {
        if(!r->is_child || x<768 || x>=846 || y!=846-x)return POOL_INVALID;
        raw=cs_syscall(1,2,(long)(r->work.data+x),(long)y,0,0,0);
    }
    if(!cs_equal(r->work.data+256,a,sizeof(a)))return POOL_INVALID;
    cs_zero(r->work.data+640,16);
    if(n)cs_copy(r->work.data+640,reply,n);
    cs_put(r->work.data+256,CS_ACK);
    cs_put(r->work.data+336,(uint64_t)raw);
    cs_put(r->work.data+344,n);
    return 0;
}
static int cs_result_valid(const struct pool_command_spawn *r) {
    const unsigned char *p=r->output.data;
    if(r->is_child || r->output.capacity<128 || cs_word(p)!=CS_RESPONSE || cs_word(p+8)>3 ||
        cs_word(p+16)>4095 || cs_word(p+56) || cs_word(p+64) || cs_word(p+80)>4 ||
        cs_word(p+88)>1 || cs_word(p+88)!=r->reaped)return 0;
    for(unsigned i=96;i<128;i+=8)if(cs_word(p+i))return 0;
    uint64_t kind=cs_word(p+8),error=cs_word(p+16),panic=cs_word(p+80);
    if(kind==0) {
        if(error || panic || r->reaped || !r->pid || cs_word(p+24)!=r->pid ||
            cs_word(p+32)!=r->fd[0] || cs_word(p+40)!=r->fd[2] || cs_word(p+48)!=r->fd[4] ||
            r->fd[1] || r->fd[3] || r->fd[5] || r->fd[6] || r->fd[7])return 0;
        if(r->mode==1)return cs_fd_token(r->fd[0]) && cs_fd_token(r->fd[2]) && cs_fd_token(r->fd[4]);
        return r->fd[0]==0 && r->fd[2]==0 && cs_fd_token(r->fd[4]);
    }
    for(unsigned i=0;i<8;i++)if(r->fd[i])return 0;
    if(cs_word(p+24) || cs_word(p+32) || cs_word(p+40) || cs_word(p+48))return 0;
    if(kind==1)return error==0 && panic==0 && r->pid==0 && r->reaped==0;
    if(kind==2)return error>0 && panic==0 && (!r->pid || r->reaped);
    if(!r->pid)return 0;
    if(panic==1)return error==0 && !r->reaped;
    if(panic==2)return error==0 && r->reaped;
    if(panic==3)return error>0 && r->reaped;
    return panic==4 && error>0 && !r->reaped;
}
uint64_t runtime_pool_command_spawn_new_native(
    pool_image policy,uint64_t mode,const void *args,uint64_t args_bytes,
    uint64_t argc,const void *agent,uint64_t agent_bytes,struct pool_command_spawn **out) {
    if(!out)return POOL_INVALID;
    *out=NULL;
    if(!policy || mode<1 || mode>2 || !argc || argc>args_bytes/8 ||
        (args_bytes && !args) || (agent_bytes && !agent) ||
        args_bytes>CS_LIMIT-64 || agent_bytes>CS_LIMIT-64-args_bytes ||
        argc>(CS_LIMIT/8-8)/2)return POOL_INVALID;
    long pid=cs_syscall(39,0,0,0,0,0,0);
    if(pid<=0 || (uint64_t)pid>INT32_MAX)return POOL_INVALID;
    struct pool_map self={0},transfer={0};
    struct pool_command_spawn *r=NULL;
    if(cs_map_grow(&self,sizeof(*r),sizeof(*r)))return CS_RESOURCE;
    r=(void *)self.data;
    r->self=(uint64_t)(uintptr_t)r;r->magic=CS_MAGIC;r->allocation=self;
    r->policy=policy;r->mode=mode;r->argc=argc;
    uint64_t bytes=64+args_bytes+agent_bytes;
    if(cs_map_grow(&r->input,bytes,bytes) || cs_map_grow(&r->output,128,128) ||
        cs_map_grow(&r->pointers,(2*argc+8)*8,(2*argc+8)*8) ||
        cs_map_grow(&transfer,sizeof(struct pool_std_spawn_transfer),sizeof(struct pool_std_spawn_transfer)))goto failed;
    r->transfer=(void *)transfer.data;
    r->transfer->allocation=transfer;
    r->transfer->self=(uint64_t)(uintptr_t)r->transfer;r->transfer->magic=CS_TRANSFER;
    unsigned char *p=r->input.data;
    cs_put(p,CS_REQUEST);cs_put(p+8,mode);cs_put(p+16,argc);
    cs_put(p+24,args_bytes);cs_put(p+32,agent_bytes);cs_put(p+40,(uint64_t)pid);
    cs_copy(p+64,args,args_bytes);cs_copy(p+64+args_bytes,agent,agent_bytes);
    if(cs_map_readonly(&r->input))goto failed;
    *out=r;return 0;
failed:
    cs_map_drop(&r->input);cs_map_drop(&r->output);cs_map_drop(&r->pointers);
    cs_map_drop(&transfer);cs_map_drop(&self);return CS_RESOURCE;
}
uint64_t runtime_pool_command_spawn_run_native(struct pool_command_spawn *r) {
    uint64_t rc=cs_enter(r);
    if(rc)return rc;
    if(r->poisoned || r->taken){rc=POOL_INVALID;goto done;}
    if(r->ready){rc=128;goto done;}
    for(;;) {
        uint64_t code=r->policy(r->input.data,r->input.capacity,r->output.data,r->output.capacity,r->work.data,r->work.capacity);
        if(code==POOL_GROW) {
            if(r->started || cs_word(r->output.data)!=CS_GROW || cs_word(r->output.data+8)!=1 ||
                cs_word(r->output.data+24)){rc=POOL_INVALID;break;}
            uint64_t need=cs_word(r->output.data+16);
            if(need<=r->work.capacity || need>CS_LIMIT){rc=POOL_INVALID;break;}
            if(cs_map_grow(&r->work,need,CS_LIMIT)){rc=CS_RESOURCE;break;}
        }else if(code==POOL_CALL) {
            r->started=1;rc=cs_action(r);if(rc)break;
        }else if(code==128) {
            if(!cs_result_valid(r)){rc=POOL_INVALID;break;}
            if(cs_map_readonly(&r->output)){rc=CS_RESOURCE;break;}
            r->ready=1;rc=128;break;
        }else {rc=code==CS_RESOURCE?code:POOL_INVALID;break;}
    }
    if(!r->ready)r->poisoned=1;
done:
    if(r->is_child)cs_exit(127);
    cs_leave(r);return rc;
}
uint64_t runtime_pool_command_spawn_result_native(
    const struct pool_command_spawn *r,const void **out,uint64_t *bytes) {
    if(out)*out=NULL;
    if(bytes)*bytes=0;
    if(!out || !bytes || !cs_valid(r) || !r->ready || r->poisoned || r->taken ||
        atomic_load_explicit(&r->busy,memory_order_acquire))return POOL_INVALID;
    *out=r->output.data;*bytes=128;return 128;
}
uint64_t runtime_pool_command_spawn_take_native(struct pool_command_spawn *r,struct pool_std_spawn_transfer **out) {
    if(!out)return POOL_INVALID;
    *out=NULL;
    uint64_t rc=cs_enter(r);if(rc)return rc;
    if(!r->ready || r->poisoned || r->taken || cs_word(r->output.data+8) || !r->transfer){rc=POOL_INVALID;goto done;}
    struct pool_std_spawn_transfer *t=r->transfer;
    t->pid=r->pid;t->fd[0]=r->fd[0];t->fd[1]=r->fd[2];t->fd[2]=r->fd[4];
    r->fd[0]=0;r->fd[2]=0;r->fd[4]=0;r->transfer=NULL;r->taken=1;
    *out=t;rc=0;
done:
    cs_leave(r);return rc;
}
uint64_t runtime_pool_command_spawn_free_native(struct pool_command_spawn *r) {
    uint64_t rc=cs_enter(r);if(rc)return rc;
    if(r->poisoned && r->pid && !r->reaped){cs_leave(r);return CS_BUSY;}
    cs_close_all(r);
    if(r->transfer){struct pool_map m=r->transfer->allocation;cs_map_drop(&m);}
    struct pool_map self=r->allocation;
    cs_map_drop(&r->input);cs_map_drop(&r->work);cs_map_drop(&r->output);cs_map_drop(&r->pointers);cs_map_drop(&self);
    return 0;
}
uint64_t runtime_pool_std_spawn_consume_native(struct pool_std_spawn_transfer *t,struct pool_std_spawn_handoff *out) {
    if(!out || !cs_transfer_valid(t))return POOL_INVALID;
    uint32_t expected=0;
    if(!atomic_compare_exchange_strong_explicit(&t->busy,&expected,1,memory_order_acquire,memory_order_relaxed))return CS_BUSY;
    uint64_t rc=POOL_INVALID;
    if(!t->consumed) {
        cs_zero(out,sizeof(*out));out->pid=t->pid;
        out->stdin_fd=t->fd[0]?(int64_t)(t->fd[0]-1):-1;
        out->stdout_fd=t->fd[1]?(int64_t)(t->fd[1]-1):-1;
        out->stderr_fd=t->fd[2]?(int64_t)(t->fd[2]-1):-1;
        t->fd[0]=0;t->fd[1]=0;t->fd[2]=0;t->consumed=1;rc=0;
    }
    atomic_store_explicit(&t->busy,0,memory_order_release);return rc;
}
uint64_t runtime_pool_std_spawn_drop_native(struct pool_std_spawn_transfer *t) {
    if(!cs_transfer_valid(t))return POOL_INVALID;
    uint32_t expected=0;
    if(!atomic_compare_exchange_strong_explicit(&t->busy,&expected,1,memory_order_acquire,memory_order_relaxed))return CS_BUSY;
    for(unsigned i=0;i<3;i++)(void)cs_close_token(t->fd+i);
    struct pool_map self=t->allocation;cs_map_drop(&self);return 0;
}
