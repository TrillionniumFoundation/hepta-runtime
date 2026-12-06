/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Freestanding mechanical action pump. The HIA policy owns all environment
 * admission decisions, role fallback, sticky commits and error classes.
 */
#include "observation_legacy_status_helpers_native_bridge.h"

typedef unsigned char u8;
typedef uint64_t u64;
typedef uint32_t u32;
#define W8(a,b,c,d,e,f,g,h) ((u64)(a)|((u64)(b)<<8)|((u64)(c)<<16)|((u64)(d)<<24)|((u64)(e)<<32)|((u64)(f)<<40)|((u64)(g)<<48)|((u64)(h)<<56))
#define CAP_MAGIC W8('P','J','L','H','C','0','0','1')
#define REQUEST W8('P','J','S','E','N','Q','0','1')
#define RESPONSE W8('P','J','S','E','R','0','0','1')
#define ACK W8('P','J','S','E','A','A','0','1')
#define ENV_REQUEST W8('P','J','S','E','V','Q','0','1')
#define ENV_REPLY W8('P','J','S','E','V','R','0','1')
#define SYS_REQUEST W8('P','J','S','E','S','Q','0','1')
#define SYS_REPLY W8('P','J','S','E','S','R','0','1')
#define META_REQUEST W8('P','J','S','E','M','Q','0','1')
#define HASH_REQUEST W8('P','J','S','E','H','Q','0','1')
#define INSTALLED_REQUEST W8('P','J','S','I','A','Q','0','1')
#define INSTALLED_REPLY W8('P','J','S','F','R','0','0','1')
#define GROW_MAGIC W8('H','G','R','W','S','0','0','2')
#define INVALID UINT64_C(0xffffffff)
#define SHORT UINT64_C(0xfffffffe)
#define RESOURCE UINT64_C(0xfffffff6)
#define CALL UINT64_C(0xfffffff0)
#define GROW UINT64_C(0xffffffd0)
#define DELIVERY UINT64_C(0xffffffcd)
#define UMAX UINT64_MAX
#define MAX_FD UINT64_C(0x7fffffff)

extern u64 runtime_observation_status_helpers_selected(void *,u64,void *,u64);
extern u64 runtime_observation_status_helpers_acquire(void *,u64,void *,u64);
extern int hia_runtime_statx_native_validate(void *);

/* The private thunk preserves the complete RAX, including malformed high bits.
 * Its eight arguments are the unchanged native metadata arguments. */
extern u64 hia_legacy_helpers_metadata_call(hia_legacy_helper_image,void *,u64,int,
                                           const void *,u64,void *,u64);
__asm__(".text\n"
        ".global hia_legacy_helpers_metadata_call\n"
        ".type hia_legacy_helpers_metadata_call,@function\n"
        "hia_legacy_helpers_metadata_call:\n"
        "jmp runtime_statx_metadata_native\n"
        ".size hia_legacy_helpers_metadata_call,.-hia_legacy_helpers_metadata_call\n");

static u64 legacy_env_helpers_raw6(u64 number,u64 a,u64 b,u64 c,u64 d,u64 e,u64 f) {
    register u64 r10 __asm__("r10")=d;
    register u64 r8 __asm__("r8")=e;
    register u64 r9 __asm__("r9")=f;
    u64 result;
    __asm__ volatile("syscall" : "=a"(result)
        : "0"(number),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9)
        : "rcx","r11","cc","memory");
    return result;
}

static void legacy_env_helpers_bytes_zero(void *to,u64 count) {
    volatile u8 *p=(volatile u8 *)to;
    for(u64 i=0;i<count;i++)p[i]=0;
}
static void legacy_env_helpers_bytes_copy(void *to,const void *from,u64 count) {
    u8 *d=(u8 *)to; const u8 *s=(const u8 *)from;
    for(u64 i=0;i<count;i++)d[i]=s[i];
}
static int legacy_env_helpers_bytes_same(const void *left,const void *right,u64 count) {
    const u8 *a=(const u8 *)left,*b=(const u8 *)right;
    for(u64 i=0;i<count;i++)if(a[i]!=b[i])return 0;
    return 1;
}
static u64 legacy_env_helpers_word(const void *p,u64 offset) { return *(const u64 *)((const u8 *)p+offset); }
static void legacy_env_helpers_put(void *p,u64 offset,u64 value) { *(u64 *)((u8 *)p+offset)=value; }
static int legacy_env_helpers_sys_error(u64 n) { return n>=UMAX-4094; }

struct map { u8 *base,*data; u64 mapped,capacity; };
static void legacy_env_helpers_map_release(struct map *m) {
    if(m->base)legacy_env_helpers_raw6(11,(u64)m->base,m->mapped,0,0,0,0);
    legacy_env_helpers_bytes_zero(m,sizeof(*m));
}
static int legacy_env_helpers_map_resize(struct map *m,u64 needed) {
    if(needed<=m->capacity)return 1;
    if(needed>UMAX-12287)return 0;
    u64 pages=(needed+4095)&~UINT64_C(4095),extent=pages+8192;
    u64 base=legacy_env_helpers_raw6(9,0,extent,0,34,UMAX,0);
    if(legacy_env_helpers_sys_error(base))return 0;
    if(legacy_env_helpers_raw6(10,base+4096,pages,3,0,0,0)!=0) {
        legacy_env_helpers_raw6(11,base,extent,0,0,0,0); return 0;
    }
    if(m->data)legacy_env_helpers_bytes_copy((void *)(base+4096),m->data,m->capacity);
    legacy_env_helpers_map_release(m);
    m->base=(u8 *)base;m->data=(u8 *)(base+4096);m->mapped=extent;m->capacity=needed;
    return 1;
}
static u8 *legacy_env_helpers_window(struct map *m,u64 offset,u64 count) {
    if(offset>m->capacity||count>m->capacity-offset)return (u8 *)0;
    return m->data+offset;
}

struct slot { u32 lock; u32 reserved; u64 state,fd,reason,error,selected; };
typedef u64 (*effect_hook)(void *,u64,u64,u64,u64,u64,u64,u64);
struct cap {
    u64 magic,self;
    struct map allocation;
    struct hia_legacy_helper_images images;
    void *installed;
    const char *const *envp;
    void *anchor;
    u64 epoch;
    struct slot slots[4];
    effect_hook observed;
    void *observed_context;
};
static int legacy_env_helpers_valid(struct cap *c) {
    return c&&c->magic==CAP_MAGIC&&c->self==(u64)c&&c->allocation.data==(u8 *)c
        &&c->allocation.capacity==sizeof(*c)&&c->images.policy&&c->images.sha256
        &&c->images.metadata&&c->installed&&c->anchor;
}
static int legacy_env_helpers_lock_slot(struct slot *s) {
    u32 expected=0;
    if(__atomic_compare_exchange_n(&s->lock,&expected,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED))return 1;
    for(;;) {
        if(__atomic_exchange_n(&s->lock,2,__ATOMIC_ACQUIRE)==0)return 1;
        u64 result=legacy_env_helpers_raw6(202,(u64)&s->lock,128,2,0,0,0);
        if(result!=0&&result!=UMAX-10&&result!=UMAX-3)return 0; /* EAGAIN/EINTR */
    }
}
static void legacy_env_helpers_unlock_slot(struct slot *s) {
    if(__atomic_exchange_n(&s->lock,0,__ATOMIC_RELEASE)==2)legacy_env_helpers_raw6(202,(u64)&s->lock,129,1,0,0,0);
}
static u64 legacy_env_helpers_effect(struct cap *c,u64 n,u64 a,u64 b,u64 d,u64 e,u64 f,u64 g) {
#ifdef HIA_LEGACY_HELPERS_OBSERVED
    if(c->observed)return c->observed(c->observed_context,n,a,b,d,e,f,g);
#else
    (void)c;
#endif
    return legacy_env_helpers_raw6(n,a,b,d,e,f,g);
}

struct invocation {
    struct map work,child_in,child_out,hash_work;
    u64 sequence,child,child_bytes,child_code,child_extent;
    u64 source_fd,memfd,raw_clone; /* fd+1; zero means no owned descriptor */
};
static void legacy_env_helpers_close_owned(u64 *owner) {
    u64 fd=*owner;
    *owner=0;
    if(fd)legacy_env_helpers_raw6(3,fd-1,0,0,0,0,0);
}
static void legacy_env_helpers_retire(struct invocation *v) {
    legacy_env_helpers_close_owned(&v->source_fd);legacy_env_helpers_close_owned(&v->memfd);legacy_env_helpers_close_owned(&v->raw_clone);
    legacy_env_helpers_map_release(&v->work);legacy_env_helpers_map_release(&v->child_in);legacy_env_helpers_map_release(&v->child_out);legacy_env_helpers_map_release(&v->hash_work);
}
static u64 legacy_env_helpers_record_syscall(struct invocation *v,u64 result,u64 bytes) {
    legacy_env_helpers_put(v->child_out.data,0,SYS_REPLY);legacy_env_helpers_put(v->child_out.data,8,result);legacy_env_helpers_put(v->child_out.data,16,bytes);
    v->child_extent=24+bytes;
    return v->child_extent;
}

static u64 legacy_env_helpers_execute_environment(struct cap *c,struct invocation *v) {
    const u8 *s=v->child_in.data;
    if(v->child_bytes<17||legacy_env_helpers_word(s,0)!=ENV_REQUEST||legacy_env_helpers_word(s,8)!=v->child_bytes-16)return INVALID;
    u64 count=legacy_env_helpers_word(s,8);
    for(u64 i=0;i<count;i++)if(!s[16+i]||s[16+i]=='=')return INVALID;
    const u8 *value=(const u8 *)0;
    if(c->envp)for(const char *const *row=c->envp;*row;row++) {
        const u8 *p=(const u8 *)*row;u64 i=0;
        while(i<count&&p[i]&&p[i]==s[16+i])i++;
        if(i==count&&p[i]=='='){value=p+i+1;break;}
    }
    u64 length=0;
    if(value)while(value[length]) { if(length==UMAX-25)return RESOURCE;length++; }
    if(!legacy_env_helpers_map_resize(&v->child_out,24+length))return RESOURCE;
    legacy_env_helpers_put(v->child_out.data,0,ENV_REPLY);legacy_env_helpers_put(v->child_out.data,8,value?1:0);
    legacy_env_helpers_put(v->child_out.data,16,length);
    if(length)legacy_env_helpers_bytes_copy(v->child_out.data+24,value,length);
    v->child_extent=24+length;
    return v->child_extent;
}

static u64 legacy_env_helpers_execute_syscall(struct cap *c,struct invocation *v) {
    u8 *s=v->child_in.data;
    if(v->child_bytes<64||legacy_env_helpers_word(s,0)!=SYS_REQUEST||legacy_env_helpers_word(s,40)!=v->child_bytes-64||legacy_env_helpers_word(s,48)||legacy_env_helpers_word(s,56))return INVALID;
    u64 op=legacy_env_helpers_word(s,8),a=legacy_env_helpers_word(s,16),b=legacy_env_helpers_word(s,24),d=legacy_env_helpers_word(s,32),n=legacy_env_helpers_word(s,40),result;
    if(op<1||op>8)return INVALID;
    if(op==2&&b>1048577)return INVALID;
    if(!legacy_env_helpers_map_resize(&v->child_out,24+(op==2?b:0)))return RESOURCE;
    if(op==1) {
        if(a!=526336||b||d||v->source_fd||v->memfd)return INVALID;
        s[v->child_bytes]=0;
        result=legacy_env_helpers_effect(c,257,(u64)(int64_t)-100,(u64)(s+64),a,0,0,0);
        if(!legacy_env_helpers_sys_error(result)&&result<=MAX_FD)v->source_fd=result+1;
    } else if(op==2) {
        if(!v->source_fd||a!=v->source_fd-1||b>1048577||d||n)return INVALID;
        result=legacy_env_helpers_effect(c,0,a,(u64)(v->child_out.data+24),b,0,0,0);
        if(!legacy_env_helpers_sys_error(result)&&result>b)return INVALID;
        return legacy_env_helpers_record_syscall(v,result,legacy_env_helpers_sys_error(result)?0:result);
    } else if(op==3) {
        if(a!=3||b||d||v->source_fd||v->memfd||!n)return INVALID;
        s[v->child_bytes]=0;
        result=legacy_env_helpers_effect(c,319,(u64)(s+64),a,0,0,0,0);
        if(!legacy_env_helpers_sys_error(result)&&result<=MAX_FD)v->memfd=result+1;
    } else if(op==4) {
        if(!v->memfd||a!=v->memfd-1||b!=n||d)return INVALID;
        result=legacy_env_helpers_effect(c,1,a,(u64)(s+64),n,0,0,0);
    } else if(op==5) {
        if(!v->memfd||a!=v->memfd-1||b!=320||d||n)return INVALID;
        result=legacy_env_helpers_effect(c,91,a,b,0,0,0,0);
    } else if(op==6) {
        if(!v->memfd||a!=v->memfd-1||b!=1033||d!=15||n)return INVALID;
        result=legacy_env_helpers_effect(c,72,a,b,d,0,0,0);
    } else if(op==7) {
        if(!v->memfd||a!=v->memfd-1||b||d||n)return INVALID;
        result=legacy_env_helpers_effect(c,8,a,0,0,0,0,0);
    } else {
        if(b||d||n)return INVALID;
        if(v->source_fd&&a==v->source_fd-1)v->source_fd=0;
        else if(v->memfd&&a==v->memfd-1)v->memfd=0;
        else return INVALID;
        result=legacy_env_helpers_effect(c,3,a,0,0,0,0,0);
    }
    return legacy_env_helpers_record_syscall(v,result,0);
}

static u64 legacy_env_helpers_execute(struct cap *c,struct invocation *v) {
    const u8 *s=v->child_in.data;
    v->child_extent=0;
    if(v->child==0)return legacy_env_helpers_execute_environment(c,v);
    if(v->child==1)return legacy_env_helpers_execute_syscall(c,v);
    if(v->child==2) {
        if(v->child_bytes!=16||legacy_env_helpers_word(s,0)!=META_REQUEST||!v->source_fd||legacy_env_helpers_word(s,8)!=v->source_fd-1)return INVALID;
        if(!legacy_env_helpers_map_resize(&v->child_out,224))return RESOURCE;
        u64 result=hia_legacy_helpers_metadata_call(c->images.metadata,c->anchor,0,(int)legacy_env_helpers_word(s,8),
                                                   (const void *)0,0,v->child_out.data,224);
        if(result>UINT32_MAX)return INVALID;
        if(result==224)v->child_extent=224;
        else if(result<UINT64_C(0xffff0000))return INVALID;
        return result;
    }
    if(v->child==3) {
        if(v->child_bytes<16||legacy_env_helpers_word(s,0)!=HASH_REQUEST||legacy_env_helpers_word(s,8)!=v->child_bytes-16)return INVALID;
        if(!legacy_env_helpers_map_resize(&v->child_out,32)||!legacy_env_helpers_map_resize(&v->hash_work,1088))return RESOURCE;
        u64 result=c->images.sha256(s+16,legacy_env_helpers_word(s,8),v->child_out.data,32,v->hash_work.data,1088);
        if(result>UINT32_MAX)return INVALID;
        if(result==32)v->child_extent=32;
        else if(result<UINT64_C(0xffff0000))return INVALID;
        return result;
    }
    if(v->child==4) {
        if(v->child_bytes!=16||legacy_env_helpers_word(s,0)!=INSTALLED_REQUEST||legacy_env_helpers_word(s,8)>4)return INVALID;
        if(!legacy_env_helpers_map_resize(&v->child_out,112))return RESOURCE;
        u64 result=runtime_observation_status_helpers_acquire(c->installed,legacy_env_helpers_word(s,8),v->child_out.data,112);
        if(result>UINT32_MAX)return INVALID;
        if(result==112) {
            v->child_extent=112;
            if(legacy_env_helpers_word(s,8)==4&&legacy_env_helpers_word(v->child_out.data,0)==INSTALLED_REPLY&&legacy_env_helpers_word(v->child_out.data,24)==0
                &&legacy_env_helpers_word(v->child_out.data,40)==2&&legacy_env_helpers_word(v->child_out.data,32)>=3&&legacy_env_helpers_word(v->child_out.data,32)<=MAX_FD)
                v->raw_clone=legacy_env_helpers_word(v->child_out.data,32)+1;
        } else if(result<UINT64_C(0xffff0000))return INVALID;
        return result;
    }
    return INVALID;
}

static int legacy_env_helpers_final_result(struct cap *c,struct invocation *v,struct slot *slot,
                        u64 operation,u64 role,const u64 reply[16]) {
    if(reply[0]!=RESPONSE||reply[1]!=operation||reply[2]!=role||reply[10]!=c->epoch||reply[14]||reply[15]
        ||reply[11]>2)return 0;
    /* Validate every pending ownership transfer before committing any cache. */
    if(v->source_fd)return 0;
    if(reply[7]==2) {
        if(reply[4]!=1||role!=4||!v->raw_clone||reply[6]!=v->raw_clone-1
            ||v->memfd||reply[11])return 0;
    } else if(v->raw_clone)return 0;
    if(v->memfd&&reply[11]!=1)return 0;
    if(reply[11]) {
        if(operation!=2||role>=4||reply[4]!=2||!slot||slot->state)return 0;
        if(reply[11]==1) {
            if(reply[5]||reply[7]!=1||!v->memfd||reply[6]!=v->memfd-1)return 0;
            slot->fd=reply[6];slot->reason=0;slot->error=0;slot->selected=reply[3];slot->state=1;
            v->memfd=0;
        } else {
            if(reply[5]!=1||reply[6]!=UMAX||reply[7]||v->source_fd||v->memfd)return 0;
            slot->fd=0;slot->reason=reply[8];slot->error=reply[9];slot->selected=reply[3];slot->state=2;
        }
    }
    if(reply[7]==2) {
        v->raw_clone=0;
    }
    return !v->source_fd&&!v->memfd&&!v->raw_clone;
}

static u64 legacy_env_helpers_run(struct cap *c,u64 operation,u64 role,void *output,u64 capacity) {
    if(!legacy_env_helpers_valid(c)||role>4||!output)return INVALID;
    if(capacity<128)return SHORT;
    struct slot *slot=(role<4&&operation==2)?&c->slots[role]:(struct slot *)0;
    if(slot&&!legacy_env_helpers_lock_slot(slot))return RESOURCE;
    u64 initial[22],reply[16],result=INVALID;
    struct invocation v;
    legacy_env_helpers_bytes_zero(initial,sizeof(initial));legacy_env_helpers_bytes_zero(reply,sizeof(reply));legacy_env_helpers_bytes_zero(&v,sizeof(v));
    initial[0]=REQUEST;initial[1]=operation;initial[2]=role;
    if(slot) {
        initial[3]=slot->state;initial[4]=slot->fd;initial[5]=slot->reason;
        initial[6]=slot->error;initial[7]=slot->selected;
    }
    result=runtime_observation_status_helpers_selected(c->installed,role,initial+8,112);
    if(result>UINT32_MAX){result=INVALID;goto done;}
    if(result!=112)goto done;
    if(initial[18]!=c->epoch){result=INVALID;goto done;}
    if(!legacy_env_helpers_map_resize(&v.work,4096)){result=RESOURCE;goto done;}
    for(;;) {
        result=c->images.policy(initial,176,reply,128,v.work.data,v.work.capacity);
        if(result>UINT32_MAX){result=INVALID;break;}
        if(result==GROW) {
            if(reply[0]!=GROW_MAGIC||reply[1]!=1||reply[3]||reply[2]<=v.work.capacity) { result=INVALID;break; }
            if(!legacy_env_helpers_map_resize(&v.work,reply[2])){result=RESOURCE;break;}
            continue;
        }
        if(result!=CALL)break;
        u8 *action=legacy_env_helpers_window(&v.work,256,112);
        if(!action||legacy_env_helpers_word(action,0)!=ACK||legacy_env_helpers_word(action,24)>1||legacy_env_helpers_word(action,64)||legacy_env_helpers_word(action,72)
            ||legacy_env_helpers_word(action,80)||legacy_env_helpers_word(action,88)||legacy_env_helpers_word(action,96)||legacy_env_helpers_word(action,104)) { result=INVALID;break; }
        u8 *input=legacy_env_helpers_window(&v.work,legacy_env_helpers_word(action,32),legacy_env_helpers_word(action,40));
        u8 *target=legacy_env_helpers_window(&v.work,legacy_env_helpers_word(action,48),legacy_env_helpers_word(action,56));
        if(!input||!target){result=INVALID;break;}
        if(legacy_env_helpers_word(action,24)==0) {
            if(legacy_env_helpers_word(action,8)!=v.sequence+1||legacy_env_helpers_word(action,16)>4||legacy_env_helpers_word(action,40)==UMAX) { result=INVALID;break; }
            if(!legacy_env_helpers_map_resize(&v.child_in,legacy_env_helpers_word(action,40)+1)){result=RESOURCE;break;}
            v.sequence=legacy_env_helpers_word(action,8);v.child=legacy_env_helpers_word(action,16);v.child_bytes=legacy_env_helpers_word(action,40);
            legacy_env_helpers_bytes_copy(v.child_in.data,input,v.child_bytes);v.child_in.data[v.child_bytes]=0;
            v.child_code=legacy_env_helpers_execute(c,&v);
        } else if(legacy_env_helpers_word(action,8)!=v.sequence||legacy_env_helpers_word(action,16)!=v.child||legacy_env_helpers_word(action,40)!=v.child_bytes
                    ||!legacy_env_helpers_bytes_same(input,v.child_in.data,v.child_bytes)) { result=INVALID;break; }
        legacy_env_helpers_put(action,64,v.sequence);legacy_env_helpers_put(action,96,v.child_extent);
        if(v.child_extent>legacy_env_helpers_word(action,56))legacy_env_helpers_put(action,72,DELIVERY);
        else {
            if(v.child_extent)legacy_env_helpers_bytes_copy(target,v.child_out.data,v.child_extent);
            legacy_env_helpers_put(action,72,v.child_code);
        }
    }
    if(result==128) {
        if(!legacy_env_helpers_final_result(c,&v,slot,operation,role,reply))result=INVALID;
        else legacy_env_helpers_bytes_copy(output,reply,128);
    } else if(result<UINT64_C(0xffff0000))result=INVALID;
done:
    legacy_env_helpers_retire(&v);
    if(slot)legacy_env_helpers_unlock_slot(slot);
    return result;
}

void *runtime_observation_legacy_helpers_new_native(const struct hia_legacy_helper_images *images,
    void *installed,const char *const *envp,void *anchor) {
    if(!images||!images->policy||!images->sha256||!images->metadata||!installed||!anchor
        ||hia_runtime_statx_native_validate(anchor)!=0)return (void *)0;
    u64 selected[14];legacy_env_helpers_bytes_zero(selected,sizeof(selected));
    if(runtime_observation_status_helpers_selected(installed,0,selected,112)!=112)return (void *)0;
    struct map memory;legacy_env_helpers_bytes_zero(&memory,sizeof(memory));
    if(!legacy_env_helpers_map_resize(&memory,sizeof(struct cap)))return (void *)0;
    struct cap *c=(struct cap *)memory.data;
    c->magic=CAP_MAGIC;c->self=(u64)c;c->allocation=memory;c->images=*images;
    c->installed=installed;c->envp=envp;c->anchor=anchor;c->epoch=selected[10];
    return c;
}
u64 runtime_observation_legacy_helpers_selected_native(void *capability,u64 role,void *out,u64 count) {
    return legacy_env_helpers_run((struct cap *)capability,1,role,out,count);
}
u64 runtime_observation_legacy_helpers_acquire_native(void *capability,u64 role,void *out,u64 count) {
    return legacy_env_helpers_run((struct cap *)capability,2,role,out,count);
}
u64 runtime_observation_legacy_helpers_free_native(void *capability) {
    struct cap *c=(struct cap *)capability;
    if(!legacy_env_helpers_valid(c))return INVALID;
    for(u64 i=0;i<4;i++) {
        struct slot *s=&c->slots[i];
        if(__atomic_load_n(&s->lock,__ATOMIC_ACQUIRE)||s->reserved||s->state>2)return INVALID;
        if(s->state==1&&(s->fd>MAX_FD||s->reason||s->error||s->selected!=1))return INVALID;
        if(s->state==0&&(s->fd||s->reason||s->error||s->selected))return INVALID;
        if(s->state==2&&(s->fd||s->reason<1||s->reason>7||s->selected>1
            ||(s->reason==6?(!s->error||s->error>4095):s->error!=0)))return INVALID;
    }
    for(u64 i=0;i<4;i++)if(c->slots[i].state==1) {
        u64 fd=c->slots[i].fd;c->slots[i].state=0;c->slots[i].fd=0;
        legacy_env_helpers_raw6(3,fd,0,0,0,0,0);
    }
    struct map memory=c->allocation;c->magic=0;
    legacy_env_helpers_map_release(&memory);
    return 0;
}

#ifdef HIA_LEGACY_HELPERS_OBSERVED
/* Test-only synchronous syscall observation; installed after construction and
 * between calls. Production contains no hook invocation or setter. */
u64 runtime_observation_legacy_helpers_observed_native(void *capability,effect_hook hook,void *context) {
    struct cap *c=(struct cap *)capability;
    if(!legacy_env_helpers_valid(c))return INVALID;
    for(u64 i=0;i<4;i++)if(__atomic_load_n(&c->slots[i].lock,__ATOMIC_ACQUIRE))return INVALID;
    c->observed=hook;c->observed_context=context;return 0;
}
#endif
