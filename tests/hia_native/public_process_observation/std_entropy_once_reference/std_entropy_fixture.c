// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
/* Owned-thread test dependency fixture. No production source is changed.
 * Only registered threads of this process receive deterministic libc results.
 * Kernel wait evidence is read from /proc/self/task/<registered TID>/syscall.
 * Signals go only to those registered, still-live threads of this process. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <stdarg.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sys/types.h>

#define FX_THREADS 32
#define FX_EVENTS 128
#define FX_PROOFS 512
struct se_reply { uint64_t value,error,extent; };
struct fx_event {
    uint64_t index,kind,arg,n,value,error,extent,tid,fd_token,ordinal;
    unsigned char bytes[16];
};
struct fx_proof {
    uint64_t round,stage,index,tid,signal_count,length;
    char line[256];
};
static uint64_t fx_workers,fx_failures,fx_signals,fx_close,fx_configured;
static uint64_t fx_tids[FX_THREADS],fx_active[FX_THREADS],fx_done[FX_THREADS];
static uint64_t fx_signal_counts[FX_THREADS],fx_leaders[3];
static uint64_t fx_open_count,fx_event_count,fx_proof_count,fx_bad;
static uint32_t fx_released;
static int fx_fd=-1;
static struct fx_event fx_events[FX_EVENTS];
static struct fx_proof fx_proofs[FX_PROOFS];
static struct sigaction fx_previous;

static long fx_raw(long n,long a,long b,long c,long d,long e,long f) {
    register long r10 __asm__("r10")=d;register long r8 __asm__("r8")=e;
    register long r9 __asm__("r9")=f;long result;
    __asm__ volatile("syscall":"=a"(result):"a"(n),"D"(a),"S"(b),"d"(c),
        "r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return result;
}
static long fx_libc(long value) {
    if((uint64_t)value>=UINT64_MAX-4094){errno=(int)-value;return -1;}return value;
}
static uint64_t fx_load(const uint64_t *p) {return __atomic_load_n(p,__ATOMIC_ACQUIRE);}
static void fx_error(uint64_t n) {
    uint64_t zero=0;(void)__atomic_compare_exchange_n(&fx_bad,&zero,n,0,__ATOMIC_RELAXED,__ATOMIC_RELAXED);
}
static uint64_t fx_now(void) {
    struct timespec t;
    if(fx_raw(228,1,(long)&t,0,0,0,0))return 0;
    return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;
}
static void fx_pause(void) {
    struct timespec t={0,1000000};(void)fx_raw(35,(long)&t,0,0,0,0,0);
}
static int fx_index(void) {
    uint64_t tid=(uint64_t)fx_raw(186,0,0,0,0,0,0);
    for(uint64_t i=0;i<fx_workers;++i)
        if(fx_load(&fx_active[i]) && fx_load(&fx_tids[i])==tid)return (int)i;
    return -1;
}
static void fx_handler(int sig) {
    if(sig!=SIGUSR1)return;
    uint64_t tid=(uint64_t)fx_raw(186,0,0,0,0,0,0);
    for(uint64_t i=0;i<fx_workers;++i)if(fx_load(&fx_tids[i])==tid) {
        __atomic_fetch_add(&fx_signal_counts[i],1,__ATOMIC_RELEASE);return;
    }
}
uint64_t hia_std_entropy_fixture_config(uint64_t workers,uint64_t failures,uint64_t signals,uint64_t close0) {
    if(fx_configured || workers<2 || workers>FX_THREADS || failures>2 ||
        workers<=failures+1 || signals>3 || close0>1)return 1;
    fx_workers=workers;fx_failures=failures;fx_signals=signals;fx_close=close0;
    if(signals) {
        if(sigaction(SIGUSR1,NULL,&fx_previous))return 2;
        if(fx_previous.sa_handler!=SIG_DFL && fx_previous.sa_handler!=SIG_IGN)return 3;
        struct sigaction action;memset(&action,0,sizeof(action));
        action.sa_handler=fx_handler;sigemptyset(&action.sa_mask);
        if(sigaction(SIGUSR1,&action,NULL))return 4;
    }
    fx_configured=1;return 0;
}
uint64_t hia_std_entropy_fixture_arm(uint64_t index) {
    if(!fx_configured || index>=fx_workers)return 1;
    uint64_t expected=0,tid=(uint64_t)fx_raw(186,0,0,0,0,0,0);
    if(!__atomic_compare_exchange_n(&fx_tids[index],&expected,tid,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED))return 2;
    __atomic_store_n(&fx_active[index],1,__ATOMIC_RELEASE);return 0;
}
uint64_t hia_std_entropy_fixture_disarm(uint64_t index) {
    if(index>=fx_workers || fx_load(&fx_tids[index])!=(uint64_t)fx_raw(186,0,0,0,0,0,0) ||
        !fx_load(&fx_active[index]))return 1;
    __atomic_store_n(&fx_active[index],0,__ATOMIC_RELEASE);
    __atomic_store_n(&fx_done[index],1,__ATOMIC_RELEASE);return 0;
}
static void fx_record(int index,uint64_t kind,uint64_t arg,uint64_t n,
                      struct se_reply r,uint64_t ordinal,const void *bytes) {
    uint64_t at=__atomic_fetch_add(&fx_event_count,1,__ATOMIC_RELAXED);
    if(at>=FX_EVENTS){fx_error(10);return;}
    struct fx_event *e=&fx_events[at];
    e->index=(uint64_t)index;e->kind=kind;e->arg=arg;e->n=n;
    e->value=kind==6 && !r.error?0:r.value;e->error=r.error;e->extent=r.extent;
    e->tid=(uint64_t)fx_raw(186,0,0,0,0,0,0);e->ordinal=ordinal;
    int fd=__atomic_load_n(&fx_fd,__ATOMIC_ACQUIRE);
    if((kind==6 || kind==8) && !r.error && fd>=0)e->fd_token=(uint64_t)fd+1;
    if(bytes && r.extent<=16)memcpy(e->bytes,bytes,(size_t)r.extent);
}
static struct se_reply fx_perform(int index,uint64_t kind,uint64_t arg,void *buffer,uint64_t n) {
    struct se_reply r={UINT64_MAX,5,0};uint64_t ordinal=0;
    if(kind==2) {
        if(arg!=4 || n!=16){fx_error(11);goto done;}
        r.error=38;
    } else if(kind==6) {
        if(arg!=524288 || n || strcmp((const char*)buffer,"/dev/urandom")){fx_error(12);goto done;}
        ordinal=__atomic_add_fetch(&fx_open_count,1,__ATOMIC_ACQ_REL);
        if(ordinal>fx_failures+1 || ordinal>3){fx_error(13);goto done;}
        __atomic_store_n(&fx_leaders[ordinal-1],(uint64_t)index+1,__ATOMIC_RELEASE);
        for(;;) {
            uint32_t state=__atomic_load_n(&fx_released,__ATOMIC_ACQUIRE);
            if(state>=ordinal)break;
            (void)fx_raw(202,(long)&fx_released,128,state,0,0,0);
        }
        if(ordinal<=fx_failures)r.error=13;
        else {
            long fd=fx_raw(257,-100,(long)"/dev/urandom",524288,0,0,0);
            if((uint64_t)fd>=UINT64_MAX-4094){fx_error(14);r.error=(uint64_t)-fd;}
            else {__atomic_store_n(&fx_fd,(int)fd,__ATOMIC_RELEASE);r.value=(uint64_t)fd;r.error=0;}
        }
    } else if(kind==8) {
        int fd=__atomic_load_n(&fx_fd,__ATOMIC_ACQUIRE);
        if(fd<0 || arg!=(uint64_t)fd || n!=16){fx_error(15);goto done;}
        for(uint64_t i=0;i<n;++i)((unsigned char*)buffer)[i]=(unsigned char)(160+i);
        r.value=n;r.error=0;r.extent=n;
    } else {fx_error(16);goto done;}
done:
    fx_record(index,kind,kind==8?0:arg,n,r,ordinal,kind==8?buffer:NULL);return r;
}
ssize_t getrandom(void *buffer,size_t n,unsigned flags) {
    int index=fx_index();
    if(index<0)return (ssize_t)fx_libc(fx_raw(318,(long)buffer,(long)n,flags,0,0,0));
    struct se_reply r=fx_perform(index,2,flags,buffer,n);
    if(r.error){errno=(int)r.error;return -1;}return (ssize_t)r.value;
}
int open64(const char *path,int flags,...) {
    unsigned mode=0;
    if((flags&O_CREAT) || ((flags&O_TMPFILE)==O_TMPFILE)) {
        va_list ap;va_start(ap,flags);mode=va_arg(ap,unsigned);va_end(ap);
    }
    int index=fx_index();
    if(index<0 || strcmp(path,"/dev/urandom"))return (int)fx_libc(fx_raw(257,-100,(long)path,flags,mode,0,0));
    struct se_reply r=fx_perform(index,6,(uint64_t)(unsigned)flags,(void*)path,0);
    if(r.error){errno=(int)r.error;return -1;}return (int)r.value;
}
ssize_t read(int fd,void *buffer,size_t n) {
    int index=fx_index();
    if(index<0 || fd!=__atomic_load_n(&fx_fd,__ATOMIC_ACQUIRE))
        return (ssize_t)fx_libc(fx_raw(0,fd,(long)buffer,(long)n,0,0,0));
    struct se_reply r=fx_perform(index,8,(uint64_t)fd,buffer,n);
    if(r.error){errno=(int)r.error;return -1;}return (ssize_t)r.value;
}
int hia_pool_std_entropy_observe_io(uint64_t kind,uint64_t arg,void *buffer,uint64_t n,struct se_reply *r) {
    int index=fx_index();if(index<0)return 0;
    *r=fx_perform(index,kind,arg,buffer,n);return 1;
}
void hia_pool_std_entropy_observe_action(uint64_t kind,uint64_t phase,uint64_t a,uint64_t b) {
    (void)kind;(void)phase;(void)a;(void)b;
}
uint64_t hia_std_entropy_fixture_wait_first(void) {
    uint64_t until=fx_now()+UINT64_C(3000000000);
    while(!fx_load(&fx_leaders[0])){if(fx_now()>=until)return 1;fx_pause();}
    return fx_load(&fx_leaders[0])==1?0:2;
}
static int fx_probe(uint64_t index,char *line,uint64_t *length,uint64_t *address) {
    char path[96];uint64_t tid=fx_load(&fx_tids[index]);
    if(!tid || !fx_load(&fx_active[index]))return 0;
    int n=snprintf(path,sizeof(path),"/proc/self/task/%llu/syscall",(unsigned long long)tid);
    if(n<=0 || (size_t)n>=sizeof(path))return -1;
    long fd=fx_raw(257,-100,(long)path,524288,0,0,0);if(fd<0)return -1;
    long got=fx_raw(0,fd,(long)line,255,0,0,0);
    long closed=fx_raw(3,fd,0,0,0,0,0);
    if(got<0 || got>=255 || closed)return -1;
    line[got]=0;*length=(uint64_t)got;
    long long nr;unsigned long long a[6],sp,pc;int end=0;
    if(sscanf(line,"%lld %llx %llx %llx %llx %llx %llx %llx %llx %n",&nr,
        &a[0],&a[1],&a[2],&a[3],&a[4],&a[5],&sp,&pc,&end)!=9)return 0;
    if(end!=(int)got || nr!=202 || a[1]!=137 || a[2]!=5 || a[3] || a[4] ||
        a[5]!=UINT32_MAX || !a[0] || a[0]%4 || !sp || !pc)return 0;
    *address=(uint64_t)a[0];return 1;
}
static int fx_wait_proof(uint64_t round,uint64_t stage,uint64_t index,uint64_t *once) {
    uint64_t until=fx_now()+UINT64_C(3000000000);
    for(;;) {
        char line[256];uint64_t length=0,address=0;
        int valid=fx_probe(index,line,&length,&address);
        if(valid<0)return 1;
        if(valid) {
            if(*once && *once!=address)return 2;
            *once=address;
            if(fx_proof_count>=FX_PROOFS)return 3;
            struct fx_proof *p=&fx_proofs[fx_proof_count++];
            p->round=round;p->stage=stage;p->index=index;p->tid=fx_load(&fx_tids[index]);
            p->signal_count=fx_load(&fx_signal_counts[index]);p->length=length;
            memcpy(p->line,line,(size_t)length);return 0;
        }
        if(fx_now()>=until)return 4;
        fx_pause();
    }
}
uint64_t hia_std_entropy_fixture_control(uint64_t expected_once_address) {
    uint64_t once=expected_once_address;
    for(uint64_t round=1;round<=fx_failures+1;++round) {
        uint64_t until=fx_now()+UINT64_C(3000000000),leader;
        for(;;) {
            leader=fx_load(&fx_leaders[round-1]);uint64_t registered=0,done=0;
            for(uint64_t i=0;i<fx_workers;++i){registered+=fx_load(&fx_tids[i])!=0;done+=fx_load(&fx_done[i]);}
            if(leader && registered==fx_workers && done==round-1)break;
            if(fx_now()>=until)return 100+round;
            fx_pause();
        }
        --leader;
        for(uint64_t stage=0;stage<=fx_signals;++stage) {
            for(uint64_t i=0;i<fx_workers;++i) {
                if(i==leader || fx_load(&fx_done[i]))continue;
                if(stage) {
                    uint64_t before=fx_load(&fx_signal_counts[i]);
                    long sent=fx_raw(234,fx_raw(39,0,0,0,0,0,0),(long)fx_load(&fx_tids[i]),SIGUSR1,0,0,0);
                    if(sent)return 200+round;
                    until=fx_now()+UINT64_C(3000000000);
                    while(fx_load(&fx_signal_counts[i])==before){if(fx_now()>=until)return 210+round;fx_pause();}
                }
                int result=fx_wait_proof(round,stage,i,&once);
                if(result)return 300+round*10+(uint64_t)result;
            }
        }
        if(round==fx_failures+1 && fx_close && fx_raw(3,0,0,0,0,0,0))return 400;
        __atomic_store_n(&fx_released,(uint32_t)round,__ATOMIC_RELEASE);
        (void)fx_raw(202,(long)&fx_released,129,2147483647,0,0,0);
    }
    return fx_load(&fx_bad)?500+fx_load(&fx_bad):0;
}
uint64_t hia_std_entropy_fixture_finish(void) {
    for(uint64_t i=0;i<fx_workers;++i)if(!fx_load(&fx_done[i]) || fx_load(&fx_active[i]))return 1;
    if(fx_signals && sigaction(SIGUSR1,&fx_previous,NULL))return 2;
    return fx_load(&fx_bad);
}
uint64_t hia_std_entropy_fixture_count(void){return fx_load(&fx_event_count);}
uint64_t hia_std_entropy_fixture_open_count(void){return fx_load(&fx_open_count);}
uint64_t hia_std_entropy_fixture_proof_count(void){return fx_proof_count;}
uint64_t hia_std_entropy_fixture_fd(void){int fd=__atomic_load_n(&fx_fd,__ATOMIC_ACQUIRE);return fd<0?0:(uint64_t)fd+1;}
int64_t hia_std_entropy_fixture_fd_flags(void){return fx_raw(72,__atomic_load_n(&fx_fd,__ATOMIC_ACQUIRE),1,0,0,0,0);}
uint64_t hia_std_entropy_fixture_event(uint64_t i,void *out,uint64_t n) {
    if(i>=fx_load(&fx_event_count) || i>=FX_EVENTS || n!=sizeof(struct fx_event) || !out)return 1;
    memcpy(out,&fx_events[i],(size_t)n);return 0;
}
uint64_t hia_std_entropy_fixture_proof(uint64_t i,void *out,uint64_t n) {
    if(i>=fx_proof_count || n!=sizeof(struct fx_proof) || !out)return 1;
    memcpy(out,&fx_proofs[i],(size_t)n);return 0;
}
