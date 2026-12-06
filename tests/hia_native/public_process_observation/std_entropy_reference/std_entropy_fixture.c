// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
/* Explicit test-only libc-call dependency fixture. Linked only into the owned
 * original Rust executable / observed native test library. Production contains
 * none of these symbols or scripted bytes. Unarmed calls use actual syscalls. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <stdarg.h>
#include <fcntl.h>
#include <sys/types.h>

struct fx_step {uint64_t kind,arg,n,value,error,seed;};
struct fx_event {uint64_t kind,arg,n,value,error,extent,tid,fd_token;unsigned char bytes[16];};
struct se_reply {uint64_t value,error,extent;};
static struct fx_step fx_steps[512];
static struct fx_event fx_events[2048];
static uint64_t fx_total,fx_used,fx_count,fx_bad,fx_tid,fx_ready;
static int fx_fd=-1;

static long fx_raw(long n,long a,long b,long c,long d,long e,long f) {
    register long r10 __asm__("r10")=d;register long r8 __asm__("r8")=e;register long r9 __asm__("r9")=f;
    long r;__asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return r;
}
static void fx_copy(void *d,const void *s,uint64_t n) {
    unsigned char *a=d;const unsigned char *b=s;for(uint64_t i=0;i<n;++i)a[i]=b[i];
}
static int fx_path(const char *p) {
    const char wanted[]="/dev/urandom";
    for(unsigned i=0;i<sizeof(wanted);++i)if(p[i]!=wanted[i])return 0;
    return 1;
}
static long fx_libc(long r) {
    if((uint64_t)r>=UINT64_MAX-4094){errno=(int)-r;return -1;}return r;
}
uint64_t hia_std_entropy_fixture_config(const void *raw,uint64_t n) {
    if(fx_ready || n%48 || n/48>512 || (n && !raw))return 1;
    fx_total=n/48;fx_copy(fx_steps,raw,n);
    for(uint64_t i=0;i<fx_total;++i) {
        const struct fx_step *s=&fx_steps[i];
        if((s->kind!=2 && s->kind!=6 && s->kind!=8) || s->n>16 || s->error>4095 ||
            (s->error && s->value!=UINT64_MAX) || (!s->error && s->value==UINT64_MAX))return 2;
        if(s->kind==6 && (s->n || s->arg!=524288 || (!s->error && s->value)))return 3;
        if(s->kind==2 && s->arg!=1 && s->arg!=4)return 4;
        if(s->kind==8 && s->arg)return 5;
    }
    fx_ready=1;return 0;
}
uint64_t hia_std_entropy_fixture_arm(void) {
    if(!fx_ready)return 1;
    uint64_t expected=0,tid=(uint64_t)fx_raw(186,0,0,0,0,0,0);
    return __atomic_compare_exchange_n(&fx_tid,&expected,tid,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED)?0:2;
}
uint64_t hia_std_entropy_fixture_disarm(void) {
    uint64_t tid=(uint64_t)fx_raw(186,0,0,0,0,0,0);
    if(__atomic_load_n(&fx_tid,__ATOMIC_ACQUIRE)!=tid)return 1;
    __atomic_store_n(&fx_tid,0,__ATOMIC_RELEASE);return 0;
}
static int fx_active(void) {
    uint64_t tid=__atomic_load_n(&fx_tid,__ATOMIC_ACQUIRE);
    return tid && tid==(uint64_t)fx_raw(186,0,0,0,0,0,0);
}
static struct se_reply fx_perform(uint64_t kind,uint64_t arg,void *buffer,uint64_t n) {
    struct se_reply r={UINT64_MAX,5,0};
    if(fx_count>=2048){fx_bad=1;return r;}
    struct fx_event *ev=&fx_events[fx_count++];
    ev->kind=kind;ev->arg=arg;ev->n=n;ev->tid=(uint64_t)fx_raw(186,0,0,0,0,0,0);
    if(kind==8 && fx_fd>=0)ev->fd_token=(uint64_t)fx_fd+1;
    if(fx_used>=fx_total){fx_bad=2;goto finish;}
    struct fx_step step=fx_steps[fx_used++];
    if(step.kind!=kind || step.arg!=arg || step.n!=n){fx_bad=3;goto finish;}
    r.value=step.value;r.error=step.error;
    if(r.error)goto finish;
    if(kind==6) {
        long fd=fx_raw(257,-100,(long)"/dev/urandom",524288,0,0,0);
        if((uint64_t)fd>=UINT64_MAX-4094){r.value=UINT64_MAX;r.error=(uint64_t)-fd;}
        else {fx_fd=(int)fd;r.value=(uint64_t)fd;ev->fd_token=(uint64_t)fd+1;}
    } else {
        uint64_t copied=r.value<n?r.value:n;
        for(uint64_t i=0;i<copied;++i)((unsigned char*)buffer)[i]=(unsigned char)(step.seed+i);
        if(r.value<=n)r.extent=r.value;
        fx_copy(ev->bytes,buffer,copied);
    }
finish:
    ev->value=(kind==6 && !r.error)?0:r.value;ev->error=r.error;ev->extent=r.extent;return r;
}
ssize_t getrandom(void *buffer,size_t n,unsigned flags) {
    if(!fx_active())return (ssize_t)fx_libc(fx_raw(318,(long)buffer,(long)n,flags,0,0,0));
    struct se_reply r=fx_perform(2,flags,buffer,n);
    if(r.error){errno=(int)r.error;return -1;}return (ssize_t)r.value;
}
int open64(const char *path,int flags,...) {
    unsigned mode=0;
    if((flags&O_CREAT) || ((flags&O_TMPFILE)==O_TMPFILE)){va_list ap;va_start(ap,flags);mode=va_arg(ap,unsigned);va_end(ap);}
    if(!fx_active() || !fx_path(path))return (int)fx_libc(fx_raw(257,-100,(long)path,flags,mode,0,0));
    struct se_reply r=fx_perform(6,(uint64_t)(unsigned)flags,NULL,0);
    if(r.error){errno=(int)r.error;return -1;}return (int)r.value;
}
ssize_t read(int fd,void *buffer,size_t n) {
    if(!fx_active() || fd!=fx_fd)return (ssize_t)fx_libc(fx_raw(0,fd,(long)buffer,(long)n,0,0,0));
    struct se_reply r=fx_perform(8,0,buffer,n);
    if(r.error){errno=(int)r.error;return -1;}return (ssize_t)r.value;
}
int hia_pool_std_entropy_observe_io(uint64_t kind,uint64_t arg,void *buffer,uint64_t n,struct se_reply *r) {
    if(!fx_active())return 0;
    if(kind==6 && (!fx_path(buffer) || arg!=524288)){fx_bad=4;return -1;}
    if(kind==8 && (fx_fd<0 || arg!=(uint64_t)fx_fd)){fx_bad=5;return -1;}
    *r=fx_perform(kind,kind==8?0:arg,buffer,n);return 1;
}
void hia_pool_std_entropy_observe_action(uint64_t kind,uint64_t phase,uint64_t a,uint64_t b) {
    (void)kind;(void)phase;(void)a;(void)b;
}
uint64_t hia_std_entropy_fixture_count(void){return fx_count;}
uint64_t hia_std_entropy_fixture_used(void){return fx_used;}
uint64_t hia_std_entropy_fixture_error(void){return fx_bad;}
uint64_t hia_std_entropy_fixture_fd(void){return fx_fd<0?0:(uint64_t)fx_fd+1;}
uint64_t hia_std_entropy_fixture_event(uint64_t i,void *out,uint64_t n) {
    if(i>=fx_count || !out || n!=sizeof(struct fx_event))return 1;
    fx_copy(out,&fx_events[i],n);return 0;
}
int64_t hia_std_entropy_fixture_close_stdin(void){return fx_raw(3,0,0,0,0,0,0);}
