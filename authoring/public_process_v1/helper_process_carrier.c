/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "helper_process_carrier.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define INVALID UINT32_C(0xffffffff)
#define SHORT UINT32_C(0xfffffffe)
#define RESOURCE UINT32_C(0xfffffffc)
#define FAULT UINT32_C(0xfffffff9)
#define WAIT UINT32_C(0xffffffdf)
#define GROW UINT64_C(0xffffffd0)
#define WORK_BYTES 12288
#define ACK_AT 1024

enum { E_CLOCK=1,E_DUPFD,E_REGISTER,E_THREAD,E_CANCEL,E_FCNTL,E_MEMFD,E_WRITE,E_MODE,
    E_LSEEK,E_PID,E_PIPE,E_NULL,E_SOCKETPAIR,E_FORK,E_CLOSE,E_DUP2,E_SETPGID,E_SIGPIPE,
    E_PDEATH,E_EXEC,E_SEND,E_EXIT,E_RECV,E_WAITPID,E_WAITID,E_KILL,E_POLL,E_READ,
    E_RESERVE,E_APPEND,E_SLEEP,E_POST,E_DISCARD,E_UNREGISTER,E_REGFREEZE,E_REGSNAPSHOT,E_FORMAT,E_ABORT };
struct stream { unsigned char *bytes;size_t size,capacity; };
struct hia_helper_registry {
    struct hia_helper_images images;
    pthread_mutex_t mutex;
    unsigned char *work;
    size_t capacity;
    struct hia_helper_request *owners;
    atomic_uint references;
    atomic_int fault;
#ifdef HIA_HELPER_OBSERVED
    hia_helper_observer observer;
    void *observer_context;
#endif
};
struct hia_helper_request {
    struct hia_helper_registry *registry;
    struct hia_helper_images images;
    struct hia_helper_request *next;
    unsigned char *input;
    size_t input_bytes;
    unsigned char work[WORK_BYTES],answer[128],reply[1024];
    struct stream streams[2];
    size_t reply_bytes;
    uint64_t identity;
    pthread_mutex_t mutex;
    atomic_uint references;
    atomic_int cancelled,fault;
    int registered,registry_reference,thread_started,reply_ready,child_side,shutdown;
#ifdef HIA_HELPER_OBSERVED
    hia_helper_observer observer;
    void *observer_context;
#endif
};

static uint64_t word(const void *p,size_t at){uint64_t n;memcpy(&n,(const unsigned char *)p+at,8);return n;}
static void put(void *p,size_t at,uint64_t n){memcpy((unsigned char *)p+at,&n,8);}
static int span(uint64_t at,uint64_t size,uint64_t limit){return at<=limit&&size<=limit-at;}
static void registry_release(struct hia_helper_registry *p){
    if(atomic_fetch_sub_explicit(&p->references,1,memory_order_acq_rel)!=1)return;
    pthread_mutex_destroy(&p->mutex);free(p->work);free(p);
}
static void request_release(struct hia_helper_request *p){
    if(atomic_fetch_sub_explicit(&p->references,1,memory_order_acq_rel)!=1)return;
    pthread_mutex_destroy(&p->mutex);
    free(p->streams[0].bytes);free(p->streams[1].bytes);free(p->input);
    if(p->registry_reference)registry_release(p->registry);
    free(p);
}
/* Called only with the actual registry mutex held. Growth and all semantic
 * answers come from the retained HIA registry image. */
static uint32_t registry_call(struct hia_helper_registry *p,uint64_t operation,
    uint64_t identity,uint64_t uncertain,unsigned char out[64]){
    unsigned char in[40]={0};memcpy(in,"PHGRQ001",8);
    put(in,8,operation);put(in,16,identity);put(in,24,uncertain);
    for(;;){
        uint64_t code=p->images.registry(in,sizeof in,out,64,p->work,p->capacity);
        if(code==64){
            if(memcmp(out,"PHGRR001",8)||word(out,56))return FAULT;
            return 0;
        }
        if(code!=GROW||memcmp(out,"PHGRG001",8))return FAULT;
        uint64_t size=word(out,8);
        if(size<=p->capacity||size>SIZE_MAX)return FAULT;
        unsigned char *next=realloc(p->work,(size_t)size);
        if(!next)return RESOURCE;
        memset(next+p->capacity,0,(size_t)size-p->capacity);p->work=next;p->capacity=(size_t)size;
    }
}
static uint32_t registry_freeze_locked(struct hia_helper_registry *p){
    unsigned char out[64];uint32_t code=registry_call(p,2,0,0,out);
    if(code||word(out,8))return code?code:FAULT;
    for(struct hia_helper_request *q=p->owners;q;q=q->next)
        atomic_store_explicit(&q->cancelled,1,memory_order_release);
    return 0;
}
static void acknowledge(struct hia_helper_request *p,uint64_t kind,uint64_t sequence,
    uint64_t error,uint64_t a,uint64_t b,uint64_t c){
    unsigned char *ack=p->work+ACK_AT;memset(ack,0,64);memcpy(ack,"PHPAK001",8);
    put(ack,8,sequence);put(ack,16,kind);put(ack,24,error);
    put(ack,32,a);put(ack,40,b);put(ack,48,c);
}
static int descriptor(uint64_t fd){return fd<=INT_MAX?(int)fd:-1;}
static uint32_t post(struct hia_helper_request *p,uint64_t at,uint64_t count){
    if(count<64||count>sizeof p->reply||!span(at,count,WORK_BYTES))return FAULT;
    const unsigned char *raw=p->work+at;
    if(memcmp(raw,"PHPRS001",8)||word(raw,48)!=count-64||word(raw,56)>1)return FAULT;
    if(word(raw,8)==0){
        if(word(raw,32)!=p->streams[0].size||word(raw,40)!=p->streams[1].size)return FAULT;
    }else if(word(raw,32)||word(raw,40))return FAULT;
    pthread_mutex_lock(&p->mutex);
    if(p->reply_ready){pthread_mutex_unlock(&p->mutex);return FAULT;}
    memcpy(p->reply,raw,(size_t)count);p->reply_bytes=(size_t)count;p->reply_ready=1;
    pthread_mutex_unlock(&p->mutex);return 0;
}

static int mechanical(struct hia_helper_request *p){
    uint64_t kind=word(p->answer,8),seq=word(p->answer,16),a[6];
    for(size_t i=0;i<6;i++)a[i]=word(p->answer,24+8*i);
    for(size_t i=72;i<128;i+=8)if(word(p->answer,i))return -1;
    uint64_t error=0,v0=0,v1=0,v2=0;
    long value=0;
#ifdef HIA_HELPER_OBSERVED
    if(p->observer&&!p->child_side){
        struct hia_helper_effect event={.kind=kind,.sequence=seq,.work=p->work,.work_bytes=WORK_BYTES};
        memcpy(event.arg,a,sizeof a);
        int handled=p->observer(p->observer_context,&event);
        if(handled<0)return -1;
        if(handled){acknowledge(p,kind,seq,event.error,event.value[0],event.value[1],event.value[2]);return 0;}
    }
#endif
    switch(kind){
    case E_CLOCK:{
        struct timespec t;value=clock_gettime(CLOCK_MONOTONIC,&t);
        if(value<0)error=errno;else{v0=(uint64_t)t.tv_sec;v1=(uint64_t)t.tv_nsec;}break;
    }
    case E_DUPFD:
        value=fcntl(descriptor(a[0]),F_DUPFD_CLOEXEC,descriptor(a[1]));
        if(value<0)error=errno;else v0=(uint64_t)value;break;
    case E_REGISTER:{
        struct hia_helper_registry *r=p->registry;unsigned char out[64];
        pthread_mutex_lock(&r->mutex);uint32_t code=registry_call(r,0,0,0,out);
        if(code){error=code==RESOURCE?ENOMEM:EINVAL;}
        else{
            v0=word(out,16);v1=word(out,8);
            if(v1==0){
                p->identity=v0;p->registered=1;p->next=r->owners;r->owners=p;
                atomic_fetch_add_explicit(&r->references,1,memory_order_relaxed);
                p->registry_reference=1;
            }
        }
        pthread_mutex_unlock(&r->mutex);break;
    }
    case E_THREAD:return 1;
    case E_CANCEL:v0=(uint64_t)atomic_load_explicit(&p->cancelled,memory_order_acquire);break;
    case E_FCNTL:
        value=fcntl(descriptor(a[0]),(int)a[1],(unsigned long)a[2]);
        if(value<0)error=errno;else v0=(uint64_t)value;break;
    case E_MEMFD:
        value=memfd_create("hia-helper-frame",MFD_CLOEXEC|MFD_ALLOW_SEALING);
        if(value<0)error=errno;else v0=(uint64_t)value;break;
    case E_WRITE:{
        const unsigned char *raw=a[1]==0?p->input:p->work;
        uint64_t capacity=a[1]==0?p->input_bytes:WORK_BYTES;
        if(a[1]>1||!span(a[2],a[3],capacity)||a[3]>SSIZE_MAX)return -1;
        value=write(descriptor(a[0]),raw+a[2],(size_t)a[3]);
        if(value<0)error=errno;else v0=(uint64_t)value;break;
    }
    case E_MODE:value=fchmod(descriptor(a[0]),(mode_t)a[1]);if(value<0)error=errno;break;
    case E_LSEEK:value=lseek(descriptor(a[0]),(off_t)a[1],(int)a[2]);if(value<0)error=errno;else v0=(uint64_t)value;break;
    case E_PID:v0=(uint64_t)(a[0]?getppid():getpid());break;
    case E_PIPE:{
        int fds[2];value=pipe2(fds,O_CLOEXEC);
        if(value<0)error=errno;else{v0=(uint64_t)fds[0];v1=(uint64_t)fds[1];}break;
    }
    case E_NULL:value=open("/dev/null",O_WRONLY|O_CLOEXEC);if(value<0)error=errno;else v0=(uint64_t)value;break;
    case E_SOCKETPAIR:{
        int fds[2];value=socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,fds);
        if(value<0)error=errno;else{v0=(uint64_t)fds[0];v1=(uint64_t)fds[1];}break;
    }
    case E_FORK:
        value=fork();if(value<0)error=errno;else{v0=(uint64_t)value;if(value==0)p->child_side=1;}break;
    case E_CLOSE:
        if(a[0]!=UINT64_MAX){value=close(descriptor(a[0]));if(value<0)error=errno;}break;
    case E_DUP2:value=dup2(descriptor(a[0]),descriptor(a[1]));if(value<0)error=errno;else v0=(uint64_t)value;break;
    case E_SETPGID:value=setpgid((pid_t)a[0],(pid_t)a[1]);if(value<0)error=errno;break;
    case E_SIGPIPE:if(signal(SIGPIPE,SIG_DFL)==SIG_ERR)error=errno;break;
    case E_PDEATH:value=prctl(PR_SET_PDEATHSIG,(unsigned long)a[0],0UL,0UL,0UL);if(value<0)error=errno;break;
    case E_EXEC:{
        if(!span(a[1],64,WORK_BYTES)||!memchr(p->work+a[1],0,64)||a[0]>1)return -1;
        char *path=(char *)p->work+a[1];char *env[]={NULL};
        char *direct[]={path,NULL};char *shell[]={"/bin/sh",path,NULL};
        execve(a[0]?"/bin/sh":path,a[0]?shell:direct,env);error=errno;break;
    }
    case E_SEND:
        if(!span(a[1],a[2],WORK_BYTES)||a[2]>SSIZE_MAX)return -1;
        value=write(descriptor(a[0]),p->work+a[1],(size_t)a[2]);
        if(value<0)error=errno;else v0=(uint64_t)value;break;
    case E_EXIT:_exit((int)a[0]);
    case E_RECV:
        if(!span(a[1],a[2],WORK_BYTES)||a[2]>SSIZE_MAX)return -1;
        value=recv(descriptor(a[0]),p->work+a[1],(size_t)a[2],0);
        if(value<0)error=errno;else v0=(uint64_t)value;break;
    case E_WAITPID:{
        int status=0;value=waitpid((pid_t)a[0],&status,(int)a[1]);
        if(value<0)error=errno;else{v0=(uint64_t)value;v1=(uint64_t)(uint32_t)status;}break;
    }
    case E_WAITID:{
        siginfo_t info;memset(&info,0,sizeof info);
        value=waitid(P_PID,(id_t)a[0],&info,WEXITED|WNOHANG|WNOWAIT);
        if(value<0)error=errno;else v0=(uint64_t)info.si_pid;break;
    }
    case E_KILL:value=kill(-(pid_t)a[0],(int)a[1]);if(value<0)error=errno;break;
    case E_POLL:{
        struct pollfd fds[2]={{.fd=descriptor(a[0]),.events=POLLIN},{.fd=descriptor(a[1]),.events=POLLIN}};
        if(a[2]>INT_MAX)return -1;
        value=poll(fds,2,(int)a[2]);
        if(value<0)error=errno;else{v0=(uint64_t)value;v1=(uint64_t)(uint16_t)fds[0].revents;v2=(uint64_t)(uint16_t)fds[1].revents;}break;
    }
    case E_READ:
        if(!span(a[1],a[2],WORK_BYTES)||a[2]>SSIZE_MAX)return -1;
        value=read(descriptor(a[0]),p->work+a[1],(size_t)a[2]);
        if(value<0)error=errno;else v0=(uint64_t)value;break;
    case E_RESERVE:{
        if(a[0]>1||a[1]>SIZE_MAX)return -1;
        struct stream *s=&p->streams[a[0]];
        if(a[1]>s->capacity){
            unsigned char *next=realloc(s->bytes,(size_t)a[1]);
            if(!next)error=ENOMEM;else{s->bytes=next;s->capacity=(size_t)a[1];}
        }break;
    }
    case E_APPEND:{
        if(a[0]>1||!span(a[1],a[2],WORK_BYTES))return -1;
        struct stream *s=&p->streams[a[0]];
        if(a[2]>s->capacity-s->size)return -1;
        memcpy(s->bytes+s->size,p->work+a[1],(size_t)a[2]);s->size+=(size_t)a[2];break;
    }
    case E_SLEEP:{
        struct timespec t={(time_t)a[0],(long)a[1]},remaining={0};value=nanosleep(&t,&remaining);
        if(value<0){error=errno;v0=(uint64_t)remaining.tv_sec;v1=(uint64_t)remaining.tv_nsec;}break;
    }
    case E_POST:if(post(p,a[0],a[1]))return -1;break;
    case E_DISCARD:
        for(size_t i=0;i<2;i++){free(p->streams[i].bytes);p->streams[i]=(struct stream){0};}break;
    case E_UNREGISTER:{
        struct hia_helper_registry *r=p->registry;unsigned char out[64];
        pthread_mutex_lock(&r->mutex);
        uint32_t code=registry_call(r,1,a[0],a[1],out);
        if(code||word(out,8)||word(out,16)!=p->identity||!p->registered){pthread_mutex_unlock(&r->mutex);return -1;}
        struct hia_helper_request **where=&r->owners;
        while(*where&&*where!=p)where=&(*where)->next;
        if(!*where){pthread_mutex_unlock(&r->mutex);return -1;}
        *where=p->next;p->registered=0;p->next=NULL;
        pthread_mutex_unlock(&r->mutex);
        break;
    }
    case E_REGFREEZE:{
        pthread_mutex_lock(&p->registry->mutex);uint32_t code=registry_freeze_locked(p->registry);
        pthread_mutex_unlock(&p->registry->mutex);if(code)return -1;break;
    }
    case E_REGSNAPSHOT:{
        unsigned char out[64];pthread_mutex_lock(&p->registry->mutex);
        uint32_t code=registry_call(p->registry,3,0,0,out);pthread_mutex_unlock(&p->registry->mutex);
        if(code||word(out,8))return -1;
        v0=word(out,32);v1=word(out,40);v2=word(out,24);break;
    }
    case E_FORMAT:{
        if(!span(a[0],a[1],WORK_BYTES)||!span(a[2],a[3],WORK_BYTES))return -1;
        unsigned char scratch[1024]={0};
        v0=p->images.diagnostic(p->work+a[0],a[1],p->work+a[2],a[3],scratch,sizeof scratch);
        break;
    }
    case E_ABORT:
        if(!p->child_side)return -1;
        abort();
    default:return -1;
    }
    acknowledge(p,kind,seq,error,v0,v1,v2);return 0;
}

/* A broken admitted ABI never converts live original-child ownership into
 * successful cleanup. The actual independent thread and its registry entry
 * remain retained, and shutdown reports incomplete custody. */
static void retain_fault(struct hia_helper_request *p){
    if(p->child_side)_exit(101);
    atomic_store_explicit(&p->fault,1,memory_order_release);
    atomic_store_explicit(&p->registry->fault,1,memory_order_release);
    if(!p->registered)return;
    struct timespec tick={0,20000000};
    for(;;)nanosleep(&tick,NULL);
}
static int drive(struct hia_helper_request *p){
    for(;;){
        hia_helper_image image=p->shutdown?p->images.shutdown:p->images.owner;
        uint64_t code=image(p->input,p->input_bytes,p->answer,sizeof p->answer,p->work,sizeof p->work);
        if(code==64&&!memcmp(p->answer,"PHPDN001",8))return 0;
        if(code!=128||memcmp(p->answer,"PHPEF001",8)){retain_fault(p);return -1;}
        int next=mechanical(p);
        if(next<0){retain_fault(p);return -1;}
        if(next>0)return next;
    }
}
static void *worker(void *opaque){
    struct hia_helper_request *p=opaque;
    (void)pthread_setname_np(pthread_self(),"hia-native-help");
    if(drive(p)!=0)retain_fault(p);
    request_release(p);return NULL;
}

struct hia_helper_registry *runtime_helper_registry_new(const struct hia_helper_images *images){
    if(!images||!images->owner||!images->registry||!images->shutdown||!images->diagnostic)return NULL;
    struct hia_helper_registry *p=calloc(1,sizeof *p);if(!p)return NULL;
    p->capacity=128;p->work=calloc(1,p->capacity);
    if(!p->work){free(p);return NULL;}
    if(pthread_mutex_init(&p->mutex,NULL)){free(p->work);free(p);return NULL;}
    p->images=*images;atomic_init(&p->references,1);atomic_init(&p->fault,0);
    unsigned char out[64];uint32_t code=registry_call(p,3,0,0,out);
    if(code||word(out,8)){registry_release(p);return NULL;}
    return p;
}
uint32_t runtime_helper_snapshot(struct hia_helper_registry *p,struct hia_helper_snapshot *out){
    if(!p||!out)return INVALID;
    unsigned char answer[64];
    pthread_mutex_lock(&p->mutex);uint32_t code=registry_call(p,3,0,0,answer);pthread_mutex_unlock(&p->mutex);
    if(code||word(answer,8))return code?code:FAULT;
    *out=(struct hia_helper_snapshot){word(answer,24),word(answer,32),word(answer,40),word(answer,48)};
    return 0;
}
uint32_t runtime_helper_registry_free(struct hia_helper_registry *p){
    if(!p)return INVALID;
    struct hia_helper_snapshot snapshot;
    uint32_t code=runtime_helper_snapshot(p,&snapshot);if(code)return code;
    if(snapshot.active)return WAIT;
    registry_release(p);return 0;
}
uint32_t runtime_helper_freeze(struct hia_helper_registry *p){
    if(!p)return INVALID;
    pthread_mutex_lock(&p->mutex);
    uint32_t code=registry_freeze_locked(p);pthread_mutex_unlock(&p->mutex);return code;
}
static struct hia_helper_request *request_new(struct hia_helper_registry *r,size_t bytes){
    struct hia_helper_request *p=calloc(1,sizeof *p);if(!p)return NULL;
    p->input=calloc(1,bytes);if(!p->input){free(p);return NULL;}
    if(pthread_mutex_init(&p->mutex,NULL)){free(p->input);free(p);return NULL;}
    p->input_bytes=bytes;p->registry=r;p->images=r->images;
    atomic_init(&p->references,1);atomic_init(&p->cancelled,0);atomic_init(&p->fault,0);
#ifdef HIA_HELPER_OBSERVED
    pthread_mutex_lock(&r->mutex);p->observer=r->observer;p->observer_context=r->observer_context;pthread_mutex_unlock(&r->mutex);
#endif
    return p;
}
uint32_t runtime_helper_start(struct hia_helper_registry *r,int image,const void *frame,uint64_t bytes,
    const struct hia_helper_limits *limits,struct hia_helper_request **request,struct hia_helper_view *view){
    if(!r||!limits||!request||!view||image<0||(!frame&&bytes)||bytes>SIZE_MAX-96)return INVALID;
    *request=NULL;memset(view,0,sizeof *view);
    struct hia_helper_request *p=request_new(r,(size_t)bytes+96);if(!p)return RESOURCE;
    memcpy(p->input,"PHPRQ001",8);put(p->input,8,(uint64_t)image);put(p->input,16,bytes);
    put(p->input,24,limits->stdout_limit);put(p->input,32,limits->stderr_present);put(p->input,40,limits->stderr_limit);
    put(p->input,48,limits->timeout_seconds);put(p->input,56,limits->timeout_nanos);
    if(bytes)memcpy(p->input+96,frame,(size_t)bytes);
    int next=drive(p);
    if(next==1){
        uint64_t sequence=word(p->answer,16);acknowledge(p,E_THREAD,sequence,0,0,0,0);
        pthread_attr_t attr;int initialized=0,error=pthread_attr_init(&attr);
        if(!error){initialized=1;error=pthread_attr_setdetachstate(&attr,PTHREAD_CREATE_DETACHED);}
        pthread_t thread;atomic_fetch_add_explicit(&p->references,1,memory_order_relaxed);
        if(!error){p->thread_started=1;error=pthread_create(&thread,&attr,worker,p);}
        if(initialized)pthread_attr_destroy(&attr);
        if(error){
            p->thread_started=0;request_release(p);acknowledge(p,E_THREAD,sequence,(uint64_t)error,0,0,0);
            next=drive(p);
        }else{*request=p;return 0;}
    }
    if(next!=0){request_release(p);return FAULT;}
    *request=p;return runtime_helper_poll(p,view);
}
uint32_t runtime_helper_poll(struct hia_helper_request *p,struct hia_helper_view *view){
    if(!p||!view)return INVALID;
    memset(view,0,sizeof *view);
    if(atomic_load_explicit(&p->fault,memory_order_acquire))return FAULT;
    pthread_mutex_lock(&p->mutex);
    uint32_t code=WAIT;
    if(p->reply_ready){
        uint64_t stdout_size=word(p->reply,32),stderr_size=word(p->reply,40);
        *view=(struct hia_helper_view){p->reply,p->reply_bytes,p->streams[0].bytes,stdout_size,p->streams[1].bytes,stderr_size};code=64;
    }
    pthread_mutex_unlock(&p->mutex);return code;
}
uint32_t runtime_helper_result(struct hia_helper_request *p,void *out,uint64_t capacity,uint64_t *used){
    if(!p||(!out&&capacity)||!used)return INVALID;
    *used=0;
    struct hia_helper_view view;uint32_t code=runtime_helper_poll(p,&view);if(code!=64)return code;
    uint64_t total=view.header_bytes+view.stdout_size+view.stderr_size;
    if(capacity<total)return SHORT;
    unsigned char *target=out;memcpy(target,view.header,(size_t)view.header_bytes);
    if(view.stdout_size)memcpy(target+view.header_bytes,view.stdout_bytes,(size_t)view.stdout_size);
    if(view.stderr_size)memcpy(target+view.header_bytes+view.stdout_size,view.stderr_bytes,(size_t)view.stderr_size);
    *used=total;return 64;
}
uint32_t runtime_helper_cancel(struct hia_helper_request *p){
    if(!p)return INVALID;
    atomic_store_explicit(&p->cancelled,1,memory_order_release);return 0;
}
uint32_t runtime_helper_drop(struct hia_helper_request *p){
    if(!p)return INVALID;
    runtime_helper_cancel(p);request_release(p);return 0;
}
uint32_t runtime_helper_shutdown(struct hia_helper_registry *r,void *out,uint64_t capacity,uint64_t *used){
    if(!r||(!out&&capacity)||!used)return INVALID;
    *used=0;
    /* Reserve the diagnostic boundary before the real freeze operation. */
    if(capacity<1024)return SHORT;
    struct hia_helper_request *p=request_new(r,64);if(!p)return RESOURCE;
    p->shutdown=1;memcpy(p->input,"PHSDQ001",8);
    int next=drive(p);uint32_t code=next==0?runtime_helper_result(p,out,capacity,used):FAULT;
    request_release(p);return code;
}
#ifdef HIA_HELPER_OBSERVED
uint32_t runtime_helper_observe(struct hia_helper_registry *p,hia_helper_observer observer,void *context){
    if(!p)return INVALID;
    pthread_mutex_lock(&p->mutex);
    if(p->owners){pthread_mutex_unlock(&p->mutex);return WAIT;}
    p->observer=observer;p->observer_context=context;pthread_mutex_unlock(&p->mutex);return 0;
}
#endif
