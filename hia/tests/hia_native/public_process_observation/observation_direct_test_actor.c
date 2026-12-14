/* Test-only original actor ABI transcript. This never executes ssh/fork. */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "observation_direct_native_bridge.h"

extern const unsigned char observation_test_actor_table[];
extern int64_t observation_test_start_abi(void *,void *,const void *,uint64_t,uint64_t,uint64_t);
extern int64_t runtime_read_hub_shutdown(void *);
uint64_t observation_test_alignment;
static uint64_t ctx[512], hub[512], actor[16], result[12];
static unsigned char frame[512], command_copy[512], input_copy[512];
static uint64_t options[8], command_bytes,input_bytes;
static int submitted,captured,released,shutdowns,joins,failed;
static int64_t submit_error,capture_result,release_result,join_result;
static uint64_t handle=UINT64_C(0x1234567812345678);
static uint64_t cases;

#define REQUIRE(x) do { if(!(x)){fprintf(stderr,"%s:%d: %s\n",__FILE__,__LINE__,#x);exit(2);} }while(0)
static uint64_t magic(const char *s){uint64_t value;memcpy(&value,s,8);return value;}
static void put(unsigned char *p,size_t at,uint64_t value){memcpy(p+at,&value,8);}
static uint64_t get(const unsigned char *p,size_t at){uint64_t v;memcpy(&v,p+at,8);return v;}
static void passed(const char *name){++cases;printf("{\"case\":\"%s\",\"status\":\"PASS\"}\n",name);}

/* Same guard-map storage interface used by the untouched old capture copier. */
void *view_allocate(uint64_t n){
    void *p=mmap(NULL,(size_t)n+4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(p==MAP_FAILED)return (void *)(intptr_t)-errno;
    REQUIRE(mprotect((unsigned char *)p+n,4096,PROT_NONE)==0);return p;
}
void *view_resize(void *old,uint64_t old_size,uint64_t size){
    void *p=view_allocate(size);if((intptr_t)p<0)return p;
    memcpy(p,old,(size_t)old_size);REQUIRE(munmap(old,(size_t)old_size+4096)==0);return p;
}
void *observation_test_start(void *a,void *b){(void)a;(void)b;return actor;}
int64_t observation_test_submit(void *owner,const void *command,uint64_t cn,const void *input,uint64_t in,const void *op){
    REQUIRE(owner==actor);REQUIRE(cn<=sizeof command_copy && in<=sizeof input_copy);
    ++submitted;command_bytes=cn;input_bytes=in;memcpy(command_copy,command,(size_t)cn);
    memcpy(input_copy,input,(size_t)in);memcpy(options,op,sizeof options);
    return submit_error?submit_error:(int64_t)handle;
}
int64_t observation_test_capture(uint64_t value,void *out){
    REQUIRE(value==handle);++captured;if(capture_result)return capture_result;
    memcpy(out,result,sizeof result);return 0;
}
int64_t observation_test_release(uint64_t value){REQUIRE(value==handle);++released;return release_result;}
int64_t observation_test_shutdown(void *value){REQUIRE(value==actor);++shutdowns;return 1;}
int64_t observation_test_join(void *value){REQUIRE(value==actor);++joins;return join_result;}

static uint64_t fixture(void){
    memset(ctx,0,sizeof ctx);memset(hub,0,sizeof hub);memset(frame,0,sizeof frame);
    memset(result,0,sizeof result);memset(options,0,sizeof options);
    submitted=captured=released=shutdowns=joins=0;
    submit_error=capture_result=release_result=join_result=0;
    hub[0]=magic("HRSHHUB1");hub[1]=(uintptr_t)observation_test_actor_table;hub[3]=(uintptr_t)actor;
    put(frame,0,magic("PJODCR01"));put(frame,16,80);put(frame,24,7);
    put(frame,64,magic("HSDCMD01"));put(frame,64+40,80);
    memcpy(frame+128,"command-bytes---",16);memcpy(frame+144,"input\0!",7);
    result[0]=magic("HSSRES01");result[1]=96;
    return 151;
}
static int64_t start(uint64_t n){return observation_test_start_abi(ctx,hub,frame,n,UINT64_C(0xfedcba9876543210),UINT64_C(0x123456789abcdef0));}
static void unchanged_reject(const char *label,uint64_t n){
    uint64_t before[512];memcpy(before,ctx,sizeof before);
    REQUIRE(start(n)==-22);REQUIRE(!submitted);REQUIRE(!memcmp(before,ctx,sizeof ctx));passed(label);
}
static void finished_reset(void){
    REQUIRE(runtime_observation_direct_reset_native(ctx)==0);
    for(size_t i=0;i<512;i++)REQUIRE(ctx[i]==0);
}

int main(void){
    uint64_t n=fixture();REQUIRE(start(n)==0);REQUIRE(submitted==1 && observation_test_alignment==8);
    REQUIRE(ctx[0]==magic("HRSSHST1") && ctx[1]==1 && ctx[2]==(uintptr_t)hub && ctx[3]==handle);
    REQUIRE(ctx[4]==UINT64_C(0xfedcba9876543210) && ctx[5]==UINT64_C(0x123456789abcdef0));
    REQUIRE(options[0]==ctx[4] && options[1]==ctx[5]);for(size_t i=2;i<8;i++)REQUIRE(!options[i]);
    REQUIRE(command_bytes==80 && input_bytes==7 && !memcmp(command_copy,frame+64,80) && !memcmp(input_copy,frame+144,7));
    passed("same-hub-complete-command-input-original-u128-deadline-and-sysv");
    capture_result=1;REQUIRE(runtime_observation_direct_poll_native(ctx)==1);REQUIRE(captured==1 && !released && ctx[3]==handle);
    passed("original-caller-future-pending");
    static unsigned char out[]={0,'a',255},err[]={128,'e'};
    capture_result=0;result[5]=256;result[6]=(uintptr_t)out;result[7]=sizeof out;
    result[8]=(uintptr_t)err;result[9]=sizeof err;result[10]=UINT64_C(0xabcdef0123456789);
    REQUIRE(runtime_observation_direct_poll_native(ctx)==0);REQUIRE(captured==2 && released==1 && ctx[1]==2 && !ctx[3]);
    unsigned char *capture=(void *)(uintptr_t)ctx[28];REQUIRE(ctx[56]==133 && ctx[29]>=133);
    REQUIRE(get(capture,0)==magic("HRSCAP01") && get(capture,32)==256 && get(capture,40)==3 && get(capture,48)==2);
    REQUIRE(get(capture,56)==result[10] && !memcmp(capture+128,out,3) && !memcmp(capture+131,err,2));
    for(size_t i=64;i<128;i++)REQUIRE(!capture[i]);passed("unchanged-original-owned-capture-and-release");
    out[0]=9;err[0]=9;REQUIRE(capture[128]==0 && capture[131]==128);
    REQUIRE(runtime_observation_direct_poll_native(ctx)==0 && captured==2 && released==1);
    passed("stable-owned-loan-cached-poll");finished_reset();passed("original-reset-unmaps-and-clears");
    n=fixture();REQUIRE(start(n)==0);REQUIRE(runtime_observation_direct_drop_native(ctx)==0);
    REQUIRE(released==1 && !ctx[3] && ctx[1]==3);REQUIRE(runtime_observation_direct_poll_native(ctx)==-22);
    finished_reset();REQUIRE(released==1);passed("drop-one-caller-no-replacement");
    n=fixture();REQUIRE(start(n)==0);release_result=-5;REQUIRE(runtime_observation_direct_drop_native(ctx)==-5);
    REQUIRE(ctx[3]==handle && ctx[1]==1);release_result=0;REQUIRE(runtime_observation_direct_drop_native(ctx)==0);
    REQUIRE(released==2 && !ctx[3]);finished_reset();passed("original-release-error-retains-caller");
    n=fixture();REQUIRE(start(n)==0);capture_result=-71;REQUIRE(runtime_observation_direct_poll_native(ctx)==-71);
    REQUIRE(ctx[1]==1 && ctx[3]==handle && !released);finished_reset();REQUIRE(released==1);
    passed("original-poll-error-retains-caller-until-reset");
    n=fixture();REQUIRE(start(n)==0);REQUIRE(start(n)==-22 && submitted==1);finished_reset();passed("busy-request-not-replaced");
    n=fixture();submit_error=-12;REQUIRE(start(n)==-12 && submitted==1 && !ctx[3]);finished_reset();passed("full-native-submit-failure");
    n=fixture();handle=0;REQUIRE(start(n)==-71 && submitted==1 && !ctx[3]);finished_reset();handle=UINT64_C(0x1234567812345678);passed("null-handle-protocol-failure");
    n=fixture();put(frame,8,1);put(frame,16,0);put(frame,24,0);put(frame,32,205);
    REQUIRE(start(64)==0 && !submitted && ctx[55]==1 && ctx[32]==1 && ctx[33]==205 && ctx[34]==0);
    REQUIRE(runtime_observation_direct_poll_native(ctx)==0 && !captured && !released);
    capture=(void *)(uintptr_t)ctx[28];REQUIRE(ctx[56]==128 && get(capture,8)==1 && get(capture,16)==205 && !get(capture,24));
    finished_reset();passed("defensive-nul-domain-no-os-errno-not-queue-order-proof");
    fixture();hub[8]=0;REQUIRE(runtime_read_hub_shutdown(hub)==1 && shutdowns==1 && !joins);
    join_result=1;REQUIRE(runtime_read_hub_shutdown(hub)==1 && shutdowns==1 && joins==1);
    join_result=0;REQUIRE(runtime_read_hub_shutdown(hub)==0 && shutdowns==1 && joins==2);passed("same-process-original-persistent-shutdown-join");
    for(size_t offset=0;offset<4096;offset+=4088){n=fixture();((unsigned char *)ctx)[offset]=1;unchanged_reject(offset?"dirty-last-word":"dirty-first-word",n);}
    n=fixture();unchanged_reject("short-header",63);
    n=fixture();put(frame,0,0);unchanged_reject("wrong-magic",n);
    n=fixture();put(frame,8,UINT64_C(0x100000000));unchanged_reject("full-status-high-word",n);
    n=fixture();put(frame,8,2);unchanged_reject("bad-status",n);
    for(size_t offset=48;offset<=56;offset+=8){n=fixture();put(frame,offset,1);unchanged_reject(offset==48?"reserved48":"reserved56",n);}
    n=fixture();put(frame,16,63);unchanged_reject("short-inner-command",n);
    n=fixture();put(frame,16,UINT64_MAX);unchanged_reject("command-overflow",n);
    n=fixture();put(frame,24,UINT64_MAX);unchanged_reject("input-overflow",n);
    n=fixture();put(frame,32,205);unchanged_reject("success-with-reason",n);
    n=fixture();put(frame,40,22);unchanged_reject("success-with-errno",n);
    n=fixture();put(frame,64,0);unchanged_reject("inner-magic",n);
    n=fixture();put(frame,104,81);unchanged_reject("inner-extent",n);
    n=fixture();unchanged_reject("trailing-byte",n+1);
    n=fixture();unchanged_reject("missing-byte",n-1);
    n=fixture();hub[0]=0;unchanged_reject("wrong-hub",n);
    n=fixture();hub[1]=0;unchanged_reject("missing-actor-map",n);
    n=fixture();hub[3]=0;unchanged_reject("missing-original-owner",n);
    n=fixture();put(frame,8,1);put(frame,16,0);put(frame,24,0);put(frame,32,205);put(frame,40,22);unchanged_reject("non-original-errno-on-nul",64);
    n=fixture();put(frame,8,1);put(frame,16,0);put(frame,24,0);put(frame,32,206);unchanged_reject("other-defensive-error-reason",64);
    n=fixture();put(frame,8,1);put(frame,16,0);put(frame,24,0);put(frame,32,205);unchanged_reject("defensive-error-trailing-body",n);
    n=fixture();REQUIRE(runtime_observation_direct_start_native(NULL,hub,frame,n,0,0)==-22);
    REQUIRE(runtime_observation_direct_start_native(ctx,NULL,frame,n,0,0)==-22);
    REQUIRE(runtime_observation_direct_start_native(ctx,hub,NULL,n,0,0)==-22);
    REQUIRE(runtime_observation_direct_start_native(ctx,hub,(void *)(uintptr_t)(UINT64_MAX-31),64,0,0)==-22);
    passed("null-capabilities-and-span-wrap");
    fixture();static unsigned char environment[]={3,0,0,0,0,0,0,0,'X','=',255,0};
    hub[12]=(uintptr_t)environment;hub[13]=sizeof environment;hub[14]=sizeof environment;hub[15]=1;
    const unsigned char *borrow=(void *)(uintptr_t)1;uint64_t extent=9,count=9;
    REQUIRE(runtime_observation_direct_environment_native(hub,&borrow,&extent,&count)==0);
    REQUIRE(borrow==environment && extent==sizeof environment && count==1 && borrow[10]==255);passed("original-environment-borrow-including-non-utf8");
    for(unsigned kind=0;kind<7;kind++){
        fixture();hub[12]=(uintptr_t)environment;hub[13]=12;hub[14]=12;hub[15]=1;
        if(kind==0)hub[0]=0;
        if(kind==1)hub[14]=13;
        if(kind==2)hub[15]=2;
        if(kind==3)hub[15]=UINT64_MAX;
        if(kind==4)hub[15]=UINT64_C(0x1fffffffffffffff),hub[13]=UINT64_MAX,hub[14]=UINT64_MAX;
        if(kind==5)hub[12]=0;
        if(kind==6)hub[12]=UINT64_MAX-5;
        borrow=(void *)(uintptr_t)1;extent=count=9;
        REQUIRE(runtime_observation_direct_environment_native(hub,&borrow,&extent,&count)==-22 && !borrow && !extent && !count);
        char name[80];snprintf(name,sizeof name,"environment-frame-rejection-%u",kind);passed(name);
    }
    fixture();borrow=(void *)(uintptr_t)1;extent=count=9;
    REQUIRE(runtime_observation_direct_environment_native(hub,&borrow,&extent,&count)==0 && !borrow && !extent && !count);passed("empty-environment-null-span");
    REQUIRE(runtime_observation_direct_environment_native(NULL,&borrow,&extent,&count)==-22 && !borrow && !extent && !count);
    REQUIRE(runtime_observation_direct_environment_native(hub,NULL,&extent,&count)==-22);
    REQUIRE(runtime_observation_direct_environment_native(hub,&borrow,NULL,&count)==-22);
    REQUIRE(runtime_observation_direct_environment_native(hub,&borrow,&extent,NULL)==-22);passed("environment-null-arguments");
    REQUIRE(!failed);fprintf(stderr,"cases=%" PRIu64 "\n",cases);return 0;
}
