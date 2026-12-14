/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Test-only factory/body endpoints. The production four request methods are
 * assembled byte-for-byte from their complete generated source. */
struct view { const unsigned char *p; uint64_t n, code; };
static uint64_t state[512], bundle[8], frame[16], foreign_engine;
static unsigned starts, polls, drops, frees, allocations;
static uint32_t start_code, poll_code, drop_code;
static int64_t free_code;
static struct view response;
static unsigned null_bundle, null_body;
static void *observed_engine, *observed_body;
static const void *observed_wire;
static uint64_t observed_bytes;
extern int64_t public_native_invoke(uint64_t,void *,void *,const void *,uint64_t);

void *runtime_observation_process_request_new(void *engine) {
    allocations++; observed_engine=engine;
    bundle[0]=null_body?0:UINT64_C(0x12345678);
    return null_bundle?0:bundle;
}
int64_t runtime_observation_process_request_free(void *p) {
    if(p!=bundle)return -99;
    frees++; return free_code;
}
uint32_t runtime_observation_body_start_native(void *p,const void *wire,uint64_t n) {
    observed_body=p;observed_wire=wire;observed_bytes=n;starts++;return start_code;
}
uint32_t runtime_observation_body_poll_native(void *p,struct view *v) {
    observed_body=p;polls++;*v=response;return poll_code;
}
uint32_t runtime_observation_body_drop_native(void *p) {
    observed_body=p;drops++;return drop_code;
}

static unsigned controls;
static int check(int value,const char *name) {
    if(!value){fprintf(stderr,"FAIL %u %s\n",controls,name);return 0;}
    controls++;return 1;
}
#define REQUIRE(x,n) do { if(!check((x),(n)))return 1; } while(0)
static void clear(void) {
    memset(state,0,sizeof state);memset(frame,0,sizeof frame);memset(bundle,0,sizeof bundle);
    starts=polls=drops=frees=allocations=0;start_code=drop_code=0;free_code=0;
    null_bundle=null_body=0;poll_code=32;response=(struct view){(unsigned char *)frame,32,32};
    frame[0]=UINT64_C(0x31303052574f4a50);
}
static int64_t invoke(unsigned action) {
    return public_native_invoke(action,state,&foreign_engine,"abc",3);
}
static int start(void) { return invoke(0)==0; }
static int clean(void) {
    for(unsigned i=0;i<512;i++)if(state[i])return 0;
    return 1;
}

int main(void) {
    clear();REQUIRE(start() && starts==1 && allocations==1 && state[1]==1,"single start");
    REQUIRE(observed_engine==&foreign_engine && observed_body==(void *)(uintptr_t)bundle[0] &&
        observed_bytes==3 && !memcmp(observed_wire,"abc",3),"exact private borrows and wire");
    REQUIRE(invoke(3)==-22 && !frees,"active reset rejected");
    response=(struct view){0,0,0};poll_code=UINT32_C(0xffffffdf);
    REQUIRE(invoke(1)==1 && state[1]==1 && polls==1 && starts==1,"real pending");
    REQUIRE(invoke(1)==1 && polls==2 && starts==1,"pending does not restart");
    response.n=1;REQUIRE(invoke(1)==-22 && state[1]==1,"pending extent rejected");
    response=(struct view){(unsigned char *)frame,0,0};REQUIRE(invoke(1)==-22,"pending pointer rejected");
    response=(struct view){0,0,1};REQUIRE(invoke(1)==-22,"pending code rejected");
    response=(struct view){(unsigned char *)frame,32,32};poll_code=32;
    REQUIRE(invoke(1)==0 && state[1]==2 && state[28]==(uintptr_t)frame && state[29]==32 && state[55]==32 && state[56]==32,"complete borrowed frame");
    unsigned old_polls=polls;REQUIRE(invoke(1)==0 && polls==old_polls,"ready does not repoll");
    free_code=1;REQUIRE(invoke(3)==1 && state[64]==(uintptr_t)bundle,"failed free keeps bundle");
    free_code=0;REQUIRE(invoke(3)==0 && clean() && frees==2,"successful reset clears full state");
    clear();null_bundle=1;REQUIRE(start() && !starts && state[55]==UINT64_C(0xfffffffc) && state[1]==2,"factory resource");
    REQUIRE(invoke(3)==0 && !frees && clean(),"resource reset without fake owner");
    clear();null_body=1;REQUIRE(start() && !starts && state[55]==UINT64_C(0xffffffff),"missing body");
    REQUIRE(invoke(3)==0 && frees==1 && clean(),"missing body still owns bundle");
    clear();start_code=UINT32_C(0xfffffffc);REQUIRE(start() && state[55]==start_code && state[1]==2,"body start error");
    clear();start_code=31;REQUIRE(start() && state[55]==UINT64_C(0xffffffff),"unexpected start return");
    clear();REQUIRE(start(),"drop setup");drop_code=1;
    REQUIRE(invoke(2)==-22 && state[1]==1 && !frees,"failed drop retains request");
    drop_code=0;REQUIRE(invoke(2)==0 && state[1]==3 && state[55]==UINT64_C(0xfffffff7) && !state[56] && !frees,"drop marks cancellation without free");
    REQUIRE(invoke(2)==-22 && drops==2,"second drop rejected");
    REQUIRE(invoke(3)==0 && clean(),"cancelled bundle cleanup");
    clear();REQUIRE(start(),"foreign setup");state[57]^=8;
    REQUIRE(invoke(1)==-22 && !polls && invoke(2)==-22 && !drops,"foreign engine cannot poll or drop");
    for(unsigned status=0;status<4;status++) {
        clear();REQUIRE(start(),"status setup");frame[1]=status;
        REQUIRE(invoke(1)==0 && state[55]==32,"empty status frame accepted");
        clear();REQUIRE(start(),"payload setup");frame[1]=status;frame[3]=1;response.n=33;
        int64_t code=invoke(1);
        REQUIRE(status==3?(code==-22 && state[1]==1 && !state[28] && !state[29]):
            (code==0 && state[1]==2 && state[29]==33),"only cancellation rejects payload");
    }
    for(unsigned control=0;control<12;control++) {
        clear();REQUIRE(start(),"invalid frame setup");
        switch(control) {
          case 0:response.p=0;break;
          case 1:response.n=31;break;
          case 2:response.p=(void *)(uintptr_t)(UINT64_MAX-15);response.n=32;break;
          case 3:frame[0]^=1;break;
          case 4:frame[1]=4;break;
          case 5:frame[1]=UINT64_C(0x100000000);break;
          case 6:frame[2]=1;break;
          case 7:frame[2]=UINT64_C(0x100000000);break;
          case 8:frame[3]=UINT64_MAX;break;
          case 9:frame[3]=1;break;
          case 10:response.code=UINT64_C(0x100000020);break;
          case 11:poll_code=31;response.code=31;break;
        }
        REQUIRE(invoke(1)==-22 && state[1]==1 && !state[28] && !state[29],"invalid frame has no published prefix");
    }
    clear();REQUIRE(start(),"error setup");poll_code=UINT32_C(0xfffffffc);response=(struct view){0,0,poll_code};
    REQUIRE(invoke(1)==0 && state[1]==2 && state[55]==poll_code && !state[56],"error without payload");
    clear();REQUIRE(start(),"error payload setup");poll_code=UINT32_C(0xfffffffc);response=(struct view){(unsigned char *)frame,0,poll_code};
    REQUIRE(invoke(1)==-22 && state[1]==1,"error pointer rejected");
    clear();REQUIRE(start(),"error extent setup");poll_code=UINT32_C(0xfffffffc);response=(struct view){0,1,poll_code};
    REQUIRE(invoke(1)==-22 && state[1]==1,"error extent rejected");
    printf("{\"status\":\"PASS\",\"controls\":%u,\"factory_and_body_are_test_stubs\":true,\"public_route_qualified\":false}\n",controls);
    return 0;
}
