/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Test-only route endpoints. These implement no SSH, status polling, pool,
 * system-jobctl or Python behavior. Real transport owners have separate gates. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "observation_execution_native_bridge.h"
#define INVALID UINT32_C(0xffffffff)
#define WAIT UINT32_C(0xffffffdf)
struct fixture {
    const void *input; uint64_t input_bytes;
    const void *output; uint64_t output_bytes;
    uint64_t code,waits,start_error,drop_error,reset_error,view_mode;
};
struct child {
    struct fixture f;
    uint64_t stats[8]; /* start,poll,drop,reset,state,waits,mismatch,reserved */
    unsigned char *input; uint64_t input_bytes;
};
static struct child children[8];
static uint64_t root_calls,root_mode,missing_mask;
static hia_preflight_image actual_execution;

static uint32_t child_start(void *p,const void *s,uint64_t n) {
    struct child *c=p;c->stats[0]++;
    if(c->stats[4])return INVALID;
    free(c->input);c->input=NULL;c->input_bytes=0;
    if(n) {c->input=malloc(n);if(!c->input)return UINT32_C(0xfffffffc);memcpy(c->input,s,n);c->input_bytes=n;}
    if(n!=c->f.input_bytes || (n && memcmp(s,c->f.input,n))) {c->stats[6]++;return INVALID;}
    if(c->f.start_error)return (uint32_t)c->f.start_error;
    c->stats[4]=1;c->stats[5]=c->f.waits;return 0;
}
static uint32_t child_poll(void *p,struct hia_preflight_view *v) {
    struct child *c=p;c->stats[1]++;memset(v,0,sizeof(*v));
    if(c->stats[4]!=1 && c->stats[4]!=2)return INVALID;
    if(c->stats[5]) {c->stats[5]--;if(c->f.view_mode==1)v->code=1;return WAIT;}
    c->stats[4]=2;v->bytes=c->f.output_bytes?c->f.output:NULL;
    v->count=c->f.output_bytes;v->code=c->f.code;
    if(c->f.view_mode==2)v->code+=(UINT64_C(1)<<32);
    return (uint32_t)c->f.code;
}
static uint32_t child_drop(void *p) {
    struct child *c=p;c->stats[2]++;
    if(c->f.drop_error)return (uint32_t)c->f.drop_error;
    if(c->stats[4]!=1 && c->stats[4]!=2)return INVALID;
    c->stats[4]=3;return 0;
}
static uint32_t child_reset(void *p) {
    struct child *c=p;c->stats[3]++;
    if(c->f.reset_error)return (uint32_t)c->f.reset_error;
    if(c->stats[4]==1)return INVALID;
    c->stats[4]=0;c->stats[5]=0;return 0;
}
static uint64_t execution_image(const void *s,uint64_t n,void *o,uint64_t on,void *w,uint64_t wn) {
    root_calls++;uint64_t result=actual_execution(s,n,o,on,w,wn);
    return root_mode==1?result+(UINT64_C(1)<<32):result;
}
static void bindings(struct hia_observation_execution_child_binding b[8]) {
    for(unsigned i=0;i<8;i++) {
        b[i]=(struct hia_observation_execution_child_binding){&children[i],child_start,child_poll,child_drop,child_reset};
        if(missing_mask&(UINT64_C(1)<<i))memset(&b[i],0,sizeof(b[i]));
    }
}
int execution_test_configure(const struct fixture *f,uint64_t mode,uint64_t missing) {
    for(unsigned i=0;i<8;i++)if(children[i].stats[4])return 1;
    for(unsigned i=0;i<8;i++) {free(children[i].input);memset(&children[i],0,sizeof(children[i]));children[i].f=f[i];}
    root_calls=0;root_mode=mode;missing_mask=missing;return 0;
}
void execution_test_pending(unsigned i,uint64_t n) {if(i<8)children[i].stats[5]=n;}
void execution_test_errors(unsigned i,uint64_t drop,uint64_t reset) {if(i<8) {children[i].f.drop_error=drop;children[i].f.reset_error=reset;}}
const uint64_t *execution_test_stats(unsigned i) {return i<8?children[i].stats:NULL;}
const void *execution_test_input(unsigned i,uint64_t *n) {if(i>=8) {*n=0;return NULL;}*n=children[i].input_bytes;return children[i].input;}
uint64_t execution_test_root_calls(void) {return root_calls;}
void execution_test_corrupt_pending(void *p,uint64_t offset,uint64_t value) {
    void *work;memcpy(&work,(unsigned char *)p+232+8,8);
    if(work && offset<=104 && !(offset&7))memcpy((unsigned char *)work+256+offset,&value,8);
}
void *execution_api_new(void *image) {
    struct hia_observation_execution_child_binding b[8];bindings(b);
    actual_execution=(hia_preflight_image)image;
    return runtime_observation_execution_new_native((void *)execution_image,b);
}
void *execution_test_bad_new(unsigned field) {
    struct hia_observation_execution_child_binding b[8];
    uint64_t old=missing_mask;missing_mask=0;bindings(b);missing_mask=old;
    void *image=(void *)execution_image;const struct hia_observation_execution_child_binding *p=b;
    if(field==0)image=NULL;
    else if(field==1)p=NULL;
    else if(field<42) {
        unsigned row=(field-2)/5,column=(field-2)%5;
        switch(column) {case 0:b[row].request=NULL;break;case 1:b[row].start=NULL;break;
            case 2:b[row].poll=NULL;break;case 3:b[row].drop=NULL;break;case 4:b[row].reset=NULL;break;}
    } else return (void *)1;
    return runtime_observation_execution_new_native(image,p);
}
uint32_t execution_api_start(void *p,const void *s,uint64_t n) {return runtime_observation_execution_start_native(p,s,n);}
uint32_t execution_api_poll(void *p,struct hia_preflight_view *v) {return runtime_observation_execution_poll_native(p,v);}
uint32_t execution_api_result(void *p,void *o,uint64_t n,uint64_t *u) {return runtime_observation_execution_result_native(p,o,n,u);}
uint32_t execution_api_trace(void *p,struct hia_preflight_trace *t) {return runtime_observation_execution_trace_native(p,t);}
uint32_t execution_api_drop(void *p) {return runtime_observation_execution_drop_native(p);}
uint32_t execution_api_reset(void *p) {return runtime_observation_execution_reset_native(p);}
uint32_t execution_api_free(void *p) {return runtime_observation_execution_free_native(p);}
