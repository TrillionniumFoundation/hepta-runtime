/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Explicit test-only child endpoints. They do not implement or claim an
 * installed configuration, SSH actor, retained audit or public route. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "observation_body_native_bridge.h"

#define INVALID UINT32_C(0xffffffff)
#define WAIT UINT32_C(0xffffffdf)
struct fixture {
    const void *input; uint64_t input_bytes;
    const void *output; uint64_t output_bytes;
    uint64_t code,waits,start_error,drop_error,reset_error,view_mode;
};
struct child {
    struct fixture f;
    uint64_t stats[8]; /* start,poll,drop,reset,state,waits,mismatch,kind */
    unsigned char *input; uint64_t input_bytes;
};
static struct child children[3];
static uint64_t pool_requested,root_calls,root_mode;
static hia_preflight_image actual_body;

static uint32_t child_start(struct child *c,const void *p,uint64_t n) {
    c->stats[0]++;
    if(c->stats[4])return INVALID;
    free(c->input);c->input=NULL;c->input_bytes=0;
    if(n) {c->input=malloc(n);if(!c->input)return UINT32_C(0xfffffffc);memcpy(c->input,p,n);c->input_bytes=n;}
    if(n!=c->f.input_bytes || (n && memcmp(p,c->f.input,n))) {c->stats[6]++;return INVALID;}
    if(c->f.start_error)return (uint32_t)c->f.start_error;
    c->stats[4]=1;c->stats[5]=c->f.waits;return 0;
}
static uint32_t child_poll(struct child *c,struct hia_preflight_view *v) {
    c->stats[1]++;memset(v,0,sizeof(*v));
    if(c->stats[4]!=1 && c->stats[4]!=2)return INVALID;
    if(c->stats[5]) {c->stats[5]--;if(c->f.view_mode==1)v->code=1;return WAIT;}
    c->stats[4]=2;v->bytes=c->f.output_bytes?c->f.output:NULL;
    v->count=c->f.output_bytes;v->code=c->f.code;
    if(c->f.view_mode==2)v->code+=(UINT64_C(1)<<32);
    return (uint32_t)c->f.code;
}
static uint32_t child_drop(struct child *c) {
    c->stats[2]++;if(c->f.drop_error)return (uint32_t)c->f.drop_error;
    if(c->stats[4]!=1 && c->stats[4]!=2)return INVALID;
    c->stats[4]=3;return 0;
}
static uint32_t child_reset(struct child *c) {
    c->stats[3]++;if(c->f.reset_error)return (uint32_t)c->f.reset_error;
    if(c->stats[4]==1)return INVALID;
    c->stats[4]=0;c->stats[5]=0;return 0;
}
uint32_t runtime_observation_preflight_start_native(struct hia_preflight_native_request *p,const void *s,uint64_t n) {return child_start((struct child *)p,s,n);}
uint32_t runtime_observation_preflight_poll_native(struct hia_preflight_native_request *p,struct hia_preflight_view *v) {return child_poll((struct child *)p,v);}
uint32_t runtime_observation_preflight_drop_native(struct hia_preflight_native_request *p) {return child_drop((struct child *)p);}
uint32_t runtime_observation_preflight_reset_native(struct hia_preflight_native_request *p) {return child_reset((struct child *)p);}
uint32_t runtime_observation_finish_start_native(struct hia_observation_finish_native_request *p,uint64_t kind,const void *r,uint64_t rn,const void *v,uint64_t vn) {
    struct child *c=(struct child *)p;
    if(rn>UINT64_MAX-64 || vn>UINT64_MAX-64-rn)return INVALID;
    uint64_t n=64+rn+vn;unsigned char *s=calloc(1,n);if(!s)return UINT32_C(0xfffffffc);
    memcpy(s,"PJOFSQ01",8);memcpy(s+8,&kind,8);memcpy(s+16,&rn,8);memcpy(s+24,&vn,8);
    memcpy(s+64,r,rn);memcpy(s+64+rn,v,vn);c->stats[7]=kind;
    uint32_t result=child_start(c,s,n);free(s);return result;
}
uint32_t runtime_observation_finish_poll_native(struct hia_observation_finish_native_request *p,struct hia_preflight_view *v) {return child_poll((struct child *)p,v);}
uint32_t runtime_observation_finish_drop_native(struct hia_observation_finish_native_request *p) {return child_drop((struct child *)p);}
uint32_t runtime_observation_finish_reset_native(struct hia_observation_finish_native_request *p) {return child_reset((struct child *)p);}
static uint32_t execution_start(void *p,const void *s,uint64_t n) {return child_start(p,s,n);}
static uint32_t execution_poll(void *p,struct hia_preflight_view *v) {return child_poll(p,v);}
static uint32_t execution_drop(void *p) {return child_drop(p);}
static uint32_t execution_reset(void *p) {return child_reset(p);}
static uint64_t body_image(const void *s,uint64_t n,void *o,uint64_t on,void *w,uint64_t wn) {
    root_calls++;uint64_t result=actual_body(s,n,o,on,w,wn);
    return root_mode==1 ? result+(UINT64_C(1)<<32) : result;
}
int body_test_configure(const struct fixture *f,uint64_t pool,uint64_t mode) {
    for(unsigned i=0;i<3;i++)if(children[i].stats[4])return 1;
    for(unsigned i=0;i<3;i++) {free(children[i].input);memset(&children[i],0,sizeof(children[i]));children[i].f=f[i];}
    pool_requested=pool;root_calls=0;root_mode=mode;return 0;
}
void body_test_pending(unsigned child,uint64_t count) {if(child>=1 && child<=3)children[child-1].stats[5]=count;}
void body_test_errors(unsigned child,uint64_t drop,uint64_t reset) {if(child>=1 && child<=3) {children[child-1].f.drop_error=drop;children[child-1].f.reset_error=reset;}}
const uint64_t *body_test_stats(unsigned child) {return child>=1 && child<=3?children[child-1].stats:NULL;}
const void *body_test_input(unsigned child,uint64_t *n) {if(child<1 || child>3) {*n=0;return NULL;}*n=children[child-1].input_bytes;return children[child-1].input;}
uint64_t body_test_root_calls(void) {return root_calls;}
void body_test_pool(uint64_t n) {pool_requested=n;}
void body_test_corrupt_pending(void *p,uint64_t offset,uint64_t value) {
    /* Narrow mechanical control of the admitted new private layout only. */
    void *work;memcpy(&work,(unsigned char *)p+232+8,8);
    if(work && offset<=104 && !(offset&7))memcpy((unsigned char *)work+256+offset,&value,8);
}
void *body_api_new(void *image) {
    actual_body=(hia_preflight_image)image;
    struct hia_observation_execution_binding e={&children[1],execution_start,execution_poll,execution_drop,execution_reset};
    return runtime_observation_body_new_native(body_image,&pool_requested,(void *)&children[0],&e,(void *)&children[2]);
}
void *body_test_bad_new(unsigned field) {
    struct hia_observation_execution_binding e={&children[1],execution_start,execution_poll,execution_drop,execution_reset};
    hia_preflight_image image=body_image;const uint64_t *pool=&pool_requested;
    void *pre=&children[0],*fin=&children[2];const struct hia_observation_execution_binding *ep=&e;
    switch(field) {case 0:image=NULL;break;case 1:pool=NULL;break;case 2:pre=NULL;break;case 3:ep=NULL;break;case 4:fin=NULL;break;
      case 5:e.request=NULL;break;case 6:e.start=NULL;break;case 7:e.poll=NULL;break;case 8:e.drop=NULL;break;case 9:e.reset=NULL;break;
      case 10:pool=(const uint64_t *)((const char *)&pool_requested+1);break;default:return (void *)1;}
    return runtime_observation_body_new_native(image,pool,pre,ep,fin);
}
uint32_t body_api_start(void *p,const void *s,uint64_t n) {return runtime_observation_body_start_native(p,s,n);}
uint32_t body_api_poll(void *p,struct hia_preflight_view *v) {return runtime_observation_body_poll_native(p,v);}
uint32_t body_api_result(void *p,void *o,uint64_t n,uint64_t *u) {return runtime_observation_body_result_native(p,o,n,u);}
uint32_t body_api_trace(void *p,struct hia_preflight_trace *t) {return runtime_observation_body_trace_native(p,t);}
uint32_t body_api_drop(void *p) {return runtime_observation_body_drop_native(p);}
uint32_t body_api_reset(void *p) {return runtime_observation_body_reset_native(p);}
uint32_t body_api_free(void *p) {return runtime_observation_body_free_native(p);}
