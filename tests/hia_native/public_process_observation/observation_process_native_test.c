/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Test-only child owners. This exercises real process-factory mappings,
 * ownership and descriptor cleanup, not installed HIA or public SSH policy. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "observation_process_native_bridge.h"

#define REQUIRE(c) do {if(!(c)){fprintf(stderr,"failure %s:%d: %s\n",__FILE__,__LINE__,#c);_exit(91);}}while(0)
#define IMAGE(i) ((void *)(uintptr_t)(0x12340000u+(i)*16u))
#define U64(p,n) (((uint64_t *)(p))[(n)/8])
struct anchor {uint64_t self,magic;unsigned char value,reserved[15];};
extern int hia_runtime_statx_native_validate(struct anchor *);
extern int hia_runtime_statx_native_store(struct anchor *,uint64_t);
struct view {void *bytes;uint64_t extent,code;};
struct binding {void *request;uint32_t (*start)(void *,const void *,uint64_t);
 uint32_t (*poll)(void *,struct view *);uint32_t (*drop)(void *);uint32_t (*reset)(void *);};
struct mapping {void *base;uint64_t mapped;void *work;uint64_t capacity;};
struct startup_process {const char *const *env;uint64_t secure;struct anchor *anchor;};
struct obj {unsigned kind,serial;void *borrow;};
static const char *const *actual_env;
static void *engine,*cg,**image_table,*hub,*cell;
static struct anchor *shared_anchor;
static void *installed_cell_address,*release_obj,*status5_obj,*helper_obj,*append_obj,*audit_obj;
static int installed,fail_constructor,constructor_calls,free_fail_kind,free_fail_once,free_fail_skip;
static int shutdown_bad,shutdown_calls,helper_wait,audit_wait,status_high_error,fail_startup;
static unsigned next_serial,live_objects,total_free,new_count[32],free_count[32],free_attempt[32];
static struct obj *objects[256];
static int role_fds[18];
static unsigned start_calls;
static const unsigned char catalog[]="{\"test_catalog\":true}";
enum {RELEASE=1,STATUS5,HELPER,APPEND,AUDIT,HUB,PREFLIGHT,OPERATION,STATUS,FINISH,EXECUTION,BODY};

static void check_images(void **images,unsigned start,unsigned count){
 for(unsigned i=0;i<count;i++) REQUIRE(images[i]==IMAGE(start+i));
}
static struct obj *create(unsigned kind){
 constructor_calls++;
 if(constructor_calls==fail_constructor)return NULL;
 REQUIRE(next_serial<256);struct obj *p=calloc(1,sizeof(*p));REQUIRE(p);
 p->kind=kind;p->serial=++next_serial;objects[p->serial-1]=p;
 live_objects++;new_count[kind]++;return p;
}
static uint32_t retire(void *arg,unsigned kind){
 struct obj *p=arg;REQUIRE(p && p->kind==kind && objects[p->serial-1]==p);
 free_attempt[kind]++;
 if(free_fail_kind==(int)kind && free_fail_once){
  if(free_fail_skip)free_fail_skip--;else {free_fail_once=0;return 0xffffffdfu;}
 }
 objects[p->serial-1]=NULL;free_count[kind]++;live_objects--;total_free++;free(p);return 0;
}
static void check_anchor(struct anchor *a){
 REQUIRE(a && hia_runtime_statx_native_validate(a)==0);
 if(shared_anchor)REQUIRE(a==shared_anchor);else shared_anchor=a;
}
uint32_t runtime_observation_link_images(void **out,uint64_t n){
 REQUIRE(n==57);for(unsigned i=0;i<57;i++)out[i]=IMAGE(i);return 0;
}
const unsigned char *runtime_observation_link_catalog(uint64_t *n){*n=sizeof(catalog)-1;return catalog;}

uint32_t runtime_controller_startup_text(void **images,const void *input,uint64_t n,
 void *output,uint64_t capacity,void **published,struct mapping *map,void *trace,
 uint64_t trace_capacity,uint64_t *used,const struct startup_process *process){
 check_images(images,0,7);REQUIRE(installed && ++start_calls==1);
 REQUIRE(n>=32 && memcmp(input,"HCSRQ001",8)==0 && capacity==131152);
 const unsigned char *s=input;uint64_t path=U64(s,8),pin=U64(s,16),cat=U64(s,24);
 REQUIRE(n==32+path+pin+cat && path==strlen("/test/controller.json") && pin==64);
 REQUIRE(memcmp(s+32,"/test/controller.json",path)==0);
 REQUIRE(memcmp(s+32+path,"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",64)==0);
 REQUIRE(cat==sizeof(catalog)-1 && memcmp(s+32+path+pin,catalog,cat)==0);
 REQUIRE(published && *published==NULL && !map->base && trace && trace_capacity==128 && used);
 REQUIRE(process->env==actual_env && process->secure<=1);check_anchor(process->anchor);
 installed_cell_address=published;
 if(fail_startup)return 0xfffffff0u;
 void *work=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);REQUIRE(work!=MAP_FAILED);
 REQUIRE(mprotect(work,8192,PROT_READ|PROT_WRITE)==0);
 for(unsigned i=0;i<18;i++){
  int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);REQUIRE(fd>=3);role_fds[i]=fd;
  U64(work,512+(i+2)*80)=(uint64_t)fd;U64(work,512+(i+2)*80+8)=1;
 }
 map->base=work;map->mapped=12288;map->work=work;map->capacity=8192;*published=work;
 memset(output,0,80);memcpy(output,"HCSRR001",8);*used=1;return 80;
}
void *runtime_controller_release_cache_new_text(void **published,void *metadata,struct anchor *a){
 REQUIRE(published && metadata==IMAGE(6));check_anchor(a);
 if(installed)REQUIRE(published==installed_cell_address && *published);
 else {REQUIRE(*published==NULL);installed_cell_address=published;}
 release_obj=create(RELEASE);return release_obj;
}
void runtime_controller_release_cache_free_text(void *p){
 REQUIRE(live_objects==1 || (live_objects==2 && append_obj));
 REQUIRE(retire(p,RELEASE)==0);release_obj=NULL;
 __asm__ volatile("mov $153, %%rax" ::: "rax"); /* void, deliberately nonzero. */
}
void *runtime_observation_status_helpers_new(void *policy,void **published){
 REQUIRE(policy==IMAGE(56) && published==installed_cell_address);
 status5_obj=create(STATUS5);return status5_obj;
}
uint64_t runtime_observation_status_helpers_free(void *p){
 if(status_high_error){status_high_error=0;return UINT64_C(0x100000000);}
 uint32_t r=retire(p,STATUS5);if(!r)status5_obj=NULL;return r;
}
void *runtime_helper_registry_new_native(void **images){
 check_images(images,38,4);helper_obj=create(HELPER);return helper_obj;
}
uint32_t runtime_helper_shutdown_native(void *p,void *output,uint64_t cap,uint64_t *used){
 REQUIRE(p==helper_obj && cap==1024 && ++shutdown_calls==1);
 memset(output,0,64);memcpy(output,"PHPRS001",8);U64(output,56)=1;*used=64;
 if(shutdown_bad){U64(output,8)=2;*used=70;return 64;}return 64;
}
uint32_t runtime_helper_registry_free_native(void *p){
 REQUIRE(shutdown_calls==1);if(helper_wait){helper_wait--;return 0xffffffdfu;}
 uint32_t r=retire(p,HELPER);if(!r)helper_obj=NULL;return r;
}
int64_t observation_append_jobs_audit_create(void *a,void *b,void *c,void *d,void *e,uint64_t secure){
 REQUIRE(a==IMAGE(42) && b==IMAGE(43) && c==IMAGE(44) && d==IMAGE(45) && e==IMAGE(46) && secure<=1);
 append_obj=create(APPEND);return append_obj?(intptr_t)append_obj:-12;
}
int64_t observation_append_jobs_audit_destroy(void *p){
 REQUIRE(!audit_obj && !helper_obj && !status5_obj && !release_obj);
 uint32_t r=retire(p,APPEND);if(!r)append_obj=NULL;return r?-16:0;
}
void *runtime_observation_audit_service_new_native(void **images,void *append,struct anchor *a){
 check_images(images,34,4);REQUIRE(append==append_obj);check_anchor(a);
 audit_obj=create(AUDIT);return audit_obj;
}
int runtime_observation_audit_service_free_native(void *p){
 REQUIRE(!helper_obj);if(audit_wait){audit_wait--;return 16;}
 uint32_t r=retire(p,AUDIT);if(!r)audit_obj=NULL;return r?16:0;
}
void *runtime_read_hub_create(const char *const *env,void *elf,void *boot,void *wire,void *bundle){
 REQUIRE(env==actual_env && elf==IMAGE(74) && boot==IMAGE(79) && wire==IMAGE(78) && bundle==IMAGE(80));
 constructor_calls++;if(constructor_calls==fail_constructor)return (void *)(intptr_t)-12;
 REQUIRE(hub==NULL);hub=calloc(1,128);REQUIRE(hub);memcpy(hub,"HRSHHUB1",8);return hub;
}
uint32_t runtime_observation_installed_config_query(void *a,const void *b,uint64_t c,const void **d,uint64_t *e){
 (void)a;(void)b;(void)c;(void)d;(void)e;REQUIRE(0);return 0xffffffffu;
}
void *runtime_observation_preflight_new_native(void **images,void *query,void *owner,struct anchor *a){
 check_images(images,7,11);REQUIRE(query==(void *)runtime_observation_installed_config_query && owner==engine);
 check_anchor(a);return create(PREFLIGHT);
}
uint32_t runtime_observation_preflight_free_native(void *p){return retire(p,PREFLIGHT);}
void *runtime_observation_native_operation_new_native(void **images,void *release,void *shared_hub){
 check_images(images,18,13);REQUIRE(release==release_obj && shared_hub==hub);return create(OPERATION);
}
uint32_t runtime_observation_native_operation_free_native(void *p){return retire(p,OPERATION);}
#define ACTIONS(prefix) \
 uint32_t prefix##_start_native(void *p,const void *s,uint64_t n){(void)p;(void)s;(void)n;REQUIRE(0);return 0;} \
 uint32_t prefix##_poll_native(void *p,struct view *v){(void)p;(void)v;REQUIRE(0);return 0;} \
 uint32_t prefix##_drop_native(void *p){(void)p;REQUIRE(0);return 0;} \
 uint32_t prefix##_reset_native(void *p){(void)p;REQUIRE(0);return 0;}
ACTIONS(runtime_observation_native_operation)
ACTIONS(runtime_observation_status_owner)
ACTIONS(runtime_observation_execution)
void *runtime_observation_status_owner_new_native(void **images,void *status5,void *helpers,
 void *operation,void **published){
 check_images(images,47,7);REQUIRE(status5==status5_obj && helpers==helper_obj && published==installed_cell_address);
 REQUIRE(((struct obj *)operation)->kind==OPERATION);
 struct obj *p=create(STATUS);if(p)p->borrow=operation;return p;
}
uint32_t runtime_observation_status_owner_free_native(void *p){
 REQUIRE(((struct obj *)((struct obj *)p)->borrow)->kind==OPERATION);return retire(p,STATUS);
}
void *runtime_observation_finish_new_native(void **images,void *query,void *owner,void *audit){
 check_images(images,31,3);REQUIRE(query==(void *)runtime_observation_installed_config_query && owner==engine && audit==audit_obj);
 return create(FINISH);
}
uint32_t runtime_observation_finish_free_native(void *p){return retire(p,FINISH);}
void *runtime_observation_execution_new_native(void *image,const struct binding *b){
 REQUIRE(image==IMAGE(55));REQUIRE(((struct obj *)b[0].request)->kind==OPERATION);
 REQUIRE(b[0].start==runtime_observation_native_operation_start_native && b[0].poll==runtime_observation_native_operation_poll_native);
 REQUIRE(b[0].drop==runtime_observation_native_operation_drop_native && b[0].reset==runtime_observation_native_operation_reset_native);
 REQUIRE(((struct obj *)b[1].request)->kind==STATUS);
 REQUIRE(b[1].start==runtime_observation_status_owner_start_native && b[1].poll==runtime_observation_status_owner_poll_native);
 REQUIRE(b[1].drop==runtime_observation_status_owner_drop_native && b[1].reset==runtime_observation_status_owner_reset_native);
 for(unsigned i=2;i<8;i++){const unsigned char *s=(const unsigned char *)&b[i];for(unsigned k=0;k<sizeof(*b);k++)REQUIRE(s[k]==0);}
 return create(EXECUTION);
}
uint32_t runtime_observation_execution_free_native(void *p){return retire(p,EXECUTION);}
void *runtime_observation_body_new_native(void *image,const uint64_t *pool,void *preflight,
 const struct binding *b,void *finish){
 REQUIRE(image==IMAGE(54) && pool==(uint64_t *)((unsigned char *)cell+72) && *pool==0);
 REQUIRE(((struct obj *)preflight)->kind==PREFLIGHT && ((struct obj *)finish)->kind==FINISH);
 REQUIRE(((struct obj *)b->request)->kind==EXECUTION && b->start==runtime_observation_execution_start_native);
 REQUIRE(b->poll==runtime_observation_execution_poll_native && b->drop==runtime_observation_execution_drop_native && b->reset==runtime_observation_execution_reset_native);
 return create(BODY);
}
uint32_t runtime_observation_body_free_native(void *p){return retire(p,BODY);}

static void fixture(int use_manifest){
 installed=use_manifest;for(unsigned i=0;i<18;i++)role_fds[i]=-1;
 engine=calloc(1,32768);cg=calloc(1,4096);image_table=calloc(137,sizeof(void *));REQUIRE(engine && cg && image_table);
 for(unsigned i=0;i<137;i++)image_table[i]=IMAGE(i);
 U64(engine,0)=(uintptr_t)image_table;U64(engine,24)=(uintptr_t)cg;
 U64(engine,472)=(uintptr_t)&hub;U64(engine,480)=(uintptr_t)actual_env;U64(engine,28712)=(uintptr_t)&cell;
 if(use_manifest){
  U64(cg,1256)=(uintptr_t)"/test/controller.json";
  U64(cg,1264)=(uintptr_t)"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  U64(cg,1272)=1;
 }
}
static void check_roles_closed(void){
 for(unsigned i=0;i<18;i++)if(role_fds[i]>=0){errno=0;REQUIRE(fcntl(role_fds[i],F_GETFD)==-1 && errno==EBADF);}
}
static void cleanup(void){
 REQUIRE(cell==NULL && live_objects==0);check_roles_closed();free(hub);free(image_table);free(cg);free(engine);
}
static void expect_guard(void *p){
 pid_t child=fork();REQUIRE(child>=0);if(child==0){struct rlimit limit={0,0};setrlimit(RLIMIT_CORE,&limit);volatile unsigned char c=*(volatile unsigned char *)p;(void)c;_exit(92);}
 int status;REQUIRE(waitpid(child,&status,0)==child);REQUIRE(WIFSIGNALED(status) && WTERMSIG(status)==SIGSEGV);
}
static void *wrong_thread(void *unused){
 (void)unused;REQUIRE(runtime_observation_process_request_new(engine)==NULL);
 REQUIRE(runtime_observation_process_bind(&cell,engine,actual_env)==-22);
 REQUIRE(runtime_observation_process_close(&cell)==-22);return NULL;
}
static void run_case(unsigned which){
 fixture((which&1u)!=0);
 if(which>=10 && which<=22)fail_constructor=(int)which-9;
 if(which==35){fail_constructor=13;free_fail_kind=FINISH;free_fail_once=1;}
 if(which==30){installed=1;U64(cg,1256)=(uintptr_t)"/test/controller.json";U64(cg,1264)=(uintptr_t)"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";U64(cg,1272)=1;fail_startup=1;}
 int64_t bind=runtime_observation_process_bind(&cell,engine,actual_env);
 if(which>=10 && which<=15){REQUIRE(bind==-12 && cell==NULL);cleanup();return;}
 if(which==30){REQUIRE(bind==-22 && cell==NULL && start_calls==1);cleanup();return;}
 REQUIRE(bind==0 && cell);
 if(which==35){REQUIRE(runtime_observation_process_request_new(engine)==NULL);REQUIRE(U64(cell,56)==1 && U64(cell,48));REQUIRE(runtime_observation_process_close(&cell)==0);cleanup();return;}
 if(which>=16 && which<=22){REQUIRE(runtime_observation_process_request_new(engine)==NULL);REQUIRE(U64(cell,48)==0 && U64(cell,56)==0);REQUIRE(runtime_observation_process_close(&cell)==0);cleanup();return;}
 if(which==31){shutdown_bad=1;REQUIRE(runtime_observation_process_close(&cell)==-22 && cell && helper_obj);REQUIRE(runtime_observation_process_close(&cell)==-22 && shutdown_calls==1);return;}
 if(which==32){helper_wait=1;REQUIRE(runtime_observation_process_close(&cell)==1 && cell);REQUIRE(shutdown_calls==1);REQUIRE(runtime_observation_process_close(&cell)==0 && shutdown_calls==1);cleanup();return;}
 if(which==33){audit_wait=1;REQUIRE(runtime_observation_process_close(&cell)==1 && cell && audit_obj);REQUIRE(runtime_observation_process_close(&cell)==0);cleanup();return;}
 if(which==34){status_high_error=1;REQUIRE(runtime_observation_process_close(&cell)==INT64_C(0x100000000) && status5_obj);REQUIRE(runtime_observation_process_close(&cell)==0);cleanup();return;}
 REQUIRE(runtime_observation_process_bind(&cell,engine,actual_env)==0);
 REQUIRE(hia_runtime_statx_native_store(shared_anchor,2)==0);
 REQUIRE(runtime_observation_process_bind(&cell,engine,actual_env)==0 && shared_anchor->value==2);
 if(which==2){pthread_t thread;REQUIRE(pthread_create(&thread,NULL,wrong_thread,NULL)==0);REQUIRE(pthread_join(thread,NULL)==0);}
 if(which==3){
  REQUIRE(runtime_observation_process_bind(&cell,engine,actual_env+1)==-22);
  expect_guard((unsigned char *)cell+8192);
  expect_guard((unsigned char *)(uintptr_t)U64(cell,224)+135168);
  uint64_t n=U64(cell,216);expect_guard((unsigned char *)(uintptr_t)U64(cell,208)+((n+4095)&~UINT64_C(4095)));
 }
 void *a=runtime_observation_process_request_new(engine),*b=runtime_observation_process_request_new(engine);
 REQUIRE(a && b && a!=b && U64(a,0) && U64(b,0) && U64(a,0)!=U64(b,0));
 REQUIRE(U64(a,32)!=U64(a,40) && U64(a,40)!=U64(b,40) && shared_anchor->value==2);
 REQUIRE(U64(cell,56)==2 && U64(a,88)==1 && U64(b,88)==2);
 if(which==3)expect_guard((unsigned char *)a+4096);
 if(which==4){REQUIRE(runtime_observation_process_close(&cell)==1 && cell);REQUIRE(runtime_observation_process_request_new(engine)==NULL);}
 if(which>=40 && which<=46){
  const unsigned kinds[]={BODY,EXECUTION,STATUS,OPERATION,FINISH,PREFLIGHT,OPERATION};
  free_fail_kind=(int)kinds[which-40];free_fail_once=1;
  if(which==46)free_fail_skip=1;
  REQUIRE(runtime_observation_process_request_free(a)==UINT32_C(0xffffffdf));
  REQUIRE(U64(cell,56)==2);REQUIRE(runtime_observation_process_request_free(a)==0);
 }else REQUIRE(runtime_observation_process_request_free(a)==0);
 REQUIRE(U64(cell,56)==1);REQUIRE(runtime_observation_process_request_free(b)==0);
 REQUIRE(U64(cell,56)==0 && U64(cell,48)==0);
 REQUIRE(runtime_observation_process_close(&cell)==0 && cell==NULL);
 REQUIRE(runtime_observation_process_close(&cell)==0);cleanup();
}
int main(int argc,char **argv,char **envp){
 (void)argc;(void)argv;actual_env=(const char *const *)envp;
 const unsigned cases[]={0,1,2,3,4,10,11,12,13,14,15,16,17,18,19,20,21,22,30,31,32,33,34,35,40,41,42,43,44,45,46};
 for(unsigned i=0;i<sizeof(cases)/sizeof(*cases);i++){
  pid_t child=fork();REQUIRE(child>=0);if(child==0){run_case(cases[i]);_exit(0);}
  int status;REQUIRE(waitpid(child,&status,0)==child);
  if(!WIFEXITED(status)||WEXITSTATUS(status)!=0){fprintf(stderr,"case %u failed status %d\n",cases[i],status);return 1;}
  printf("case %u PASS\n",cases[i]);fflush(stdout);
 }
 printf("{\"status\":\"PASS\",\"cases\":31,\"actual_hia_images\":false,\"installed_owner\":false,\"public_route\":false}\n");return 0;
}
