#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <assert.h>
extern uint64_t f0(const void*,uint64_t,void*,uint64_t,void*,uint64_t);
extern uint64_t json_arena_size(const void*,uint64_t,const void*,uint64_t);
static void cap(int which,rlim_t limit){struct rlimit x={limit,limit},now;assert(setrlimit(which,&x)==0&&getrlimit(which,&now)==0&&now.rlim_cur==limit&&now.rlim_max==limit);}
static void rd(FILE *f,void *buf,size_t n){assert(fread(buf,1,n,f)==n);}
static uint8_t linked[2][262144];
static const uint8_t *maps[2];static size_t lengths[2];
int main(int argc,char **argv){
 assert(argc==8);
 cap(RLIMIT_CPU,10);cap(RLIMIT_AS,256UL<<20);cap(RLIMIT_STACK,8UL<<20);cap(RLIMIT_FSIZE,16UL<<20);cap(RLIMIT_NOFILE,32);cap(RLIMIT_CORE,0);
 assert(prctl(PR_SET_DUMPABLE,0)==0&&prctl(PR_GET_DUMPABLE)==0);
 puts("READY exact guest caps");fflush(stdout);assert(getchar()=='Y');
 FILE *self=fopen(argv[0],"rb");assert(self);
 uintptr_t anchors[2]={(uintptr_t)f0,(uintptr_t)json_arena_size};
 for(int i=0;i<2;i++){size_t off=strtoull(argv[2+3*i],NULL,10),n=strtoull(argv[3+3*i],NULL,10),anchor=strtoull(argv[4+3*i],NULL,10);assert(n>0&&n<=sizeof(linked[i])&&anchor<n&&off<(1UL<<24));lengths[i]=n;assert(fseek(self,(long)off,SEEK_SET)==0);rd(self,linked[i],n);maps[i]=(void*)(anchors[i]-anchor);assert(!memcmp(maps[i],linked[i],n));}
 assert(fclose(self)==0);
 FILE *f=fopen(argv[1],"rb");assert(f);char magic[8];uint64_t rows;
 rd(f,magic,8);assert(!memcmp(magic,"HIA64ARN",8));rd(f,&rows,8);assert(rows==523);
 static uint8_t wire[1<<20],wire_copy[1<<20],arena[1<<20],expected_arena[1<<20],work[1<<20];
 uint64_t refused_source=0,refused_numeric=0,sized=0;
 for(uint64_t j=0;j<rows;j++){
  uint64_t r[6];rd(f,r,sizeof(r));uint64_t n=r[0],size=r[1],ws=r[2],status=r[3],actual=r[4],want=r[5];
  assert(n<=sizeof(wire)&&size<=sizeof(arena)&&ws<=sizeof(work)&&ws>=64&&actual<=size&&want<=UINT32_MAX);
  rd(f,wire,n);memcpy(wire_copy,wire,n);rd(f,expected_arena,actual);
  memset(arena,0,size);memset(work,0,ws);uint64_t rows_limit=4096,depth=32;memcpy(work+48,&rows_limit,8);memcpy(work+56,&depth,8);
  uint64_t got=f0(wire,n,arena,size,work,ws);assert(got==status&&!memcmp(wire,wire_copy,n));
  if(!actual){assert(got==0xffffffff||got==0xfffffffc);refused_source++;continue;}
  assert(got==actual&&!memcmp(arena,expected_arena,actual)); /* exact prior independently materialized bytes */
  uint64_t len=json_arena_size(arena,actual,wire,n);
  assert(len==want&&!memcmp(arena,expected_arena,actual)&&!memcmp(wire,wire_copy,n));sized++;refused_numeric+=(len==UINT32_MAX);
 }
 assert(fgetc(f)==EOF&&fclose(f)==0);
 for(int i=0;i<2;i++)assert(!memcmp(maps[i],linked[i],lengths[i]));
 printf("PASS rows=%llu decodes=%llu sizes=%llu source_refusals=%llu numeric_refusals=%llu full_loaded_text_equal=1\n",(unsigned long long)rows,(unsigned long long)rows,(unsigned long long)sized,(unsigned long long)refused_source,(unsigned long long)refused_numeric);
 return 0;
}
