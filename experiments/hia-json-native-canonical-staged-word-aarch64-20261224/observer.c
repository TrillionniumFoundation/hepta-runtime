#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <assert.h>
extern uint64_t json_canonical_staged(const void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t);
static void cap(int which,rlim_t limit){struct rlimit x={limit,limit},now;assert(setrlimit(which,&x)==0&&getrlimit(which,&now)==0&&now.rlim_cur==limit&&now.rlim_max==limit);}
static void rd(FILE*f,void*buf,size_t n){assert(fread(buf,1,n,f)==n);}
static void canary(const uint8_t*p,size_t n){for(size_t i=0;i<n;i++)assert(p[i]==0xa5);}
static void compare_text(const char*path,size_t off,size_t len,const uint8_t*mapped){
 static uint8_t linked[65536];FILE*self=fopen(path,"rb");assert(self&&fseek(self,(long)off,SEEK_SET)==0);
 for(size_t i=0;i<len;){size_t n=len-i;if(n>sizeof(linked))n=sizeof(linked);rd(self,linked,n);assert(!memcmp(mapped+i,linked,n));i+=n;}
 assert(fclose(self)==0);
}
int main(int argc,char**argv){
 assert(argc==5);cap(RLIMIT_CPU,10);cap(RLIMIT_AS,256UL<<20);cap(RLIMIT_STACK,8UL<<20);cap(RLIMIT_FSIZE,16UL<<20);cap(RLIMIT_NOFILE,32);cap(RLIMIT_CORE,0);
 assert(prctl(PR_SET_DUMPABLE,0)==0&&prctl(PR_GET_DUMPABLE)==0);
 puts("READY exact guest caps");fflush(stdout);assert(getchar()=='Y');
 size_t off=strtoull(argv[2],NULL,10),len=strtoull(argv[3],NULL,10),anchor=strtoull(argv[4],NULL,10);
 assert(len==553492&&anchor<len&&off<(1UL<<24));
 const uint8_t*mapped=(const uint8_t*)((uintptr_t)json_canonical_staged-anchor);
 compare_text(argv[0],off,len,mapped);
 FILE*f=fopen(argv[1],"rb");assert(f);uint8_t magic[8];uint64_t rows;rd(f,magic,8);rd(f,&rows,8);assert(!memcmp(magic,"HIA64STG",8)&&rows==1333);
 static uint8_t wire[1<<20],copy[1<<20],out[(1<<20)+16],expected[1<<20],arena[1<<20],dw[1<<20],stage[1<<20],no[24],nw[4096];
 uint64_t refused=0;
 for(uint64_t i=0;i<rows;i++){uint64_t r[8];rd(f,r,sizeof(r));for(int k=0;k<4;k++)assert(r[k]<=1<<20);assert(r[4]<=24&&r[5]<=UINT32_MAX&&r[6]<=r[1]&&r[7]<=sizeof(stage));rd(f,wire,r[0]);rd(f,expected,r[6]);memcpy(copy,wire,r[0]);
  memset(out,0xa5,r[1]+16);memset(stage,0xd3,r[7]);memset(arena,0x93,r[2]);memset(dw,0x89,r[3]);memset(no,0xb7,r[4]);memset(nw,0x84,sizeof(nw));
  uint64_t got=json_canonical_staged(wire,r[0],out,r[1],stage,r[7],arena,r[2],dw,r[3],no,r[4],nw,sizeof(nw));assert(got==r[5]&&!memcmp(wire,copy,r[0]));
  if(got==UINT32_MAX){assert(r[6]==0);canary(out,r[1]+16);refused++;}
  else {assert(got==r[6]&&!memcmp(out,expected,got));canary(out+got,r[1]+16-got);assert(!memcmp(stage,out,got));for(size_t j=got;j<r[7];j++)assert(stage[j]==0xd3);}
 }
 assert(fgetc(f)==EOF&&fclose(f)==0);compare_text(argv[0],off,len,mapped);printf("PASS rows=%llu native_calls=%llu refusals=%llu full_loaded_text_equal=1\n",(unsigned long long)rows,(unsigned long long)rows,(unsigned long long)refused);return 0;
}
