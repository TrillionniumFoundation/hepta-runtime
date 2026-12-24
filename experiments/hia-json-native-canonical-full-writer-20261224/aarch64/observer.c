#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <assert.h>
extern uint64_t canon_f0(const void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t);
static void cap(int which,rlim_t limit){struct rlimit x={limit,limit},now;assert(setrlimit(which,&x)==0&&getrlimit(which,&now)==0&&now.rlim_cur==limit&&now.rlim_max==limit);}
static void rd(FILE*f,void*buf,size_t n){assert(fread(buf,1,n,f)==n);}
static void canary(const uint8_t*p,size_t n){for(size_t i=0;i<n;i++)assert(p[i]==0xa5);}
int main(int argc,char**argv){
 assert(argc==5);cap(RLIMIT_CPU,10);cap(RLIMIT_AS,256UL<<20);cap(RLIMIT_STACK,8UL<<20);cap(RLIMIT_FSIZE,16UL<<20);cap(RLIMIT_NOFILE,32);cap(RLIMIT_CORE,0);
 assert(prctl(PR_SET_DUMPABLE,0)==0&&prctl(PR_GET_DUMPABLE)==0);
 puts("READY exact guest caps");fflush(stdout);assert(getchar()=='Y');
 size_t off=strtoull(argv[2],NULL,10),len=strtoull(argv[3],NULL,10),anchor=strtoull(argv[4],NULL,10);
 static uint8_t linked[524288];assert(len>0&&len<=sizeof(linked)&&anchor<len&&off<(1UL<<24));
 FILE*self=fopen(argv[0],"rb");assert(self&&fseek(self,(long)off,SEEK_SET)==0);rd(self,linked,len);assert(fclose(self)==0);
 const uint8_t*mapped=(const uint8_t*)((uintptr_t)canon_f0-anchor);assert(!memcmp(mapped,linked,len));
 FILE*f=fopen(argv[1],"rb");assert(f);uint8_t magic[8];uint64_t rows;rd(f,magic,8);rd(f,&rows,8);assert(!memcmp(magic,"HIA64CAN",8)&&rows==1145);
 static uint8_t wire[1<<20],copy[1<<20],out[(1<<20)+16],expected[1<<20],arena[1<<20],dw[1<<20],no[24],nw[4096];
 uint64_t refused=0;
 for(uint64_t i=0;i<rows;i++){uint64_t r[7];rd(f,r,sizeof(r));for(int k=0;k<4;k++)assert(r[k]<=1<<20);assert(r[4]<=24&&r[5]<=UINT32_MAX&&r[6]<=r[1]);rd(f,wire,r[0]);rd(f,expected,r[6]);memcpy(copy,wire,r[0]);
  memset(out,0xa5,r[1]+16);memset(arena,0x93,r[2]);memset(dw,0x89,r[3]);memset(no,0xb7,r[4]);memset(nw,0x84,sizeof(nw));
  uint64_t got=canon_f0(wire,r[0],out,r[1],arena,r[2],dw,r[3],no,r[4],nw,sizeof(nw));assert(got==r[5]&&!memcmp(wire,copy,r[0]));
  if(got==UINT32_MAX){assert(r[6]==0);canary(out,r[1]+16);refused++;}
  else {assert(got==r[6]&&!memcmp(out,expected,got));canary(out+got,r[1]+16-got);}
 }
 assert(fgetc(f)==EOF&&fclose(f)==0);assert(!memcmp(mapped,linked,len));printf("PASS rows=%llu native_calls=%llu refusals=%llu full_loaded_text_equal=1\n",(unsigned long long)rows,(unsigned long long)rows,(unsigned long long)refused);return 0;
}
