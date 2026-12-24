#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <assert.h>
extern uint64_t json_raw_full_size(const void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t);
static void cap(int which,rlim_t limit){struct rlimit x={limit,limit},now;assert(setrlimit(which,&x)==0&&getrlimit(which,&now)==0&&now.rlim_cur==limit&&now.rlim_max==limit);}
static void rd(FILE*f,void*buf,size_t n){assert(fread(buf,1,n,f)==n);}
static void filled(const uint8_t *p,size_t n,uint8_t v){for(size_t j=0;j<n;j++)assert(p[j]==v);}
int main(int argc,char**argv){
 assert(argc==5);
 cap(RLIMIT_CPU,10);cap(RLIMIT_AS,256UL<<20);cap(RLIMIT_STACK,8UL<<20);cap(RLIMIT_FSIZE,16UL<<20);cap(RLIMIT_NOFILE,32);cap(RLIMIT_CORE,0);
 assert(prctl(PR_SET_DUMPABLE,0)==0&&prctl(PR_GET_DUMPABLE)==0);
 puts("READY exact guest caps");fflush(stdout);assert(getchar()=='Y');
 size_t off=strtoull(argv[2],NULL,10),len=strtoull(argv[3],NULL,10),anchor=strtoull(argv[4],NULL,10);
 static uint8_t linked[524288];assert(len>0&&len<=sizeof(linked)&&anchor<len&&off<(1UL<<24));
 FILE *self=fopen(argv[0],"rb");assert(self&&fseek(self,(long)off,SEEK_SET)==0);rd(self,linked,len);assert(fclose(self)==0);
 const uint8_t *mapped=(const uint8_t *)((uintptr_t)json_raw_full_size-anchor);assert(!memcmp(mapped,linked,len));
 FILE *f=fopen(argv[1],"rb");assert(f);uint8_t magic[8];uint64_t rows;rd(f,magic,8);rd(f,&rows,8);assert(!memcmp(magic,"HIA64RAW",8)&&rows==1146);
 static uint8_t wire[1<<20],copy[1<<20],arena[1<<20],dw[1<<20],no[1<<20],nw[1<<20];
 uint64_t refused=0,checked=0;
 for(uint64_t i=0;i<rows;i++){uint64_t r[7];rd(f,r,sizeof(r));for(int k=0;k<5;k++)assert(r[k]<=1<<20);assert(r[5]<=UINT32_MAX&&r[6]<=1);
  rd(f,wire,r[0]);memcpy(copy,wire,r[0]);uint8_t init=(uint8_t)(17*i+11);memset(arena,init,r[1]);memset(dw,0x93,r[2]);memset(no,0xb7,r[3]);memset(nw,0x89,r[4]);
  uint64_t got=json_raw_full_size(wire,r[0],arena,r[1],dw,r[2],no,r[3],nw,r[4]);assert(got==r[5]&&!memcmp(wire,copy,r[0]));refused+=got==UINT32_MAX;
  if(r[6]){filled(arena,r[1],init);filled(dw,r[2],0x93);filled(no,r[3],0xb7);filled(nw,r[4],0x89);checked++;}
  if(got!=UINT32_MAX){uint64_t a,b;memcpy(&a,arena,8);memcpy(&b,arena+24,8);assert(a==5208772604367785522ULL&&b>=64&&b<=r[1]);}
 }
 assert(fgetc(f)==EOF&&fclose(f)==0);assert(!memcmp(mapped,linked,len));
 printf("PASS rows=%llu native_calls=%llu refusals=%llu early_no_write=%llu full_loaded_text_equal=1\n",(unsigned long long)rows,(unsigned long long)rows,(unsigned long long)refused,(unsigned long long)checked);
 return 0;
}
