#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <dlfcn.h>
#include <time.h>
typedef uint64_t (*h6)(const void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t);
typedef uint64_t (*h7)(const void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t);
typedef uint32_t (*rustfn)(const void*,uint64_t,void*,uint64_t);
static uint64_t ns(void){struct timespec t;assert(clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&t)==0);return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static void rd(FILE*f,void*b,size_t n){assert(fread(b,1,n,f)==n);}
static uint8_t wire[1<<20],copy[1<<20],arena[1<<20],work[1<<20],stage[1<<20],out[1<<20],expected[1<<20],no[24],nw[4096];
int main(int argc,char**argv){assert(argc==7);void*h[4]={dlopen(argv[1],RTLD_LOCAL|RTLD_NOW),dlopen(argv[2],RTLD_LOCAL|RTLD_NOW),dlopen(argv[3],RTLD_LOCAL|RTLD_NOW),dlopen(argv[4],RTLD_LOCAL|RTLD_NOW)};assert(h[0]&&h[1]&&h[2]&&h[3]);h7 f0=(h7)dlsym(h[0],"json_canonical_staged");h7 f1=(h7)dlsym(h[1],"json_canonical_staged");h7 f2=(h7)dlsym(h[2],"json_canonical_staged");rustfn r=(rustfn)dlsym(h[3],"canonical_reference");assert(f0&&f1&&f2&&r);int round=atoi(argv[6]);FILE*fp=fopen(argv[5],"rb");assert(fp);
 uint8_t magic[8];uint64_t rows;rd(fp,magic,8);rd(fp,&rows,8);assert(!memcmp(magic,"HIACONTX",8)&&rows==18);puts("round,case,triplet,arm,reps,ns,result");
 for(uint64_t j=0;j<rows;j++){char name[16];uint64_t y[6];rd(fp,name,16);rd(fp,y,48);uint64_t n=y[0],ac=y[1],ws=y[2],sc=y[3],want=y[4],reps=y[5];assert(n<=sizeof(wire)&&ac<=sizeof(arena)&&ws<=sizeof(work)&&sc<=sizeof(stage)&&want<=sizeof(out)&&reps>0);rd(fp,wire,n);rd(fp,expected,want);memcpy(copy,wire,n);
  assert(f0(wire,n,out,want,stage,sc,arena,ac,work,ws,no,24,nw,4096)==want&&!memcmp(out,expected,want));
  assert(f1(wire,n,out,want,stage,sc,arena,ac,work,ws,no,24,nw,4096)==want&&!memcmp(out,expected,want));
  assert(f2(wire,n,out,want,stage,sc,arena,ac,work,ws,no,24,nw,4096)==want&&!memcmp(out,expected,want));
  assert(r(wire,n,out,want)==want&&!memcmp(out,expected,want));
  for(int pair=0;pair<7;pair++)for(int k=0;k<4;k++){int arm=((pair%2?3-k:k)+pair+round+(int)j)%4;uint64_t total=0,t=ns();if(arm==0){for(uint64_t z=0;z<reps;z++)total+=f0(wire,n,out,want,stage,sc,arena,ac,work,ws,no,24,nw,4096);}else if(arm==1){for(uint64_t z=0;z<reps;z++)total+=f1(wire,n,out,want,stage,sc,arena,ac,work,ws,no,24,nw,4096);}else if(arm==2){for(uint64_t z=0;z<reps;z++)total+=f2(wire,n,out,want,stage,sc,arena,ac,work,ws,no,24,nw,4096);}else{for(uint64_t z=0;z<reps;z++)total+=r(wire,n,out,want);}uint64_t elapsed=ns()-t;assert(total==want*reps&&!memcmp(wire,copy,n)&&!memcmp(out,expected,want));printf("%d,%s,%d,%d,%llu,%llu,%llu\n",round,name,pair,arm,(unsigned long long)reps,(unsigned long long)elapsed,(unsigned long long)want);fflush(stdout);}
 }
 assert(fgetc(fp)==EOF&&fclose(fp)==0);return 0;
}
