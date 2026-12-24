#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <dlfcn.h>
#include <time.h>
typedef uint64_t (*fun)(const void*,uint64_t,const void*,uint64_t);
static uint64_t ns(void){struct timespec t;assert(clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&t)==0);return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static void rd(FILE *f,void *b,size_t n){assert(fread(b,1,n,f)==n);}
int main(int argc,char **argv){assert(argc==6);void *h[3]={dlopen(argv[1],RTLD_LOCAL|RTLD_NOW),dlopen(argv[2],RTLD_LOCAL|RTLD_NOW),dlopen(argv[3],RTLD_LOCAL|RTLD_NOW)};assert(h[0]&&h[1]&&h[2]);fun fn[3]={(fun)dlsym(h[0],"json_arena_size"),(fun)dlsym(h[1],"json_arena_size"),(fun)dlsym(h[2],"json_arena_size")};assert(fn[0]&&fn[1]&&fn[2]);int round=atoi(argv[5]);FILE *f=fopen(argv[4],"rb");assert(f);char magic[8];uint64_t rows;rd(f,magic,8);rd(f,&rows,8);assert(!memcmp(magic,"HIABENCH",8)&&rows==6);static uint8_t wire[1<<20],arena[1<<20],wc[1<<20],ac[1<<20];
 puts("round,case,pair,arm,reps,ns,result");
 for(uint64_t j=0;j<rows;j++){
  char name[16];uint64_t y[4];rd(f,name,16);rd(f,y,32);uint64_t n=y[0],a=y[1],want=y[2],reps=y[3];assert(n<=sizeof(wire)&&a<=sizeof(arena)&&reps>0);
  rd(f,wire,n);rd(f,arena,a);memcpy(wc,wire,n);memcpy(ac,arena,a);
  for(int k=0;k<3;k++)assert(fn[k](arena,a,wire,n)==want);
  for(int pair=0;pair<9;pair++)for(int k=0;k<3;k++){int arm=((pair%2?2-k:k)+pair+round+(int)j)%3;uint64_t total=0,t=ns();for(uint64_t z=0;z<reps;z++)total+=fn[arm](arena,a,wire,n);uint64_t elapsed=ns()-t;assert(total==want*reps);assert(!memcmp(wire,wc,n)&&!memcmp(arena,ac,a));printf("%d,%s,%d,%d,%llu,%llu,%llu\n",round,name,pair,arm,(unsigned long long)reps,(unsigned long long)elapsed,(unsigned long long)want);}
 }
 assert(fgetc(f)==EOF&&fclose(f)==0);return 0;
}
