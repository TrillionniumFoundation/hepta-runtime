#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <dlfcn.h>
#include <time.h>
typedef uint64_t (*hiafn)(const void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t);
typedef uint64_t (*rustfn)(const void*,uint64_t);
static uint64_t ns(void){struct timespec t;assert(clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&t)==0);return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static void rd(FILE*f,void*b,size_t n){assert(fread(b,1,n,f)==n);}
static uint8_t wire[1<<20],copy[1<<20],arena[1<<20],work[1<<20],no[8],nw[4096];
int main(int argc,char**argv){assert(argc==6);void*h[3]={dlopen(argv[1],RTLD_LOCAL|RTLD_NOW),dlopen(argv[2],RTLD_LOCAL|RTLD_NOW),dlopen(argv[3],RTLD_LOCAL|RTLD_NOW)};assert(h[0]&&h[1]&&h[2]);hiafn f[2]={(hiafn)dlsym(h[0],"json_raw_stream_size"),(hiafn)dlsym(h[1],"json_raw_stream_size")};rustfn r=(rustfn)dlsym(h[2],"raw_json_size");assert(f[0]&&f[1]&&r);int round=atoi(argv[5]);FILE*fp=fopen(argv[4],"rb");assert(fp);
 uint8_t magic[8];uint64_t rows;rd(fp,magic,8);rd(fp,&rows,8);assert(!memcmp(magic,"HIASTRM1",8)&&rows==8);puts("round,case,triplet,arm,reps,ns,result");
 for(uint64_t j=0;j<rows;j++){char name[16];uint64_t y[5];rd(fp,name,16);rd(fp,y,40);uint64_t n=y[0],ac=y[1],ws=y[2],want=y[3],reps=y[4];assert(n<=sizeof(wire)&&ac<=sizeof(arena)&&ws<=sizeof(work)&&reps>0);rd(fp,wire,n);memcpy(copy,wire,n);
  for(int k=0;k<2;k++)assert(f[k](wire,n,arena,ac,work,ws,no,8,nw,4096)==want);assert(r(wire,n)==want);
  for(int pair=0;pair<9;pair++)for(int k=0;k<3;k++){int arm=((pair%2?2-k:k)+pair+round+(int)j)%3;uint64_t total=0,t=ns();if(arm<2){for(uint64_t z=0;z<reps;z++)total+=f[arm](wire,n,arena,ac,work,ws,no,8,nw,4096);}else{for(uint64_t z=0;z<reps;z++)total+=r(wire,n);}uint64_t elapsed=ns()-t;assert(total==want*reps&&!memcmp(wire,copy,n));printf("%d,%s,%d,%d,%llu,%llu,%llu\n",round,name,pair,arm,(unsigned long long)reps,(unsigned long long)elapsed,(unsigned long long)want);fflush(stdout);}
 }
 assert(fgetc(fp)==EOF&&fclose(fp)==0);return 0;
}
