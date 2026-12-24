#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <assert.h>
#include <dlfcn.h>
typedef uint64_t (*scan)(const uint8_t*,uint64_t);
static uint64_t now(clockid_t id){struct timespec t;assert(clock_gettime(id,&t)==0);return (uint64_t)t.tv_sec*1000000000ull+(uint64_t)t.tv_nsec;}
static uint64_t ref_count(const uint8_t *p,size_t n){uint64_t s=2;for(size_t i=0;i<n;i++){uint8_t b=p[i];s+=(b==8||b==9||b==10||b==12||b==13||b==34||b==92)?2:b<32?6:1;}return s;}
int main(int argc,char **argv){
 assert(argc==5);void *h[4];scan f[4];
 for(int a=0;a<4;a++){h[a]=dlopen(argv[a+1],RTLD_NOW|RTLD_LOCAL);if(!h[a]){fprintf(stderr,"%s\n",dlerror());return 1;}f[a]=(scan)dlsym(h[a],"json_string_size");assert(f[a]);}
 const size_t sizes[]={64,4096,1048576};const char* names[]={"safe_ascii","mixed","all_control","safe_utf8"};uint8_t *data=malloc(1048576);assert(data);
 for(int w=0;w<4;w++)for(int l=0;l<3;l++){
  size_t n=sizes[l],reps=(8u<<20)/n;
  for(size_t i=0;i<n;i++){
   if(w==0)data[i]=(uint8_t)('a'+i%26);
   else if(w==1)data[i]=(i%7==0)?34:(i%11==0)?0:(i%13==0)?92:(uint8_t)('a'+i%26);
   else if(w==2)data[i]=(uint8_t)(i%32);
   else data[i]=(i%2==0)?0xc3:0xa9;
  }
  uint64_t expected=ref_count(data,n);
  for(int a=0;a<4;a++)assert(f[a](data,n)==expected);
  for(int r=0;r<9;r++)for(int k=0;k<4;k++){
   int a=(r+k)%4;uint64_t cpu0=now(CLOCK_PROCESS_CPUTIME_ID),wall0=now(CLOCK_MONOTONIC);uint64_t sum=0;
   for(size_t j=0;j<reps;j++)sum+=f[a](data,n);
   uint64_t wall=now(CLOCK_MONOTONIC)-wall0,cpu=now(CLOCK_PROCESS_CPUTIME_ID)-cpu0;
   assert(sum==expected*reps);
   printf("%s,%zu,%d,%d,%zu,%llu,%llu,%llu\n",names[w],n,r,a,reps,(unsigned long long)cpu,(unsigned long long)wall,(unsigned long long)sum);
  }
 }
 free(data);for(int a=0;a<4;a++)assert(dlclose(h[a])==0);return 0;
}
