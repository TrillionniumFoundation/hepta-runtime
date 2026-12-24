#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <dlfcn.h>
#include <time.h>
#include "plan_table.h"
typedef uint64_t (*h7)(const void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t,void*,uint64_t);
typedef uint32_t (*rustfn)(const void*,uint64_t,void*,uint64_t);
static h7 f[5];static rustfn r;
static uint64_t ns(void){struct timespec t;assert(clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&t)==0);return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static void rd(FILE*f,void*b,size_t n){assert(fread(b,1,n,f)==n);}
static uint8_t arena[1<<20],work[1<<20],stage[1<<20],out[1<<20],no[24],nw[4096];
struct row{char name[16];uint64_t n,ac,ws,sc,want,reps;uint8_t*wire,*expected;};
static int chosen(const char*name){for(size_t i=0;i<sizeof(plan)/sizeof(plan[0]);i++)if(!strcmp(name,plan[i].name))return plan[i].arm;abort();}
static uint64_t one(const struct row*x,int arm){int concrete=arm==0?chosen(x->name):arm==1?0:arm==2?3:arm==3?4:5;
 uint64_t got=concrete==5?r(x->wire,x->n,out,x->want):f[concrete](x->wire,x->n,out,x->want,stage,x->sc,arena,x->ac,work,x->ws,no,24,nw,4096);
 assert(got==x->want&&!memcmp(out,x->expected,got));return got;}
int main(int argc,char**argv){
 assert(argc==9);void*h[6];for(int i=0;i<6;i++){h[i]=dlopen(argv[i+1],RTLD_LOCAL|RTLD_NOW);assert(h[i]);if(i<5){f[i]=(h7)dlsym(h[i],"json_canonical_staged");assert(f[i]);}}r=(rustfn)dlsym(h[5],"canonical_reference");assert(r);
 int round=atoi(argv[8]);FILE*fp=fopen(argv[7],"rb");assert(fp);uint8_t magic[8];uint64_t rows;rd(fp,magic,8);rd(fp,&rows,8);assert(!memcmp(magic,"HIAGLOB1",8)&&rows==13);
 struct row x[13];uint64_t expected_total=0,callcount=0;
 for(uint64_t j=0;j<rows;j++){uint64_t y[6];rd(fp,x[j].name,16);rd(fp,y,48);x[j].n=y[0];x[j].ac=y[1];x[j].ws=y[2];x[j].sc=y[3];x[j].want=y[4];x[j].reps=y[5];assert(y[0]<=1<<20&&y[1]<=sizeof(arena)&&y[2]<=sizeof(work)&&y[3]<=sizeof(stage)&&y[4]<=sizeof(out)&&y[5]>0);
 x[j].wire=malloc(y[0]);x[j].expected=malloc(y[4]);assert(x[j].wire&&x[j].expected);rd(fp,x[j].wire,y[0]);rd(fp,x[j].expected,y[4]);expected_total+=y[4]*y[5];callcount+=y[5];for(int arm=0;arm<5;arm++)assert(one(&x[j],arm)==y[4]);}
 assert(fgetc(fp)==EOF&&fclose(fp)==0);
 puts("round,pair,arm,calls,ns,bytes");
 for(int pair=0;pair<7;pair++)for(int k=0;k<5;k++){int arm=((pair%2?4-k:k)+pair+round)%5;uint64_t total=0,t=ns();
 for(uint64_t j=0;j<rows;j++){struct row *a=&x[(j+(uint64_t)(pair*3+round))%rows];for(uint64_t z=0;z<a->reps;z++)total+=one(a,arm);}
 uint64_t elapsed=ns()-t;assert(total==expected_total);printf("%d,%d,%d,%llu,%llu,%llu\n",round,pair,arm,(unsigned long long)callcount,(unsigned long long)elapsed,(unsigned long long)total);fflush(stdout);}
 for(uint64_t i=0;i<rows;i++){free(x[i].wire);free(x[i].expected);}return 0;
}
