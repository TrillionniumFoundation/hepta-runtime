#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <assert.h>
extern uint64_t json_tree_size(const void*,uint64_t);
static void check_limit(int which,rlim_t limit){
 struct rlimit x={limit,limit},now;
 assert(setrlimit(which,&x)==0&&getrlimit(which,&now)==0&&now.rlim_cur==limit&&now.rlim_max==limit);
}
static void exact_read(FILE *f,void *buf,size_t n){assert(fread(buf,1,n,f)==n);}
int main(int argc,char **argv){
 assert(argc==5);
 check_limit(RLIMIT_CPU,10);check_limit(RLIMIT_AS,256UL<<20);check_limit(RLIMIT_STACK,8UL<<20);
 check_limit(RLIMIT_FSIZE,16UL<<20);check_limit(RLIMIT_NOFILE,32);check_limit(RLIMIT_CORE,0);
 assert(prctl(PR_SET_DUMPABLE,0)==0&&prctl(PR_GET_DUMPABLE)==0);
 puts("READY exact guest caps");fflush(stdout);assert(getchar()=='Y');
 size_t file_offset=(size_t)strtoull(argv[2],NULL,10),text_len=(size_t)strtoull(argv[3],NULL,10),symbol_offset=(size_t)strtoull(argv[4],NULL,10);
 assert(text_len>0&&text_len<=262144&&symbol_offset<text_len&&file_offset<(1UL<<24));
 static uint8_t linked_text[262144];
 FILE *self=fopen(argv[0],"rb");assert(self&&fseek(self,(long)file_offset,SEEK_SET)==0);exact_read(self,linked_text,text_len);assert(fclose(self)==0);
 const uint8_t *mapped=(const uint8_t *)((uintptr_t)json_tree_size-symbol_offset);
 assert(!memcmp(mapped,linked_text,text_len));
 FILE *f=fopen(argv[1],"rb");assert(f);uint8_t magic[8];uint64_t rows;
 exact_read(f,magic,8);assert(!memcmp(magic,"HIA64F64",8));exact_read(f,&rows,8);assert(rows==15797);
 uint64_t refused=0;
 static uint8_t data[1<<20],copy[1<<20];
 for(uint64_t j=0;j<rows;j++){
  uint64_t length,want;exact_read(f,&length,8);exact_read(f,&want,8);assert(length<=sizeof(data)&&want<=UINT32_MAX);
  exact_read(f,data,(size_t)length);memcpy(copy,data,(size_t)length);
  uint64_t got=json_tree_size(data,length);assert(got==want&&!memcmp(data,copy,(size_t)length));
  refused+=(got==UINT32_MAX);
 }
 assert(fgetc(f)==EOF&&fclose(f)==0);assert(!memcmp(mapped,linked_text,text_len));
 printf("PASS rows=%llu native_calls=%llu refusals=%llu full_loaded_text_equal=1\n",(unsigned long long)rows,(unsigned long long)rows,(unsigned long long)refused);
 return 0;
}
