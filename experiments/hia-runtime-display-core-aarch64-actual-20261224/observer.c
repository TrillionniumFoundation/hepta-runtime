#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <assert.h>
extern uint64_t display_render_line(uint64_t,const void*,uint64_t,void*,uint64_t);
extern uint64_t line_id_render(uint64_t,const void*,uint64_t,void*,uint64_t);
extern uint64_t line_hash_bytes(const void*,uint64_t);
extern uint32_t strict_status(int64_t,uint64_t),clamped_status(int64_t,uint64_t);
extern uint64_t strict_value(int64_t,uint64_t),clamped_value(int64_t,uint64_t);
extern uint64_t range_first(uint64_t,uint64_t,int64_t),range_last(uint64_t,uint64_t,int64_t),range_status(uint64_t,uint64_t,int64_t),range_marker(uint64_t,uint64_t,int64_t);
extern uint64_t smart_status(uint64_t,uint64_t),smart_head(uint64_t,uint64_t),smart_tail(uint64_t,uint64_t),smart_hidden(uint64_t,uint64_t);
typedef uint64_t (*render_fn)(uint64_t,const void*,uint64_t,void*,uint64_t);
static void check_limit(int which,rlim_t limit){
 struct rlimit x={limit,limit},now;
 assert(setrlimit(which,&x)==0&&getrlimit(which,&now)==0&&now.rlim_cur==limit&&now.rlim_max==limit);
}
static void exact_read(FILE *f,void *buf,size_t n){assert(fread(buf,1,n,f)==n);}
static int64_t signed_bits(uint64_t x){int64_t y;memcpy(&y,&x,8);return y;}
static void check_render(render_fn f,uint64_t index,const uint8_t *in,size_t len,const uint8_t *want,size_t n){
 assert(n>0&&n<=152);
 for(size_t k=0;k<3;k++){
  size_t cap=k==0?n-1:k==1?n:n+5;
  uint8_t out[180];memset(out,0xaa,sizeof(out));
  uint64_t z=f(index,in,len,out+7,cap);
  if(k==0){assert(z==0);for(size_t i=0;i<sizeof(out);i++)assert(out[i]==0xaa);}
  else{assert(z==n);assert(!memcmp(out+7,want,n));for(size_t i=0;i<7;i++)assert(out[i]==0xaa);for(size_t i=7+n;i<sizeof(out);i++)assert(out[i]==0xaa);}
 }
}
int main(int argc,char **argv){
 assert(argc==5);
 check_limit(RLIMIT_CPU,10);check_limit(RLIMIT_AS,256UL<<20);check_limit(RLIMIT_STACK,8UL<<20);
 check_limit(RLIMIT_FSIZE,16UL<<20);check_limit(RLIMIT_NOFILE,32);check_limit(RLIMIT_CORE,0);
 assert(prctl(PR_SET_DUMPABLE,0)==0&&prctl(PR_GET_DUMPABLE)==0);
 puts("READY exact guest caps");fflush(stdout);assert(getchar()=='Y');
 size_t file_offset=(size_t)strtoull(argv[2],NULL,10),text_len=(size_t)strtoull(argv[3],NULL,10),symbol_offset=(size_t)strtoull(argv[4],NULL,10);
 assert(text_len>0&&text_len<=65536&&symbol_offset<text_len&&file_offset<(1UL<<24));
 static uint8_t linked_text[65536];
 FILE *self=fopen(argv[0],"rb");assert(self&&fseek(self,(long)file_offset,SEEK_SET)==0);exact_read(self,linked_text,text_len);assert(fclose(self)==0);
 const uint8_t *mapped=(const uint8_t *)((uintptr_t)line_hash_bytes-symbol_offset);
 assert(!memcmp(mapped,linked_text,text_len));
 FILE *f=fopen(argv[1],"rb");assert(f);uint8_t magic[8];uint64_t rows;
 exact_read(f,magic,8);assert(!memcmp(magic,"HIA64DSP",8));exact_read(f,&rows,8);assert(rows==512);
 for(uint64_t j=0;j<rows;j++){
  uint64_t w[22];exact_read(f,w,sizeof(w));
  assert(w[1]<=128&&w[2]<=152&&w[3]<=23);
  uint8_t in[128],copy[128],expected[152],prefix[23];
  memset(in,0,sizeof(in));exact_read(f,in,(size_t)w[1]);memcpy(copy,in,sizeof(in));
  exact_read(f,expected,(size_t)w[2]);exact_read(f,prefix,(size_t)w[3]);
  assert(line_hash_bytes(in,w[1])==w[4]);
  check_render(display_render_line,w[0],in,(size_t)w[1],expected,(size_t)w[2]);
  check_render(line_id_render,w[0],in,(size_t)w[1],prefix,(size_t)w[3]);
  assert(!memcmp(in,copy,sizeof(in)));
  int64_t si=signed_bits(w[5]),end=signed_bits(w[12]);uint64_t total=w[6],start=w[11],maximum=w[13];
  assert(strict_status(si,total)==w[7]&&strict_value(si,total)==w[8]);
  assert(clamped_status(si,total)==w[9]&&clamped_value(si,total)==w[10]);
  assert(range_first(total,start,end)==w[14]&&range_last(total,start,end)==w[15]);
  assert(range_status(total,start,end)==w[16]&&range_marker(total,start,end)==w[17]);
  assert(smart_status(total,maximum)==w[18]&&smart_head(total,maximum)==w[19]);
  assert(smart_tail(total,maximum)==w[20]&&smart_hidden(total,maximum)==w[21]);
 }
 assert(fgetc(f)==EOF&&fclose(f)==0);assert(!memcmp(mapped,linked_text,text_len));
 printf("PASS rows=%llu native_calls=%llu short_no_write=%llu full_loaded_text_equal=1\n",(unsigned long long)rows,(unsigned long long)(rows*19),(unsigned long long)(rows*2));
 return 0;
}
