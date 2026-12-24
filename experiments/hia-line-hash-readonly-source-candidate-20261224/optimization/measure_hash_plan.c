#include <stdint.h>
#include <stddef.h>
#include <time.h>
typedef uint64_t (*hash_fn)(const uint8_t*, uint64_t);
static uint64_t now(void) {struct timespec t; if(clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t)) return 0;return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec;}
__attribute__((noinline)) uint64_t measure(hash_fn fn,const uint8_t *p,uint64_t n,uint64_t times,uint64_t *result) {
 uint64_t s=0,a=now();
 for(uint64_t i=0;i<times;i++) s+=fn(p,n);
 uint64_t b=now();*result=s;return b-a;
}
