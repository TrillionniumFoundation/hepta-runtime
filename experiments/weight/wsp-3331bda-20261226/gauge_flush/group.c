/* Population statistics only. HIA determines the actual domain predicates. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <immintrin.h>

typedef int64_t I;
typedef uint32_t W;
typedef struct {
    I (*bucket)(I,I,I,I,I,I,I);
    I (*done)(I,I,I);
    I (*weights)(I,I,I,I);
    I (*lattice)(I,I);
} API;
enum { MAXCOL=1048576 };
#define MAXN (UINT64_C(1)<<44)
#define ABS_WORD UINT32_C(2147483647)
typedef struct { W bits,hi; I count; } Bin;

static int one_group(const API *f,const W *x,size_t n,size_t stride,
                     I env,int robust,I *checks){
    Bin b[256]={0};
    for(size_t i=0;i<n;i++){
        W a=x[i*stride]&ABS_WORD;
        Bin *v=&b[a>>23];
        v->bits|=a;
        if(a>v->hi)v->hi=a;
        v->count++;
    }
    I seen=0;
    for(I e=0;e<256;e++){
        if(!b[e].count)continue;
        seen=f->bucket(env,e,b[e].bits,b[e].hi,b[e].count,seen,robust);
        (*checks)++;
        if(seen<0)return (int)seen;
    }
    return f->done((I)n,seen,(I)n)==1?0:-7;
}

int gf_scan(const API *f,const W *x,size_t n,const I *env,size_t cols,
            int robust,int method,I *checks){
    if(!f||!x||!env||!checks||!n||n>MAXN||!cols||cols>MAXCOL||n%cols||
       robust<0||robust>1||method<0||method>2)return -7;
    *checks=0;
    int common=1;
    for(size_t j=1;j<cols;j++){
        if(env[j]!=env[0]){common=0;break;}
    }
    size_t groups=common?1:cols;
    size_t size=n/groups;
    if(method==1||(method==2&&size>=64)){
        for(size_t j=0;j<groups;j++){
            int rc=one_group(f,x+j,size,groups,env[j],robust,checks);
            if(rc)return rc;
        }
        return 0;
    }
    I seen=0;
    for(size_t i=0;i<n;i++){
        W a=x[i]&ABS_WORD;
        seen=f->bucket(env[i%groups],a>>23,a,a,1,seen,robust);
        (*checks)++;
        if(seen<0)return (int)seen;
    }
    return f->done((I)n,seen,(I)n)==1?0:-7;
}

static int parameters(const API *f,const W *x,size_t n){
    W low=ABS_WORD,high=0;
    size_t i=0;
    for(;i<n;i++){
        W a=x[i]&ABS_WORD;
        if(a&&a<low)low=a;
        if(a>high)high=a;
    }
    return (int)f->weights(low,high,(I)n,(I)i);
}

/* Validate the exact parent buffers, including all biases and each actual
   propagated row span. No recomputation from a separately supplied profile. */
int gf_layer(const API *f,const W *a,const W *b,size_t n,
             const W *u,const W *v,size_t bias,
             const I *dst,size_t m,const I *trace,size_t size,I *where){
    if(!f||!a||!b||!n||n>MAXN||!dst||!m||m>MAXCOL||!trace||size!=4*m||!where||
       (bias&&(bias!=m||!u||!v))||(!bias&&(u||v)))return -7;
    *where=-1;
    const W *buf[4]={a,b,u,v};
    for(int i=0;i<(bias?4:2);i++){
        int status=parameters(f,buf[i],i<2?n:bias);
        if(status!=1)return status;
    }
    for(size_t j=0;j<m;j++){
        int status=(int)f->lattice(trace[4*j+2],dst[j]);
        if(status!=1){*where=(I)j;return status;}
    }
    return 0;
}

/* Only used in the separate synthetic probe process. No fused arithmetic.
   Preserve the original control word including the status flags. */
static __m128 as_float(W bits){
    return _mm_castsi128_ps(_mm_cvtsi32_si128((int)bits));
}
static W as_word(__m128 x){
    return (W)_mm_cvtsi128_si32(_mm_castps_si128(x));
}
int gf_sse(const W *a,size_t n,W b,const W *x,W *out){
    if(!a||!x||!out||n<1||n>64)return -1;
    _Alignas(16) unsigned char fx[512]={0};
    _fxsave(fx);
    W mask;
    memcpy(&mask,fx+28,4);
    if((mask&0x8040)!=0x8040)return -2;
    W saved=_mm_getcsr();
    for(int j=0;j<4;j++){
        W flags=0x1f80u|((j&1)?0x8000u:0u)|((j&2)?0x0040u:0u);
        _mm_setcsr(flags);
        volatile __m128 sum=_mm_setzero_ps();
        for(size_t i=0;i<n;i++){
            volatile __m128 aa=as_float(a[i]),xx=as_float(x[i]);
            volatile __m128 p=_mm_mul_ss(aa,xx);
            sum=_mm_add_ss(sum,p);
        }
        volatile __m128 res=_mm_mul_ss(sum,as_float(b));
        out[j*2]=as_word(sum);
        out[j*2+1]=as_word(res);
    }
    _mm_setcsr(saved);
    return _mm_getcsr()==saved?0:-3;
}
