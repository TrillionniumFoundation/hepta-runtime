/* x86_64 little-endian, C11. No files, global state, Python or model dependencies.
 * Calls the loaded HIA functions through the caller's per-instance API table. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <float.h>
#include <limits.h>
#include <fenv.h>
#include <xmmintrin.h>
#if !defined(__x86_64__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "x86_64 little endian required"
#endif
#if defined(__FAST_MATH__) || FLT_EVAL_METHOD != 0
#error "Require binary32 and binary64 with standard rounding"
#endif
_Static_assert(CHAR_BIT==8 && FLT_RADIX==2 && FLT_MANT_DIG==24 && DBL_MANT_DIG==53 &&
               sizeof(float)==4 && sizeof(double)==8,"IEEE binary32 and binary64 required");
typedef int64_t I;
typedef struct {
    I (*word)(I);
    I (*mac)(I,I,I,I,I);
    I (*carry)(I);
    I (*digit)(I,I);
    I (*compare)(I,I,I);
    I (*inside)(I,I,I);
    I (*mid)(I,I);
    I (*final)(I,I,I,I,I);
} API;
enum { R=65536, N=3584*1024, D=1<<20, L=40 };
enum { OK=0, DOMAIN=1, BASE=2, RAW=3, CHILD=4, BOUNDS=5, FP=6, WRITE=7 };
typedef I Vec[L];
typedef struct { int m; unsigned e; } Part;

static inline uint16_t load16(const unsigned char *src,size_t j) {
    uint16_t w;
    memcpy(&w,src+2*j,2);
    return w;
}
static inline uint32_t load32(const unsigned char *src,size_t j) {
    uint32_t w;
    memcpy(&w,src+4*j,4);
    return w;
}
static inline double exact(uint32_t w) {
    float x;
    memcpy(&x,&w,4);
    return (double)x;
}
static inline Part split(uint16_t w) {
    unsigned e=(w>>7)&255;
    int m=(w&127)+(e?128:0);
    return (Part){(w&32768)?-m:m,e?e-1:0};
}
static inline void put(Vec buckets, int m, unsigned e) {
    /* Signed contributions use multiplication to avoid left-shifting negatives. */
    buckets[e>>4]+=(I)m*((I)1<<(e&15));
}
static inline void raw_square(Vec buckets,uint32_t u) {
    unsigned e=(u>>23)&255, shift=e?2*(e-1):0;
    uint64_t m=(u&0x7fffffU)+(e?(1U<<23):0);
    uint64_t x=m*m<<(shift&15);
    unsigned j=shift>>4;
    for(unsigned i=0;i<4;i++)
        buckets[j+i]+=(x>>(16*i))&65535U;
}
static int reduce(const API *f,const Vec a,I m,const Vec b,I n,Vec out) {
    I carry=0;
    for(unsigned j=0;j<L;j++) {
        I x=f->mac(a[j],m,b?b[j]:0,n,carry);
        carry=f->carry(x);
        I v=f->digit(x,carry);
        if(v<0 || v>=R) return BOUNDS;
        out[j]=v;
    }
    return carry?BOUNDS:OK;
}
static I compare(const API *f,const Vec x,const Vec y) {
    I z=0;
    for(int j=0;j<L;j++)
        z=f->compare(z,x[j],y[j]);
    return z;
}
int rd_parent(const API *f,size_t count,const unsigned char *base,const unsigned char *dir,
              Vec parent,Vec raw) {
    if(!f || !base || !count || count>N || !parent || !raw) return DOMAIN;
    Vec bb={0},dd={0};
    for(size_t i=0;i<count;i++) {
        uint16_t w=load16(base,i);
        if((w&32640)==32640) return BASE;
        Part b=split(w);
        put(bb,b.m*b.m,2*b.e);
        if(dir) {
            uint32_t d=load32(dir,i);
            if((d&0x7f800000U)==0x7f800000U) return RAW;
            raw_square(dd,d);
        }
    }
    if(reduce(f,bb,1,0,0,parent) || reduce(f,dd,1,0,0,raw)) return BOUNDS;
    return OK;
}
/* Independently sum a readback, using a verified normalized parent B.
 * Form V^2-2*V*B for unequal words only, subtracting
 * B^2 for equal terms. Reinsert the normalized total B^2 during reduction. */
int rd_read(const API *f,size_t count,const unsigned char *base,const unsigned char *trial,
            const Vec parent,Vec delta,I *changed,I *order) {
    if(!f || !count || count>N || !base || !trial || !parent || !delta || !changed || !order)
        return DOMAIN;
    Vec bins={0},scaled;
    I changes=0;
    for(size_t i=0;i<count;i++) {
        uint16_t u=load16(base,i),v=load16(trial,i);
        if((u&32640)==32640) return BASE;
        if((v&32640)==32640) return CHILD;
        Part b=split(u),a=split(v);
        if(u==v) {
            put(bins,-b.m*b.m,2*b.e);
        } else {
            changes++;
            put(bins,a.m*a.m,2*a.e);
            put(bins,-2*a.m*b.m,a.e+b.e);
        }
    }
    if(reduce(f,bins,1,parent,1,delta) || reduce(f,delta,2500,0,0,scaled)) return BOUNDS;
    *changed=changes;
    *order=compare(f,scaled,parent);
    return OK;
}
/* Pre-store relative and absolute comparisons have distinct operands.
 * Compute k^2*T*2500 and 2^72*B as 40 unsigned digits. */
int rd_pre(const API *f,const Vec parent,const Vec raw,const Vec absolute,I k,I *relative,I *request) {
    if(!f || !parent || !raw || !absolute || !relative || !request || k<0 || k>D) return DOMAIN;
    Vec scaled,scaled2,cost,shifted={0},rhs;
    for(int j=0;j<L-4;j++) shifted[j+4]=parent[j];
    for(int j=L-4;j<L;j++) if(parent[j]) return BOUNDS;
    if(reduce(f,raw,k,0,0,scaled) || reduce(f,scaled,k,0,0,scaled2) ||
       reduce(f,scaled2,2500,0,0,cost) || reduce(f,shifted,256,0,0,rhs)) return BOUNDS;
    *relative=compare(f,cost,rhs);
    *request=compare(f,scaled2,absolute);
    return OK;
}
/* Round through binary32 using the host, then call HIA to round to BF16.
 * Reject non-nearest rounding and subnormal flushing. Save/restore exception state. */
int rd_write(const API *f,size_t count,const unsigned char *base,const unsigned char *dir,
             I k,unsigned char *out) {
    if(!f || !base || !dir || !out || !count || count>N || k<0 || k>D) return DOMAIN;
    if(fegetround()!=FE_TONEAREST || (_mm_getcsr() & (0x6000U|0x8040U))) return FP;
    fenv_t env;
    if(feholdexcept(&env)) return FP;
    int status=OK;
    double scale=(double)k*0x1p-20;
    for(size_t i=0;i<count;i++) {
        uint16_t b=load16(base,i);
        uint32_t d=load32(dir,i);
        if((b&32640)==32640) { status=BASE; break; }
        if((d&0x7f800000U)==0x7f800000U) { status=RAW; break; }
        double add=exact(d)*scale;
        double value=exact((uint32_t)b<<16)+add;
        if(value>FLT_MAX || value< -FLT_MAX) { status=WRITE; break; }
        float q=(float)value;
        uint32_t bits;
        memcpy(&bits,&q,4);
        I w=f->word(bits);
        if(w<0 || w>65535 || (w&32640)==32640) { status=WRITE; break; }
        uint16_t cast=(uint16_t)w;
        memcpy(out+2*i,&cast,2);
    }
    return fesetenv(&env)?FP:status;
}
