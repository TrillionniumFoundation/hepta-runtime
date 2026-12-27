/* Read variable-width little-endian integer rows and call a native HIA table.
 * No loss arithmetic, budget decisions or model calls are implemented in C. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <limits.h>
#if !defined(__x86_64__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "This build requires x86_64 little endian"
#endif
_Static_assert(CHAR_BIT==8,"eight-bit byte required");
typedef int64_t I;
typedef struct {
    I (*step)(I,I,I,I,I);
    I (*status)(I,I);
    I (*mid)(I,I);
    I (*update)(I,I,I,I);
    I (*final)(I,I,I);
} Kernel;
enum { D=1048576, WIDTH=4 };
static inline uint16_t limb(const unsigned char *start,size_t i) {
    uint16_t v;
    memcpy(&v,start+2*i,2);
    return v;
}
static I check(const Kernel *op,const unsigned char *p,size_t n,I k) {
    I first=1,second=1;
    for(size_t i=0;i<n;i++) {
        first=op->step(first,limb(p,i),limb(p,n+i),limb(p,2*n+i),k);
        second=op->step(second,0,limb(p,3*n+i),limb(p,4*n+i),k);
        if(first<0 || second<0) return -1;
    }
    return op->status(first,second);
}
/* Either search or validate supplied grid points. Discard the entire result on error. */
int mix_many(const Kernel *op,const unsigned char *p,size_t bytes,size_t rows,
             const I *proposals,I *out,size_t slots) {
    if(!op || !p || !rows || !out || rows>SIZE_MAX/WIDTH || rows*WIDTH!=slots) return 1;
    for(size_t j=0;j<rows;j++) {
        if(bytes<4) return 2;
        uint32_t m;
        memcpy(&m,p,4);
        p+=4;
        bytes-=4;
        size_t n=m;
        if(!n || n>bytes/10) return 2;
        I lo=0,hi=D+1,rounds=0;
        if(proposals) {
            lo=proposals[j];
            if(lo<0 || lo>D) return 3;
        } else {
            while(hi-lo>1) {
                if(++rounds>21) return 4;
                I k=op->mid(lo,hi);
                if(k<=lo || k>=hi) return 4;
                I mask=check(op,p,n,k);
                I pair=op->update(lo,hi,k,mask);
                if(pair<0) return 4;
                lo=pair>>21;
                hi=pair&2097151;
                if(lo<0 || hi<=lo || hi>D+1) return 4;
            }
        }
        I now=check(op,p,n,lo);
        I after=lo==D?-1:check(op,p,n,lo+1);
        I result=op->final(lo,now,after);
        if(result<0 || result!=lo) return 5;
        out[4*j]=result;
        out[4*j+1]=after;
        out[4*j+2]=rounds;
        out[4*j+3]=(I)n;
        p+=10*n;
        bytes-=10*n;
    }
    return bytes?2:0;
}
