/* C11 host entry for the first HIA gate. Trusted adapter plan, row-major [49].
 * Return 0..6 for a proved winner, -1 to abstain, -2 for invalid input.
 * The bit interpretation assumes IEC 60559 binary32/64 with integer byte order.
 * No floating arithmetic, allocation or compiler-specific wide integer extension. */
#ifndef CHANNEL_GUARD_H
#define CHANNEL_GUARD_H
#include <stdint.h>
#include <string.h>
#include <float.h>
_Static_assert(sizeof(float)==4 && sizeof(double)==8 && FLT_RADIX==2 &&
               FLT_MANT_DIG==24 && DBL_MANT_DIG==53, "binary32 and binary64");
#define CG7 int64_t,int64_t,int64_t,int64_t,int64_t,int64_t,int64_t
extern int64_t cg_edge(int64_t,int64_t,int64_t);
extern int64_t cg_box(CG7,CG7,int64_t,int64_t);
extern int64_t cg_winner(CG7,CG7,int64_t);
#undef CG7

/* 2176 bits. In units of 2^-1074, (sum of 7 binary64 values) << 24
 * needs at most 2125 bits. Each operation stays in that range. */
typedef struct { uint32_t w[68]; } cg_big;
typedef struct { int64_t n[7],tv; } cg_encoded;

static inline int cg_cmp(const cg_big *a,const cg_big *b){
    for(int i=67;i>=0;--i) if(a->w[i]!=b->w[i]) return a->w[i]>b->w[i]?1:-1;
    return 0;
}
static inline void cg_add(cg_big *a,const cg_big *b){
    uint64_t carry=0;
    for(int i=0;i<68;++i){
        uint64_t v=(uint64_t)a->w[i]+b->w[i]+carry;
        a->w[i]=(uint32_t)v;
        carry=v>>32;
    }
}
static inline void cg_sub(cg_big *a,const cg_big *b){
    uint64_t borrow=0;
    for(int i=0;i<68;++i){
        uint64_t v=(uint64_t)a->w[i]-b->w[i]-borrow;
        a->w[i]=(uint32_t)v;
        borrow=v>>63;
    }
}
static inline cg_big cg_shl(cg_big a,unsigned k){
    uint64_t carry=0;
    for(int i=0;i<68;++i){
        uint64_t v=((uint64_t)a.w[i]<<k)|carry;
        a.w[i]=(uint32_t)v;
        carry=v>>32;
    }
    return a;
}
static inline int64_t cg_quot(cg_big *a,const cg_big *d,int top){
    int64_t q=0;
    for(int k=top;k>=0;--k){
        cg_big v=cg_shl(*d,(unsigned)k);
        if(cg_cmp(a,&v)>=0){
            cg_sub(a,&v);
            q+=INT64_C(1)<<k;
        }
    }
    return q;
}

static inline int cg_encode(const void *row,int bytes,cg_encoded *out){
    if(!row || !out || (bytes!=4 && bytes!=8)) return -2;
    cg_big r[7]={0},sum={{0}},zero={{0}},positive={{0}};
    const int frac=bytes==4?23:52;
    const int mask=bytes==4?255:2047;
    for(int i=0;i<7;++i){
        uint64_t bits=0;
        const unsigned char *p=(const unsigned char *)row+bytes*i;
        if(bytes==4){
            uint32_t v;
            memcpy(&v,p,4);
            bits=v;
        }else{
            memcpy(&bits,p,8);
        }
        int exp=(int)((bits>>frac)&mask);
        uint64_t sig=bits&((UINT64_C(1)<<frac)-1);
        if(exp==mask || ((bits>>(bytes*8-1)) && (exp||sig))) return -2;
        if(exp) sig|=UINT64_C(1)<<frac;
        int shift=exp?exp-1:0;
        for(int k=0;k<=frac;++k){
            if((sig>>k)&1) r[i].w[(shift+k)/32]|=UINT32_C(1)<<((shift+k)%32);
        }
        cg_add(&sum,r+i);
    }
    if(!cg_cmp(&sum,&zero)) return -2;
    int64_t left=INT64_C(1)<<24;
    int used[7]={0};
    for(int i=0;i<7;++i){
        r[i]=cg_shl(r[i],24);
        out->n[i]=cg_quot(r+i,&sum,24);
        left-=out->n[i];
    }
    if(left<0 || left>6) return -2;
    for(int j=0;j<left;++j){
        int best=-1;
        for(int i=0;i<7;++i)
            if(!used[i] && (best<0 || cg_cmp(r+i,r+best)>0)) best=i;
        used[best]=1;
        out->n[best]++;
    }
    for(int i=0;i<7;++i) if(!used[i]) cg_add(&positive,r+i);
    positive=cg_shl(positive,8);
    out->tv=cg_quot(&positive,&sum,10);
    out->tv+=(cg_cmp(&positive,&zero)!=0);
    return 0;
}

#define CG_ARGS(x) (x)[0],(x)[1],(x)[2],(x)[3],(x)[4],(x)[5],(x)[6]
static inline int cg_fast(const void *row,int bytes,const int64_t q[49],const int64_t b[49]){
    cg_encoded u;
    if(!q || !b || cg_encode(row,bytes,&u)) return -2;
    const int64_t unit=INT64_C(1)<<59;
    int64_t result[2][7];
    for(int i=0;i<7;++i){
        int64_t sum=0;
        for(int j=0;j<7;++j){
            int k=7*i+j;
            if(q[k]<1 || q[k]>=(INT64_C(1)<<23) || b[k]<0 || b[k]>(INT64_C(1)<<18)) return -2;
            sum+=q[k];
        }
        if(sum!=(INT64_C(1)<<23)) return -2;
    }
    for(int s=0;s<2;++s) for(int j=0;j<7;++j){
        int64_t side=2*s-1;
        int64_t edges[7];
        for(int i=0;i<7;++i){
            int k=7*i+j;
            edges[i]=cg_edge(q[k],b[k],side);
            if(edges[i]<0 || edges[i]>(INT64_C(1)<<27)) return -2;
        }
        int64_t v=cg_box(CG_ARGS(u.n),CG_ARGS(edges),u.tv,side);
        if(v<0 || v>unit) return -2;
        result[s][j]=v;
    }
    int64_t label=cg_winner(CG_ARGS(result[0]),CG_ARGS(result[1]),unit);
    return label>=-1 && label<=6 ? (int)label : -2;
}
#undef CG_ARGS

static inline int cg_fast32(const float row[7],const int64_t q[49],const int64_t bound[49]){
    return cg_fast(row,4,q,bound);
}
static inline int cg_fast64(const double row[7],const int64_t q[49],const int64_t bound[49]){
    return cg_fast(row,8,q,bound);
}
#endif
