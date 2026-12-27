/* Loop and storage for the scalar HIA program. The caller supplies disjoint
   typed arrays and dimensions. No floating-point operations appear here. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

typedef int64_t I;
typedef uint32_t W;
enum { MAX=1048576, UNIT=33554432, FLAG=2097152 };
typedef struct {
    I (*word)(I);
    I (*join)(I,I);
    I (*member)(I,I);
    I (*term)(I,I,I,I,I);
    I (*sum)(I,I,I);
    I (*gate)(I,I,I,I,I,I);
    I (*finish)(I,I,I,I);
} API;

int gc_profile(const API *f,const W *x,size_t nx,size_t width,I *env,size_t count,int locked){
    if(!f||!x||!env||!width||width>MAX||!nx||nx%width||count!=width||
       locked<0||locked>1)return -7;
    if(!locked)memset(env,0,width*sizeof(I));
    for(size_t i=0;i<nx;i++){
        I word=f->word(x[i]);
        if(word<0)return -1;
        size_t j=i%width;
        if(locked){
            if(f->member(env[j],word/UNIT)!=1)return -8;
        }else{
            env[j]=f->join(env[j],word/UNIT);
            if(env[j]<0)return -7;
        }
    }
    return 0;
}

/* All last-column biases are passed as an explicit pair with source
   exponent zero and value one. An absent bias has its own schema. */
int gc_layer(const API *f,const W *a,const W *b,size_t words,
             const W *bias_a,const W *bias_b,size_t biases,
             const I *env,const I *src,size_t n,const I *dst,size_t m,
             int strict,int final,I *out,size_t length){
    if(!f||!a||!b||!env||!src||!dst||!out||!n||n>MAX||!m||m>MAX||
       words!=m*n||length!=4*m||strict<0||strict>1||final<0||final>1)return -7;
    if((!biases&&(bias_a||bias_b)) || (biases&&(!bias_a||!bias_b||biases!=m)))return -7;
    size_t width=n+(biases!=0);
    I *terms=malloc(width*sizeof(I));
    if(!terms)return -9;
    int rc=0;
    for(size_t i=0;i<m;i++){
        I d=dst[i],span=0,total=0;
        size_t seen=0;
        out[4*i]=-1;
        for(size_t j=0;j<width;j++){
            I u=f->word(j<n?a[i*n+j]:bias_a[i]);
            I v=f->word(j<n?b[i*n+j]:bias_b[i]);
            if(u<0||v<0){rc=-1;goto done;}
            I z=f->term(u,v,j<n?src[j]:0,d,j<n?env[j]:328000);
            if(z<0){rc=z==-2?-2:-7;goto done;}
            terms[j]=z;
            span=f->join(span,z);
            if(span<0){rc=-7;goto done;}
        }
        for(size_t j=0;j<width;j++){
            total=f->sum(span,terms[j],total);
            if(total<0){rc=-7;goto done;}
            ++seen;
        }
        I rule=f->gate(span,total,(I)width,(I)seen,d,strict);
        if(rule<0){rc=rule < -6 ? -7:(int)rule;goto done;}
        I complete=f->finish((I)i+1,(I)i+1,final,d);
        if(complete!=1){rc=complete==-6?-6:-7;goto done;}
        out[4*i]=rule&(FLAG-1);
        out[4*i+1]=rule/FLAG;
        out[4*i+2]=span;
        out[4*i+3]=total;
    }
done:
    free(terms);
    return rc;
}
