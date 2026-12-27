/* C11 loop coordinator only. All score, transport and gate arithmetic uses HIA. */
#include <stddef.h>
#include <stdint.h>
#include <limits.h>

typedef int64_t I;
typedef struct {
    I (*feed)(I,I,I,I,I);
    I (*cover)(I,I,I,I);
    I (*knot)(I,I,I,I,I,I);
    I (*score)(I,I,I,I);
    I (*move)(I,I,I,I,I,I,I);
    I (*finish)(I,I,I,I,I,I,I);
    I (*merge)(I,I,I);
    I (*bound)(I,I,I,I);
    I (*verdict)(I,I,I,I,I,I,I,I);
} API;
typedef struct { I score,mass; } Item;
#define BAD (-INT64_C(8300000000000000000))
#define FIRST INT64_C(7500000000000000000)
enum { SUPPORT=54, RECORD=11 };
static const I radii[3]={0,30000000,150000000};

static int expectation(const API *f,const I *x,I n,I side,I cut,I v[3]) {
    Item rows[SUPPORT];
    for(I i=0;i<n;i++){
        I z=f->score(side,x[3*i],x[3*i+1],cut);
        if(z==BAD)return -1;
        I p=x[3*i+2],j=i;
        while(j>0 && (rows[j-1].score<z || (rows[j-1].score==z && rows[j-1].mass<p))){
            rows[j]=rows[j-1];
            --j;
        }
        rows[j]=(Item){z,p};
    }
    I prior=INT64_C(2300000000),bottom=rows[n-1].score,used=0;
    v[0]=v[1]=v[2]=0;
    for(I i=0;i<n;i++){
        for(int k=0;k<3;k++){
            v[k]=f->move(v[k],used,rows[i].mass,rows[i].score,prior,bottom,radii[k]);
            if(v[k]==BAD)return -2;
        }
        prior=rows[i].score;
        used+=rows[i].mass;
    }
    for(int k=0;k<3;k++){
        v[k]=f->finish(side,v[k],used,bottom,prior,n,n);
        if(v[k]==BAD)return -3;
    }
    return 0;
}

/* Each packet has [expected old count, expected new count, old count, new
   count, reach, triples...]. The caller must bind to independent exact inputs. */
int tv_batch(const API *f,const I *stream,size_t len,I *output,size_t size){
    if(!f||!stream||!output||size==0||size%RECORD!=0)return -1;
    size_t pos=0;
    for(size_t offset=0;offset<size;offset+=RECORD){
        if(len-pos<5)return -2;
        const I *x=stream+pos;
        const I a=x[2],b=x[3];
        if(a<1||a>SUPPORT||b<1||b>SUPPORT)return -3;
        size_t take=(size_t)(5+3*(a+b));
        if(take>len-pos)return -4;
        const I *rows[2]={x+5,x+5+3*a};
        I count[2]={a,b},feed[2]={0,0};
        for(int s=0;s<2;s++){
            for(I j=0;j<count[s];j++){
                const I *r=rows[s]+3*j;
                feed[s]=f->feed(feed[s],j,r[0],r[1],r[2]);
                if(feed[s]==BAD)return -5;
            }
        }
        I expected=f->cover(x[0],x[1],feed[0],feed[1]);
        if(expected==BAD)return -6;
        I seen=0;
        I best[3]={FIRST,FIRST,FIRST};
        for(int s=0;s<2;s++){
            for(I j=0;j<count[s];j++){
                I t=f->knot(a,b,seen,s,j,rows[s][3*j]);
                if(t==BAD)return -7;
                I old[3],newer[3];
                if(expectation(f,rows[0],a,0,t,old)||expectation(f,rows[1],b,1,t,newer))return -8;
                for(int k=0;k<3;k++){
                    best[k]=f->merge(best[k],old[k],newer[k]);
                    if(best[k]==BAD)return -9;
                }
                seen++;
            }
        }
        I *y=output+offset;
        y[0]=f->verdict(a,b,expected,seen,best[0],best[1],best[2],x[4]);
        if(y[0]==BAD)return -10;
        y[1]=seen;
        for(int k=0;k<3;k++){
            y[2+k]=best[k];
            y[5+2*k]=f->bound(a,b,best[k],-1);
            y[6+2*k]=f->bound(a,b,best[k],1);
            if(y[5+2*k]==BAD||y[6+2*k]==BAD)return -11;
        }
        pos+=take;
    }
    return pos==len?0:-12;
}
