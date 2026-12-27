/* Scalar HIA computes every value and the norm optimum. C handles addresses,
   layout, loop counts, scratch and immutable-source rollback. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <limits.h>

typedef int64_t I;
typedef uint32_t W;
typedef struct {
    I (*packet)(I);
    I (*deposit)(I,I,I);
    I (*flush)(I,I);
    I (*anchor)(I,I,I);
    I (*compare)(I,I,I);
    I (*choose)(I,I,I,I);
    I (*optimal)(I,I,I,I);
    I (*scale)(I,I);
    I (*match)(I,I,I,I);
    I (*done)(I,I,I,I,I,I);
} API;

enum { D=289, BAD=-32768, MAXN=16777216, MAXR=65536, RECORD=9 };
typedef struct { I d[D],head; } Energy;
typedef struct { size_t n,stride; const W *p; } Read;
typedef struct { size_t n,stride; W *p; } Write;

static int norm(const API *f,Read v,Energy *e){
    memset(e,0,sizeof(*e));
    for(size_t i=0;i<v.n;i++){
        I a=f->packet(v.p[i*v.stride]);
        if(a<0)return -2; /* non-finite */
        size_t pos=(size_t)a>>48;
        if(pos>253)return -3;
        for(I h=0;h<2;h++,pos+=12){
            e->d[pos]=f->deposit(e->d[pos],a,h);
            if(e->d[pos]<0)return -3;
        }
    }
    e->head=-1;
    I prev=0;
    for(I t=0;t<D;t++){
        prev=f->flush(e->d[t],prev);
        e->d[t]=prev;
        e->head=f->anchor(e->head,prev,t);
        if(e->head==BAD)return -3;
    }
    return e->head<0 ? -4:0;
}

static int plan(const API *f,const Read pair[2],I record[4],int change){
    Energy e[2];
    for(I s=0;s<2;s++){
        int rc=norm(f,pair[s],e+s);
        if(rc)return rc;
    }
    I a=e[0].head,b=e[1].head,c=0,count=0;
    for(I t=D-1;t>=0;t--){
        I x=t>a ? 0:e[0].d[a-t];
        I y=t>b ? 0:e[1].d[b-t];
        c=f->compare(c,x,y);
        count++;
    }
    I k=f->choose(a,b,c,count);
    if(k==BAD)return -5;
    if(change)k++;
    if(f->optimal(a,b,c,k)==BAD)return -5;
    record[0]=k;
    record[1]=a;
    record[2]=b;
    record[3]=c;
    return 0;
}

/* Probe fault codes only for test calls. All point to the last rank.
   1 = wrong integer, 2 = bit change, 3 = short count, 4 = bad inverse,
   5 = explicit veto after verified readback, 6 = partial staging,
   7 = corrupted restoration, 8 = foreign candidate compared bytewise. */
static int cycle(const API *f,Read src[2],Write work[2],Write undo[2],I *r,int fault){
    int status=plan(f,src,r,fault==1);
    if(status)return status;
    I k=r[0],wrote=0,read=0,restored=0;
    for(I s=0;s<2;s++){
        for(size_t i=0;i<src[s].n;i++){
            size_t j=i*src[s].stride;
            I next=f->scale(src[s].p[j],s ? -k:k);
            if(next==BAD)return -6;
            work[s].p[j]=(W)next;
            wrote++;
            if(fault==6 && wrote==1)return -10;
        }
    }
    if(fault==2)work[1].p[0]^=1;
    if(fault==8)work[0].p[0]^=UINT32_C(2147483648);
    for(I s=0;s<2;s++){
        for(size_t i=0;i<src[s].n;i++){
            size_t j=i*src[s].stride;
            I original=src[s].p[j];
            I expected=f->scale(original,s ? -k:k);
            I actual=work[s].p[j];
            I inverse=f->scale(actual,s ? k:-k);
            if(fault==4 && s==0 && i==0)inverse=-1;
            I x=f->match(original,expected,actual,inverse);
            if(x==BAD)return -7;
            read++;
            undo[s].p[j]=(W)x;
        }
    }
    if(fault==7)undo[0].p[0]^=1;
    Read verify[2];
    for(I s=0;s<2;s++){
        for(size_t i=0;i<src[s].n;i++){
            size_t j=i*src[s].stride;
            if(undo[s].p[j]!=src[s].p[j])return -11;
            restored++;
        }
        verify[s]=(Read){work[s].n,work[s].stride,work[s].p};
    }
    I now[4];
    if(plan(f,verify,now,0))return -8;
    if(fault==3)read--;
    if(f->done((I)src[0].n,(I)src[1].n,wrote,read,restored,now[0])==BAD)return -8;
    r[4]=wrote;
    r[5]=read;
    r[6]=restored;
    r[7]=now[0];
    r[8]=1;
    return fault==5 ? -9:0;
}

/* Buffers supplied by the Python wrapper are disjoint, aligned and length
   checked. Candidate and inverse each use a single A-then-B scratch region.
   Errors after a valid layout restore both scratch regions from the origin. */
int gn_batch(const API *f,const W *source,size_t total,W *candidate,size_t cap,
             W *restoration,size_t undo_cap,I *rows,size_t row_cap,
             size_t rank,size_t na,size_t nb,int transposed,int fault){
    if(!f||!source||!candidate||!restoration||!rows||!rank||rank>MAXR||
       !na||na>MAXN||!nb||nb>MAXN||transposed<0||transposed>1||fault<0||fault>8||
       total!=rank*(na+nb)||cap!=total||undo_cap!=total||row_cap!=rank*RECORD||
       candidate==source||restoration==source||restoration==candidate)return -1;
    memset(rows,0,row_cap*sizeof(I));
    size_t step=transposed ? 1:rank;
    for(size_t r=0;r<rank;r++){
        size_t a=r*na,b=rank*na+(transposed ? r*nb:r);
        Read src[2]={{na,1,source+a},{nb,step,source+b}};
        Write work[2]={{na,1,candidate+a},{nb,step,candidate+b}};
        Write undo[2]={{na,1,restoration+a},{nb,step,restoration+b}};
        int rc=cycle(f,src,work,undo,rows+r*RECORD,r+1==rank ? fault:0);
        if(rc){
            memcpy(candidate,source,total*sizeof(W));
            memcpy(restoration,source,total*sizeof(W));
            memset(rows,0,row_cap*sizeof(I));
            return rc;
        }
    }
    return 0;
}
