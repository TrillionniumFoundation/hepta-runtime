/* Reuse the original directed arithmetic unchanged. */
#include "traverse.c"

/* Reflect the binomial variable, then compare after multiplying
   both sides by (alpha_denominator - 1). */
static Pair reduced(State *s,const I *k,int col,I m,int up){
    if(col==COLS)return mixture(s,k,m,up);
    if(k[col]<=N/2)return tail(s,k,col,m,up);
    if(m==D)return (Pair){zero,one};
    I back[COLS]={0};
    back[col]=N+1-k[col];
    Pair p=tail(s,back,col,D-m,up);
    Num scale=cast(s,s->f->alpha(col)-1);
    return (Pair){p.right,mul(s,p.left,scale,up)};
}

/* If every operand is rounded downward to r digits, the exact positive
   result is within a factor 1+2048*B^(1-r) of that approximation. */
static Num upper(State *s,Num z){
    if(!z.n)return z;
    int e=z.e+z.n+1-s->r;
    Num margin={1,e>0?e:0,{2048}};
    return add(s,z,margin,1);
}

static I rapid(State *s,const I *k,int col,I m,int mode,I *retry){
    s->r=mode?mode:5;
    Pair lo=reduced(s,k,col,m,0);
    Pair hi;
    if(mode==0){
        hi=reduced(s,k,col,m,1);
    }else{
        hi.left=upper(s,lo.left);
        hi.right=upper(s,lo.right);
    }
    I a=order(s,lo.left,hi.right),b=order(s,hi.left,lo.right);
    if(s->fail)return -4;
    I result=s->f->judge(col==COLS,a,b);
    if(result!=2)return result;
    (*retry)++;
    s->r=5;
    return decide(s,k,col,m);
}

I fast_point(const API *f,const I *k,size_t n,int col,I m,int mode,I *retry){
    if(!f||!k||n!=COLS||col<0||col>COLS||(mode!=0&&mode!=3&&mode!=4&&mode!=5)||
       m<=0||m>(col==COLS?6*D:D)||!retry)return -1;
    I prev=0;
    for(int j=0;j<COLS;j++){
        if(f->record(j,prev,k[j],0)!=0)return -2;
        prev=k[j];
    }
    State s={f,5,0,0,0};
    *retry=0;
    return rapid(&s,k,col,m,mode,retry);
}

I fast_audit(const API *f,const I *counts,size_t n,const I *p,size_t size,
             I *trace,size_t cap,int mode,I *retry){
    if(!f||!counts||!p||!trace||n!=84||size!=88||cap!=180||
       (mode!=0&&mode!=4&&mode!=5)||!retry)return -1;
    *retry=0;
    State s={f,5,0,0,0};
    I seen=0,endpoints=0;
    for(int row=0;row<4;row++){
        const I *k=counts+row*COLS;
        I prev=0;
        for(int col=0;col<=COLS;col++){
            int slot=row*22+col;
            I obs=col<COLS?k[col]:N;
            I m=p[slot];
            if(f->record(slot,prev,obs,m)!=(col==COLS))return -2;
            prev=obs;
            I left=m?rapid(&s,k,col,m,mode,retry):3;
            I right=rapid(&s,k,col,m+1,mode,retry);
            trace[endpoints++]=left;
            trace[endpoints++]=right;
            if(s.fail||left<0||right<0)return -4;
            seen=f->step(slot,seen,m,m+1,left,right);
            if(seen!=slot+1)return (left==2||right==2)?-5:-3;
        }
    }
    trace[176]=seen;
    trace[177]=endpoints;
    trace[178]=s.blocks;
    trace[179]=s.rounds;
    return f->done(seen,endpoints);
}
