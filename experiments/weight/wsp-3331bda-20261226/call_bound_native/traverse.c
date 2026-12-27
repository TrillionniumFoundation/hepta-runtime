/* Traversal over exact integer equations. The only truncation is outward. */
#include <stdint.h>
#include <stddef.h>
typedef int64_t I;
typedef uint32_t Word;
typedef struct {
    I (*block)(I,I,I,I,I,I,I);
    I (*sum)(I,I,I);
    I (*round)(I,I,I);
    I (*compare)(I,I,I);
    I (*alpha)(I);
    I (*coef)(I,I,I);
    I (*factor)(I,I,I);
    I (*judge)(I,I,I);
    I (*record)(I,I,I,I);
    I (*step)(I,I,I,I,I,I);
    I (*done)(I,I);
} API;

enum {R=5, CAP=1200, N=512, COLS=21, LOGB=30};
#define B (INT64_C(1)<<LOGB)
#define MASK (B-1)
#define D (INT64_C(1)<<40)
typedef struct {int n,e;Word a[R];} Num;
typedef struct {const API *f; int r,fail; I blocks,rounds;} State;
static const Num zero={0};
static const Num one={1,0,{1}};

static Num error(State *s){s->fail=1;return zero;}
static Num cast(State *s,I x){
    Num y={0};
    if(x<0||x>=B*B)return error(s);
    while(x){
        y.a[y.n++]=(Word)(x&MASK);
        x>>=LOGB;
    }
    return y;
}
static Word digit(const Num *x,int power){
    int i=power-x->e;
    return i>=0&&i<x->n?x->a[i]:0;
}

static Num trim(State *s,const Word *w,int n,int e,int up){
    while(n&&!w[n-1])n--;
    if(!n)return zero;
    if(e<0||e+n>CAP)return error(s);
    int cut=n>s->r?n-s->r:0;
    Num z={n-cut,e+cut,{0}};
    int sticky=0;
    for(int i=0;i<cut;i++)sticky|=w[i]!=0;
    if(sticky)s->rounds++;
    I carry=sticky;
    for(int i=0;i<z.n;i++){
        I v=w[i+cut];
        if(carry){
            v=s->f->round(v,carry,up);
            if(v<0||v>B)return error(s);
        }
        z.a[i]=(Word)(v&MASK);
        carry=v>>LOGB;
    }
    if(carry){
        if(z.e+z.n>=CAP)return error(s);
        z=(Num){1,z.e+z.n,{1}};
    }
    return z;
}

static Num add(State *s,Num x,Num y,int up){
    if(!x.n)return y;
    if(!y.n)return x;
    int ex=x.e+x.n,ey=y.e+y.n;
    int low=x.e<y.e?x.e:y.e;
    int n=(ex>ey?ex:ey)-low;
    if(n<=0||n>CAP)return error(s);
    Word w[CAP+1];
    I c=0;
    for(int i=0;i<n;i++){
        I v=s->f->sum(digit(&x,i+low),digit(&y,i+low),c);
        if(v<0||v>=2*B)return error(s);
        w[i]=(Word)(v&MASK);c=v>>LOGB;
    }
    w[n]=(Word)c;
    return trim(s,w,n+1,low,up);
}

/* At most five terms per diagonal, in one or two three-term HIA calls. */
static Num mul(State *s,Num x,Num y,int up){
    if(!x.n||!y.n)return zero;
    Word w[2*R];
    I carry=0;
    int n=x.n+y.n-1;
    for(int i=0;i<n;i++){
        int left=i>=y.n?i-y.n+1:0,right=i<x.n?i:x.n-1;
        I t=carry;
        for(int j=left;j<=right;j+=3){
            t=s->f->block(x.a[j],y.a[i-j],j+1<=right?x.a[j+1]:0,
                   j+1<=right?y.a[i-j-1]:0,j+2<=right?x.a[j+2]:0,
                   j+2<=right?y.a[i-j-2]:0,t);
            if(t<0)return error(s);
            s->blocks++;
        }
        w[i]=(Word)(t&MASK);
        carry=t>>LOGB;
    }
    if(carry>=B)return error(s);
    w[n]=(Word)carry;
    return trim(s,w,n+1,x.e+y.e,up);
}
static Num power(State *s,Num x,int n,int up){
    Num y=one;
    while(n>0){
        if(n&1)y=mul(s,y,x,up);
        n>>=1;
        if(n)x=mul(s,x,x,up);
    }
    return y;
}

static I order(State *s,Num a,Num b){
    int x=a.n+a.e,y=b.n+b.e;
    I c=s->f->compare(x,y,0);
    for(int i=1;!c&&i<=s->r;i++){
        c=s->f->compare(digit(&a,x-i),digit(&b,y-i),c);
    }
    if(c< -1||c>1)s->fail=1;
    return c;
}

typedef struct {Num left,right;} Pair;
static Pair tail(State *s,const I *k,int j,I m,int up){
    I a=s->f->alpha(j);
    Num f=one,p=one,t=one;
    if(!k[j])return (Pair){zero,one};
    for(int i=1;i<k[j];i++){
        t=mul(s,t,cast(s,s->f->coef(m,i,1)),up);
        Num w=mul(s,p,cast(s,s->f->coef(m,i,0)),up);
        p=add(s,w,t,up);
        f=mul(s,f,cast(s,i),up);
    }
    Num q=power(s,cast(s,s->f->coef(m,1,0)),N-(int)k[j]+1,up);
    Num lhs=mul(s,mul(s,p,q,up),cast(s,a),up);
    const Num dn={1,40*N/LOGB,{1u<<(40*N%LOGB)}};
    Num rhs=mul(s,mul(s,f,cast(s,a-1),up),dn,up);
    return (Pair){lhs,rhs};
}

static Pair mixture(State *s,const I *k,I m,int up){
    Num total=zero;
    for(int i=0;i<=12;i++){
        Num term=one;
        int prev=0;
        for(int j=0;j<=COLS;j++){
            int end=j==COLS?N:(int)k[j];
            if(end>prev){
                Num x=cast(s,s->f->factor(m,i,j));
                Num part=power(s,x,end-prev,up);
                term=mul(s,term,part,up);
            }
            prev=end;
        }
        total=add(s,total,term,up);
    }
    Num q=power(s,cast(s,4096*m),N,up);
    return (Pair){total,mul(s,q,cast(s,26000),up)};
}

static I decide(State *s,const I *k,int col,I m){
    int mix=col==COLS;
    Pair lo=mix?mixture(s,k,m,0):tail(s,k,col,m,0);
    Pair hi=mix?mixture(s,k,m,1):tail(s,k,col,m,1);
    I a=order(s,lo.left,hi.right),b=order(s,hi.left,lo.right);
    if(s->fail)return -4;
    return s->f->judge(mix,a,b);
}

/* Single positive statistic for diagnostic checks. 2 means inconclusive. */
I point(const API *f,const I *k,size_t n,int col,I m,int words){
    if(!f||!k||n!=COLS||col<0||col>COLS||words<2||words>R||
       m<=0||m>(col==COLS?6*D:D))return -1;
    I prev=0;
    for(int j=0;j<COLS;j++){
        if(f->record(j,prev,k[j],0)!=0)return -2;
        prev=k[j];
    }
    State s={f,words,0,0,0};
    return decide(&s,k,col,m);
}

/* Counts and proposals are separate, in row-major order.
   No early success. A sentinel denotes the lower endpoint at zero. */
I audit(const API *f,const I *counts,size_t n,const I *p,size_t size,
        I *trace,size_t cap,int words){
    if(!f||!counts||!p||!trace||n!=84||size!=88||cap!=180||
       words<2||words>R)return -1;
    State s={f,words,0,0,0};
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
            I left=m?decide(&s,k,col,m):3;
            I right=decide(&s,k,col,m+1);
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
