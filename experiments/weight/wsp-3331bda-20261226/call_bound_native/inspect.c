/* Test harness. Never used by either certificate gate. */
#include "fast.c"

static void expose(I *out,Num z){
    out[0]=z.n;out[1]=z.e;
    for(int i=0;i<R;i++)out[2+i]=i<z.n?z.a[i]:0;
}
static Num input(State *s,const I *v){
    if(v[0]<0||v[0]>s->r||v[1]<0||v[1]>CAP-R)return error(s);
    Num z={(int)v[0],(int)v[1],{0}};
    for(int i=0;i<z.n;i++){
        if(v[2+i]<0||v[2+i]>=B)return error(s);
        z.a[i]=(Word)v[2+i];
    }
    return z;
}
int arith(const API *f,int words,int op,const I *a,const I *b,I *out){
    if(!f||words<2||words>5||op<0||op>1||!a||!b||!out)return -1;
    State s={f,words,0,0,0};
    Num x=input(&s,a),y=input(&s,b);
    if(s.fail)return -2;
    for(int t=0;t<=1;t++){
        Num z=op?mul(&s,x,y,t):add(&s,x,y,t);
        if(s.fail)return -3;
        expose(out+7*t,z);
    }
    return 0;
}

int sides(const API *f,int words,const I *k,int col,I m,I *out){
    if(!f||words<3||words>5||!k||col<0||col>COLS||
       m<1||m>(col==COLS?6*D:D)||!out)return -1;
    I old=0;
    for(int j=0;j<COLS;j++){
        if(f->record(j,old,k[j],0)!=0)return -2;
        old=k[j];
    }
    State s={f,words,0,0,0};
    Pair p=reduced(&s,k,col,m,0),q=reduced(&s,k,col,m,1);
    expose(out,p.left);
    expose(out+7,p.right);
    expose(out+14,q.left);
    expose(out+21,q.right);
    expose(out+28,upper(&s,p.left));
    expose(out+35,upper(&s,p.right));
    return s.fail?-3:0;
}
