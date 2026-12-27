/* No proposed point argument. The table is published only after an independent
   five-digit two-direction recheck over all 88 brackets. */
#include "fast.c"
#include <string.h>

I solve_all(const API *f,const I *counts,size_t n,I *dst,size_t width,I *stats,size_t cap){
    if(!f||!counts||!dst||!stats||n!=84||width!=88||cap!=5)return -1;
    I candidate[88]={0},calls=0,retry=0,zeros=0;
    State s={f,5,0,0,0};
    for(int r=0;r<4;r++){
        I prev=0;
        for(int j=0;j<21;j++){
            I k=counts[21*r+j];
            if(f->record(22*r+j,prev,k,0)!=0)return -2;
            prev=k;
        }
    }
    for(int r=0;r<4;r++){
        const I *k=counts+21*r;
        for(int col=0;col<=21;col++){
            I low=0,high=col==21?6*D:D;
            calls++;
            if(rapid(&s,k,col,high,5,&retry)!=0||s.fail)return -3;
            while(high-low>1){
                I mid=(high+low)/2;
                I answer=rapid(&s,k,col,mid,5,&retry);
                calls++;
                if(s.fail||(answer!=0&&answer!=1))return -4;
                if(answer)low=mid;
                else high=mid;
            }
            zeros+=low==0;
            candidate[r*22+col]=low;
        }
    }
    I trace[180];
    if(audit(f,counts,n,candidate,88,trace,180,5)!=1)return -5;
    stats[0]=calls;
    stats[1]=retry;
    stats[2]=s.blocks;
    stats[3]=trace[178];
    stats[4]=zeros;
    memcpy(dst,candidate,sizeof(candidate));
    return 1;
}
