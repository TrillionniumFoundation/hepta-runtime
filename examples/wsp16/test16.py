"""Independent arithmetic, full-grid, positive-path and fail-closed native tests."""
from fractions import Fraction as F
from itertools import combinations
from pathlib import Path
import sys,json
import numpy as np
from engine import bind,simplex,require,preview,native_cuts,truth,Panel,choose,H,P,C,L,Q,I,MISS

def run(root):
    call=bind(root)
    seed=41671
    rng=np.random.default_rng(seed)
    result=dict(seed=seed)
    rejects=[]
    def reject(name,x,y,label):
        call(name,x,y,expect=1)
        rejects.append(label)

    # General projectors include negative ties and both sentinels.
    n=512
    h=np.sort(rng.integers(-5*H,5*H+1,(n,2,7),dtype=I),axis=2)
    h[:,1]=h[:,1,::-1]
    p=simplex(rng.dirichlet(np.ones(7),size=n),P)
    for i in range(32):
        h[i,0]=i-16;h[i,0,-1]+=1
        h[i,1]=-h[i,0]
        p[i]=[P//2,0,0,0,0,0,P//2]
    law=simplex(rng.dirichlet(np.ones(8),size=2),C)
    raw,cuts=native_cuts(call,law,h,p)
    for i in range(n):
        for j in range(2):
            dot=sum(int(x)*int(y)for x,y in zip(h[i,j],p[i]))
            require(round(F(dot,P))==raw[i,j],"rational raw score")
    # Exhaust every dose, checking all 7 inequality signs for 64 independent rows.
    doses=np.arange(L+1,dtype=I)
    for i in np.arange(0,n,8):
        weights=law[0,:,None]*(L-doses)+law[1,:,None]*doses
        off=h[i]@weights[1:]
        c,m=off+raw[i,:,None]*weights[0]
        cc,mc=off+h[i,:,-1,None]*weights[0]
        cm,mm=off+h[i,:,0,None]*weights[0]
        ref=np.stack([c,m,m-c,cc,mc-cc,mm,mm-cm])>0
        require(np.array_equal(ref,truth(cuts[i,:,None],doses)),"lattice mismatch")
    result.update(projection_tests=2*n,grid_predicates=64*7*(L+1))
    bad=np.r_[law.ravel(),h[0].ravel(),p[0]]
    for pos,value in [(0,-1),(8,C+1),(16,5*H+1),(17,-5*H-1),(-1,-1)]:
        trial=bad.copy();trial[pos]=value
        reject("cuts",trial,np.zeros(9,I),f"cuts {pos}")
    reject("cuts",bad[:-1],np.zeros(9,I),"cuts truncated")

    # Edits tested at the last word, where a streaming writer would already be dirty.
    a=law[0]*L
    for ix,val in [(16,-1),(17,L+1),(18,0),(18,9),(19,0),(15,C+1)]:
        hdr=np.r_[law.ravel(),0,L,8,1601]
        hdr[ix]=val
        t=a.copy()
        reject("patch",hdr,t,f"patch {ix}={val}")
        require(np.array_equal(t,a),"rejected write")
    stale=a.copy();stale[-1]+=1
    old=stale.copy()
    reject("patch",np.r_[law.ravel(),0,L,8,1601],stale,"stale last word")
    require(np.array_equal(stale,old),"partial write")
    class Injected(Exception):pass
    try:
        with preview(call,law,L)as words:
            saved=words
            require(np.array_equal(saved,law[1]*L),"candidate bytes")
            raise Injected()
    except Injected:pass
    require(np.array_equal(saved,a),"exception rollback")
    result["exception_rollback"]=True

    # Clipped continuation, signed half-ticks and holes. Exact fractions in the reference.
    n=2048
    game=rng.integers(-128*Q,128*Q+1,(n,4,3),dtype=I)
    game[:,:,0]=0
    for i in range(n):
        j,k=rng.choice(4,2,replace=False)
        game[i,j,0]=1;game[i,k,0]=-1
        if i%3==0:game[i,j,1:]=MISS
        if i<128:
            game[i,:,0]=[0,0,0,1]
            game[i,3,1:]=(i-64)*16+8
    out=call("settle",game,np.empty((n,4),I))
    for i,row in enumerate(game):
        cash=holes=low=high=0
        for sign,x,y in row[::-1]:
            r=int(x if sign==1 else y if sign==-1 else 0)
            if r==MISS:
                holes+=1;low=-4*Q;high=4*Q
            else:
                def utility(v):return max(-4*Q,min(4*Q,r+round(F(15*v,16))))
                cash+=r;low=utility(low);high=utility(high)
        require(out[i].tolist()==[cash,holes,low,high],"rational settlement")
    result.update(episodes=n,discount_half_ties=128)
    for pos,value in [((3,0),2),((3,1),MISS),((3,1),128*Q+1)]:
        x=game[0].copy();x[pos]=value
        reject("settle",x,np.empty(4,I),f"settle {pos}={value}")
    x=game[0].copy();x[:,0]=1
    reject("settle",x,np.empty(4,I),"three or more trades")

    # Enumerate each admissible date-deletion set independently.
    r=rng.integers(-100*Q,100*Q,(36,72,2),dtype=I)
    r[:,:,0]=np.repeat(np.arange(1,10),8)
    r[0,:,1]=-1;r[1,:,1]=1
    perms=[d for n in range(3)for d in combinations(range(1,10),n)]
    out=call("risk",r,np.empty((36,3),I))
    for i,row in enumerate(r):
        worst=min(sum(int(y)for x,y in row if x not in d) for d in perms)
        require(out[i].tolist()==[int(row[:,1].sum()),worst,9],"brute-force day deletion")
    result["deletion_cases"]=len(perms)*36
    r[0,10,0]=1
    reject("risk",r,np.empty((36,3),I),"unsorted day")

    cert=np.array([[1,17]+[H]*8,[0,17]+[-H]*8],dtype=I)
    require(call("witness",cert,np.empty(9,I)).tolist()==[0]*8+[17],"exact cancellation")
    for pos,value in [((0,0),0),((0,1),2**31),((1,1),16),((0,9),6*H+1)]:
        x=cert.copy();x[pos]=value
        reject("witness",x,np.empty(9,I),f"certificate {pos}")

    # Constructed operational success. Original center prior waits, raw model exercises twice.
    days=6
    idx=np.arange(days*4)
    adv=np.stack([np.linspace(-3,3,7),np.linspace(3,-3,7)])
    adv=np.broadcast_to(adv,(len(idx),2,2,7))
    prob=np.eye(7)[np.where(idx%2,0,6)]
    times=86400000*(1+idx//4)+idx%4
    pay=np.zeros((len(idx),3,2))
    pay[:,:,0]=np.where(idx%2,-2.,2.)[:,None]
    pay[:,:,1]=.1
    t=Panel(call,idx,adv,prob,times,pay)
    law=np.eye(8,dtype=I)[[4,0]]*C
    t.line(law)
    base=t.eval(0);win=t.eval(L)
    chosen,_,_=choose(call,[base,win])
    require(chosen[0]==1 and win["gain"]==12 and win["call"]==win["put"]==days,"positive path")
    result["positive_scenarios"]=win["gain"]
    require(choose(call,[win]*14001)[0][0]==0,"cross-batch stable tie")
    for key,value in [("r_gain",8*days),("r_cash",0),("r_ndu",0),("missing",1),
                      ("call",0),("put",0),("reach",0)]:
        bad={**win,key:value}
        require(choose(call,[bad])[0][0]==-1,"decision rule "+key)
    result["economic_rejections"]=7
    reject("action",np.zeros(8+128,I),np.empty(8,I),"bad law")
    reject("action",np.zeros(8+127,I),np.empty(8,I),"truncated tape")
    reject("choose16",np.zeros(9,I),np.empty(4,I),"invalid episode count")
    result["structural_rejections"]=len(rejects)
    result["tests"]=rejects
    return result

if __name__=="__main__":print(json.dumps(run(Path(sys.argv[1])),indent=2,sort_keys=True))
