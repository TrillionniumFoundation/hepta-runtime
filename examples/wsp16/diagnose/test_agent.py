"""Public property checks and optional fault injection on the private endpoint."""
from pathlib import Path
import argparse,json
import numpy as np
import agent16 as a
from agent16 import C,H,Q,L,I,require

def reference(law,v,n,ca,pu,role,permit,bound,candidate,rho,tv):
    prior,target=law
    def extreme(w):
        return [sum(int(x)*y for x,y in zip(w,[40]+[max(-40,min(40,s*m-1))for m in (-130,-60,-20,0,20,60,130)]))
                for s in (1,-1)]
    bc,bp=extreme(prior);tc,tp=extreme(target)
    ordered=bool((v[:,0]==0).all() and (np.diff(v,axis=1)>=0).all())
    least=min(bc,bp)
    need=0 if least>=0 else (-1-least)//80+1
    spent=int(abs(prior-target).sum()//2)
    if role!=2 and role!=4:code={0:1,1:2,3:3,5:5}[role]
    elif not bound or not n:code=6
    elif not ordered:code=16
    elif (ca and bc<0)or(pu and bp<0):code=14
    elif role==4:code=4 if least<0 else 7
    elif least>=0:code=7
    elif need>tv or rho*least+(16-rho)*40*C+16<=0:code=8
    elif not permit:code=9
    elif not candidate:code=15
    elif (target*16<prior*rho).any()or any(target[4]<=target[0]+target[j]for j in (1,2,3,5,6,7)):code=10
    elif spent>tv:code=11
    elif min(tc,tp)<1:code=12
    else:code=13
    return [code,bc,bp,tc,tp,need,spent,int(ordered)]

def public(native):
    rng=np.random.default_rng(16031)
    roles=set()
    checks=0
    v0=np.zeros((4,3),I)
    base=np.array([0,0,0,0,C,0,0,0],I)
    tc=np.array([C//8,0,0,0,7*C//8,0,0,0],I)
    sealed=np.stack([base,tc])
    def compare(w,v,n=100,ca=0,pu=0,role=2,permit=1,bound=1,candidate=1,rho=13,tv=C):
        nonlocal checks
        x=np.r_[16031,role,permit,bound,candidate,rho,tv,n,ca,pu,w.ravel(),v.ravel()]
        result=native("route16",x)
        ref=reference(w,v,n,ca,pu,role,permit,bound,candidate,rho,tv)
        require(result==ref,"reference route mismatch")
        roles.add(result[0]);checks+=1
    for r in range(6):compare(sealed,v0,role=r)
    for edit in (dict(permit=0),dict(bound=0),dict(candidate=0),dict(rho=16),dict(ca=1),
                 dict(tv=C//16),dict(tv=0),dict(n=0)):
        compare(sealed,v0,**edit)
    compare(sealed[::-1],v0)
    compare(np.stack([base,base]),v0)
    compare(np.stack([base,np.eye(8,dtype=I)[1]*C]),v0)
    compare(sealed,v0+1)
    for _ in range(2048):
        w=np.stack([rng.multinomial(C,rng.dirichlet(np.ones(8)))for _ in range(2)])
        v=v0.copy();v[:,1:]=np.sort(rng.integers(0,H+1,(4,2)),axis=1)
        compare(w,v,rho=int(rng.integers(17)),tv=int(rng.integers(C+1)))
    require(roles==set(range(1,17)),"uncovered route")
    frame=np.r_[16031,2,1,1,1,13,C,100,0,0,sealed.ravel(),v0.ravel()]
    for index,value in ((0,0),(1,6),(2,2),(3,-1),(4,7),(5,17),(6,-1),(7,4093),
                        (8,101),(9,-1),(10,-1),(25,C+1),(37,4*H+1)):
        bad=frame.copy();bad[index]=value;native("route16",bad,1)
    native("route16",frame[:-1],1)
    for _ in range(1024):
        n=int(rng.integers(1,65))
        widths=np.sort(rng.integers(0,8*Q+1,n))[::-1]
        upper=int(rng.integers(-4*Q*n,4*Q*n+1))
        ceiling=int(rng.integers(0,4*Q*n+1))
        out=native("gap16",np.r_[upper,ceiling,widths])
        target=upper-ceiling+8*n
        k=next((j for j in range(n+1) if sum(map(int,widths[:j]))>target),-1)
        require(out==[target,int(widths.sum()),k,int((widths>0).sum())],"gap mismatch")
    for x in ([0,0],[0,0,2,3],[0,0,-1],[0,0,8*Q+1],[0,-1,0]):native("gap16",x,1)
    from causal16 import reconstruct,read_bit
    # The last price can alter the orientation threshold. This exact counterexample
    # triggers the escape rather than returning an incorrect compressed sign.
    m=np.array([220000,219978]+[220001]*22)
    tape=np.stack([np.arange(-23,1)*10000,m//2,m-m//2],axis=1)[None]
    state=np.array([reconstruct(tape[0])[0]])
    escape=read_bit(native,tape,state)
    require(state[0,1]==-1 and state[0,6]==1 and escape[0,6]==1,"counterexample not rejected")
    # The same code 3 admits three distinct pairs globally. One bit is therefore
    # insufficient without the escape. Two bits always suffice given that code.
    mid=np.array([m,[220000,220023]+[220000]*22,[220000,220023,220010]+[220023]*21])
    t=np.broadcast_to(np.arange(-23,1)*10000,mid.shape)
    tape=np.stack([t,mid//2,mid-mid//2],axis=2)
    state=np.array([reconstruct(row)[0]for row in tape])
    fallback=read_bit(native,tape,state)
    require(np.all(state[:,0]==3)and len(np.unique(state[:,[1,5]],axis=0))==3
            and fallback[:,6].tolist()==[1,0,0],"global two-bit lower bound")
    m=220000+rng.integers(-50,51,(512,24)).cumsum(1)
    t=np.broadcast_to(np.arange(-23,1)*10000,m.shape)
    tape=np.stack([t,m//2,m-m//2],axis=2)
    states=np.array([reconstruct(row)[0]for row in tape])
    read_bit(native,tape,states)
    for pos,value in ((0,4),(1,0),(24,100000001)):
        x=np.r_[0,m[0]];x[pos]=value
        native("path16",x,1)
    return dict(seed=16031,routes=checks,decision_codes=sorted(roles),gap_cases=1024,
                path_histories=512,guarded_counterexample=True,global_code3_pairs=3,malformed_rejections=22)

def private(native,args):
    e,core=a.attach(args.wsp16,args.build)
    from replay16 import load,panel
    z=load(args.sample)
    v=np.rint(z["V"]*H).astype(I)
    base=e.simplex(np.r_[z["alpha"],z["beta"]],C)
    law,_=a.candidate(args.law,base)
    writes=[]
    def count(name,x,y,expect=0):
        ret=core(name,x,y,expect=expect)
        if name=="patch":writes.append(a.sha(y.tobytes()))
        return ret
    p=panel(count,z,"T")
    p.line(law)
    prior,_=p.actions(law[0]*L,0)
    p.settle(prior)
    params=dict(candidate=1,permit=1,rho=13,tv=C//8)
    auth=a.assess(native,law,v,len(p.idx),0,73,**params)
    cases=[({**params,"permit":0},auth),({**params,"rho":14},auth),(params,{**auth,"spent_ticks":0})]
    for plan,receipt in cases:
        try:a.transaction(e,p,law,receipt,native,v,plan)
        except ValueError:pass
        else:raise AssertionError("unauthorized preview")
    require(not writes,"write before authorization")
    try:a.transaction(e,p,law,auth,native,v,params,inject=True)
    except ArithmeticError:pass
    else:raise AssertionError("missing fault")
    require(writes==[a.SEALED,a.sha((law[0]*L).tobytes())],"injected rollback")
    out=a.transaction(e,p,law,auth,native,v,params)
    require(not out["approved"]and writes[:2]==writes[2:],"rejection rollback")
    return dict(denied_before_write=len(cases),injected_fault_reversed=True,normal_rejection_reversed=True)

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("agent",type=Path)
    parser.add_argument("--wsp16",type=Path,default=a.D.parent)
    for k in ("sample","build","law"):parser.add_argument("--"+k,type=Path)
    args=parser.parse_args();native=a.bind(args.agent)
    receipt=public(native)
    if args.sample:receipt["private"]=private(native,args)
    print(json.dumps(receipt,indent=2,sort_keys=True))
