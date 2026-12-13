"""Independent integer path and half-integer Gamma checks on causal history only."""
import sys,json,math
from pathlib import Path
from fractions import Fraction as F
import numpy as np
from roles16 import require,sha,table
from agent16 import bind
from fresh16 import STATE,CLOCKS
RAW="9574c7a2c5bb5fa691196e09184f1b4d80b6f05f251b6d9c6871c83d3e7f47ce"

def gamma_tail(x):
    # Q(1/2,x) and 13 integrations by parts yield Q(27/2,x).
    s=math.erfc(math.sqrt(x))
    piece=2*math.sqrt(x/math.pi)*math.exp(-x)
    for j in range(13):
        s+=piece
        piece*=x/(1.5+j)
    return s

def reconstruct(tape):
    times=[int(x[0])for x in tape]
    m=[int(b)+int(a)for _,b,a in tape]
    require(len(m)==24 and times[-1]==0 and all(10_000<=j-i<=30_000 for i,j in zip(times,times[1:])),
            "causal clock or quote count")
    d=[10_000*(x-m[0])for x in m]
    first=orient=net=total=0
    reset_at=0
    returned=repeat=False
    for n,x in enumerate(d):
        side=1 if x>=m[0] else -1 if x<=-m[0] else 0
        if not first and side:first=side
        if first and not side:returned=True
        if returned and side==first:repeat=True
        if not orient and abs(x)>=m[-1]:orient=1 if x>0 else -1
        # Execute one exact level at a time, independent of vectorized floor division.
        while abs(x-net*m[0])>=m[0]:
            net+=1 if x>net*m[0] else -1
            total+=1
            if total>abs(net) and not reset_at:reset_at=n
    if not orient:orient=int(m[-1]>m[0])-int(m[-1]<m[0])
    reset=int(reset_at>0)
    state=[int(orient>0)+2*int(repeat or reset),first,total,net,int(repeat),reset,orient]
    b=F(9)
    for j in range(1,24):
        dy=F(10_000*(m[j]-m[j-1]),m[-1])
        b+=150*dy*dy*F(1000,times[j]-times[j-1])
    lo=gamma_tail(float(b/3));hi=gamma_tail(float(b/27))
    return state,[lo,hi-lo,1-hi]

def read_bit(native,raw,state):
    x=np.c_[state[:,0],raw[:,:,1:].sum(2)]
    res=np.array(native("path16",x)).reshape(-1,7)
    require(np.array_equal(res[:,:5],state[:,1:6]),"native passage mismatch")
    valid=res[:,6]==0
    b=res[valid,5];code=state[valid,0]
    direct=np.where((code<2)&(b==1),0,2*(code%2)-1)
    reverse=np.where(code>=2,b,0)
    require(np.array_equal(direct,state[valid,1])and np.array_equal(reverse,state[valid,5]),
            "guarded bit mismatch")
    require(np.all(res[~valid,5]==-1),"must retain exact pair on escape")
    return res

def main(build,raw,states,output):
    require(sha(raw)==RAW and sha(states)==STATE,"input binding")
    x=np.load(raw);z=np.load(states)
    tape=np.concatenate([x["first"][:,None,:],x["delta"]],axis=1).cumsum(1)
    require(tape.shape==(935,24,3),"input shape")
    state,posterior=map(np.asarray,zip(*(reconstruct(v)for v in tape)))
    part=np.repeat(np.array([row[2]for row in json.loads(str(x["order"]))]),4)[x["ix"]]
    side=read_bit(bind(build),tape,state)
    combinations=np.unique(state[:,[0,1,5]],axis=0)
    cardinality=np.bincount(combinations[:,0],minlength=4)
    require(np.all(cardinality==2),"no one-bit minimum on this sample")
    rows={}
    for k in CLOCKS:
        sel=part==k
        observed=state[sel];ref=z[k+"_state"]
        error=np.abs(posterior[sel]-z[k+"_post"])
        require(np.array_equal(observed,ref),"state disagreement")
        require(np.max(error)<1.e-12 and np.array_equal(posterior[sel].argmax(1),z[k+"_post"].argmax(1)),
                "posterior disagreement")
        require(np.array_equal(z[k+"_t"][z[k+"_ix"]]-z[k+"_age"],x["anchor"][sel]),"anchor disagreement")
        code,first,total,net,repeat,reset,orient=ref.T
        rows[k]=dict(observed=len(ref),escapes=int(side[sel,6].sum()),matching_fields=int(ref.size),max_posterior_error=float(error.max()),
            first_counts=np.bincount(first+1,minlength=3).tolist(),no_cross_with_orientation=int(np.sum((first==0)&(orient!=0))),
            repeat_without_reverse=int(np.sum((repeat==1)&(reset==0))),
            reset_count=int(reset.sum()),first_code_alias=table(code,first+1),reset_code_alias=table(code,reset))
    result=dict(input_sha256=RAW,states_sha256=STATE,clocks=rows,
                distinct_first_reset_pairs_per_code=cardinality.tolist(),
                distinct_pairs_with_side_bit=len(np.unique(np.c_[state[:,0],side[:,5]],axis=0)),
                escapes=int(side[:,6].sum()),paired_exact=int((side[:,6]==0).sum()))
    output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(rows)
if __name__=="__main__":main(*map(Path,sys.argv[1:]))
