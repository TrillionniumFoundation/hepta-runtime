"""Source-only CB-restricted non-GRU Belief proposal. NOT executed or qualified."""
import numpy as np
NUISANCE=(1,3,4,5,6,9,10,11,14,15,18,19,22,23,26,27,30,31,34,35)
def prepare_branch(artifact):
    # Whole-parent identity belongs to the future admission runner.
    if artifact["schema"]!="joint-policy-v1" or artifact["family"]=="gru":
        raise ValueError("original non-GRU schema")
    if artifact["public_dimensions"]!=43 or artifact["head_dimensions"]!=[85,48,4]:
        raise ValueError("original shape")
    branch={k:np.array(artifact["network"][k],dtype=np.float64,copy=True)
            for k in ("w1","b1","w2","b2")}
    shapes={"w1":(48,85),"b1":(48,),"w2":(4,48),"b2":(4,)}
    for k,v in branch.items():
        if v.shape!=shapes[k] or not np.isfinite(v).all():
            raise ValueError("finite original network")
    branch["w1"][:,NUISANCE]=0.0
    for v in branch.values():v.flags.writeable=False
    return branch
def projected_input(pub,mass,bank):
    # Arrays must come from one original represent call retained by its runner.
    arrays=[np.asarray(v,dtype=np.float64) for v in (pub,mass,bank)]
    if [v.shape for v in arrays]!=[(43,),(33,),(9,)]:
        raise ValueError("original 85-dimensional input")
    x=np.r_[arrays[0],arrays[1],arrays[2]]
    if not np.isfinite(x).all():raise ValueError("finite original input")
    x[list(NUISANCE)]=0.0
    return x
def branch_belief(branch,pub,mass,bank):
    x=projected_input(pub,mass,bank)
    # Preserve original 4x48 shape; first three branch outputs are discarded.
    out=branch["w2"] @ np.tanh(branch["w1"] @ x+branch["b1"])+branch["b2"]
    p=float(1/(1+np.exp(-np.clip(out[3],-700,700))))
    if not np.isfinite(out[3]) or not 0<=p<=1:
        raise ValueError("raw projected branch domain")
    return {"p":p,"logit":float(out[3]),"x85":x}
def route_t6_only(original,branch_result,tick,mask):
    # Future runner must first enforce whole-dataset A word admission.
    q=list(original["q"])
    if len(q)!=6 or not all(np.isfinite(v) for v in q):
        raise ValueError("six original scores")
    if type(mask) is not list or len(mask)!=6 or not all(type(v) is bool for v in mask) or not any(mask):
        raise ValueError("original legal mask")
    if type(tick) is not int or not 0<=tick<=6:raise ValueError("original tick")
    if tick==6:
        if mask!=[True,False,False,False,True,True]:raise ValueError("deadline mask")
        p=branch_result["p"];q[4]=1-2*p;q[5]=2*p-1
    best=next(i for i,v in enumerate(mask) if v)
    for j in range(best+1,6):
        if mask[j] and q[j]>q[best]:best=j
    return {"q":q,"action":best,"typed_branch":True}
