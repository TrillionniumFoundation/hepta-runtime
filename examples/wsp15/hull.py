"""Exact signed intervals and finite-horizon action envelopes on the private replay."""
from pathlib import Path
from fractions import Fraction as F
from decimal import Decimal, localcontext
from itertools import product
import argparse, ctypes as c, math, json
import numpy as np
from build import require,sha

S=1<<28
def rational(x):return F.from_float(float(x))
def exp_intervals(z):
    z=z.astype(np.float64)
    # All stored logits are binary32 in a narrow range. These subtractions are exact.
    require(z.dtype==np.float64 and np.all(np.abs(z)>=2.**-6) and np.all(np.abs(z)<=8),"bounded binary32")
    require(np.array_equal(z,z.astype(np.float32)),"binary32")
    z-=z.max(2,keepdims=True)
    with localcontext() as ctx:
        ctx.prec=45
        def scaled(v):
            # exp is correctly rounded. Padding by one Q28 unit on both sides
            # covers rounding even if the rounded decimal lies on a bin boundary.
            return int(Decimal.from_float(float(v)).exp()*S)
        e=np.fromiter(map(scaled,z.flat),dtype=np.int64,count=z.size).reshape(z.shape)
    el=np.maximum(0,e-1)
    eu=np.minimum(S,e+2)
    widths=np.ptp(z,axis=0)
    rem=np.asarray([[math.ceil(int(m)*rational(d)**2/8)for m,d in zip(h,w)]for h,w in zip(eu.max(0),widths)])
    return np.stack([el,eu],3),rem

def coeff(fm,mode):
    a=rational(fm["alpha"]) if mode=="v8" else F(1)
    b=list(map(rational,fm["beta"])) if mode=="v8" else [F(0)]*7
    ix=fm["A_ix"]
    U=np.asarray([[rational(y)*F(15,16)for y in row]for row in fm["V"]])
    M=list(map(rational,fm["M"]))
    rows=[]
    for i,fee in zip(ix,fm["A_cost"]):
        fee=rational(fee)+F(1,10)
        table=[]
        for j in [0,1]:
            values=[[F(0)]*7]
            for side in (1,-1):
                q=[max(F(-4),min(F(4),side*x-fee+U[i%4,j]))for x in M]
                bias=sum(x*y for x,y in zip(q,b))-U[i%4,j+1]
                values.append([a*x+bias for x in q])
            table.append(values)
        rows.append(table)
    return np.asarray(rows,dtype=object)

def cut(stage,z,fm,mode,e,rem):
    ix=fm["A_ix"]
    coeffs=coeff(fm,mode)
    # Numeric values nominate the source winner. A strict interval test below verifies it.
    op=coeffs.astype(float)
    probabilities=np.exp(z[-1].astype(float))
    scores=np.einsum('ijkh,ih->ijk',op,probabilities)
    winner=scores.argmax(2)
    order=[]
    matrix=[]
    for i,j in np.ndindex(winner.shape):
        h=winner[i,j]
        for k in range(3):
            if k==h: continue
            c0=coeffs[i,j,h]-coeffs[i,j,k]
            row=[(math.floor(m*S),math.ceil(m*S),int(r))for m,r in zip(c0,rem[i])]
            matrix.append(np.concatenate([np.asarray(row,dtype='<i8').ravel(),e[:,i,:,:].ravel()]))
            order.append((i,j,h,k))
    kernel=c.CDLL(str((stage/"libwsp15_envelope.so").resolve())).envelope
    kernel.argtypes=[c.c_void_p,c.c_uint64,c.c_void_p,c.c_uint64]
    kernel.restype=c.c_uint64
    packet=np.asarray(matrix,dtype='<i8')
    length=len(order)
    result=np.empty((length,5),dtype='<i8')
    for k in range(0,length,64):
        x=packet[k:k+64];y=result[k:k+64]
        require(kernel(x.ctypes.data,x.nbytes,y.ctypes.data,y.nbytes)==0,"native envelope")
    require(result[:,4].min()>0,"source winner unproved")
    # Compare every HIA bound with a separate vectorized implementation.
    ch=packet[:,:21].reshape(length,7,3)
    cl,cu,pad=ch.transpose(2,0,1)
    ex=packet[:,21:].reshape(length,114,7,2)
    l=(cl[:,None,:]*np.where(cl[:,None,:]<0,ex[:,:,:,1],ex[:,:,:,0])).sum(-1)
    u=(cu[:,None,:]*np.where(cu[:,None,:]<0,ex[:,:,:,0],ex[:,:,:,1])).sum(-1)
    bound=l.min(1)-(np.maximum(cu,0)*pad).sum(-1)
    expected=np.column_stack([l.min(1),u.min(1),u.argmin(1),bound,l[:,-1]])
    require(np.array_equal(result,expected),"HIA/Python mismatch")
    ambiguous=[]
    for (i,j,h,k),(vertex,upper,col,lower,current)in zip(order,result):
        if lower>0:continue
        require(upper<0,"enclosure inconclusive")
        ambiguous.append([int(i),int(j),int(h),int(k),int(col)])
    require(len({(i,j)for i,j,h,k,c in ambiguous})==len(ambiguous),"two threats at one state")
    fixed=result[:,3]>0
    return winner,ambiguous,dict(comparisons=length,strict=int(fixed.sum()),ambiguous=len(ambiguous),
        states=winner.size,positive_logit_margin_floor=float(result[fixed,3].min())/(7*S*S),
        source_margin_floor=float(result[:,4].min())/(7*S*S),integer_sha256=sha(result.tobytes()),
        packet_sha256=sha(packet.tobytes()),worst_remainder=float((result[:,0]-result[:,3]).max())/S**2)

def paths_from_states(fm,winner,ambiguous):
    ix=fm["A_ix"]
    states=np.zeros((len(fm["A_t"]),2),dtype=int)
    choices=np.array([0,1,-1])
    variants=[]
    for mask in product([0,1],repeat=len(ambiguous)):
        table=winner.copy()
        for pick,(i,j,h,k,col)in zip(mask,ambiguous):
            if pick:table[i,j]=k
        states[ix]=choices[table]
        sequence=[]
        for block in states.reshape(-1,4,2):
            left=2
            for opt in block:
                a=opt[left-1] if left else 0
                sequence.append(int(a))
                left-=abs(int(a))
        if sequence not in variants:variants.append(sequence)
    return np.array(variants)

def payoffs(fm,paths):
    def bound(x):return max(F(-4),min(F(4),x))
    def episode(rows,lag,fee,seq):
        lower=upper=F(0)
        cash=F(0);gaps=0
        for idx in reversed(range(len(rows))):
            act=int(seq[idx])
            price,spread=rows[idx,lag]
            if act and not (np.isfinite(price)and np.isfinite(spread)):
                lower=F(-4);upper=F(4);gaps+=1
            else:
                ret=F(0) if not act else act*rational(price)-rational(spread)-fee
                cash+=ret
                lower=bound(ret+F(15,16)*lower)
                upper=bound(ret+F(15,16)*upper)
        return cash,gaps,lower,upper
    rows=fm['A_pay'].reshape(-1,4,3,2)
    result=[]
    for lag,delay in enumerate([1,250,1000]):
        for fee in (F(0),F(1,10),F(1,4),F(1,2)):
            values=[]
            for v in paths:
                m=[episode(x,lag,fee,y)for x,y in zip(rows,v.reshape(-1,4))]
                sums=[sum(x) for x in zip(*m)]
                values.append([sums[0],sums[1],sums[2]/len(rows),sums[3]/len(rows)])
            out=dict(lag=delay,fee=float(fee))
            for j,name in enumerate(["observed_cash","missing","lower","upper"]):
                q=[v[j]for v in values]
                out[name]=[float(q[0]),float(min(q)),float(max(q))]
            result.append(out)
    return result

def merged_path(fm,mode,z,source,error):
    # The measured max-norm logit error against balanced SVD is uniform over the panel.
    # Subtract the same per-row SVD center from both arms, so reference exp<=1 and
    # |exp(t+u)-exp(t)|<=2*|u| for |u|<1/2. This also covers positive shifted logits.
    require(0<=error<.5,"logit bound")
    e,_=exp_intervals(z[None,:,:])
    c0=coeff(fm,mode)
    scores=np.einsum('ijkh,ih->ijk',c0.astype(float),np.exp(z.astype(float)))
    winner=scores.argmax(2)
    margin=None
    for i,j in np.ndindex(winner.shape):
        for k in range(3):
            h=winner[i,j]
            if h==k: continue
            gap=c0[i,j,h]-c0[i,j,k]
            lower=sum(m*F(int(pair[int(m<0)]),S)for m,pair in zip(gap,e[0,i]))
            lower-=2*rational(error)*sum(map(abs,gap))
            require(lower>0,"native projection winner not verified")
            margin=lower if margin is None else min(margin,lower)
    path=paths_from_states(fm,winner,[])[0]
    require(np.array_equal(path,source),"native control differs")
    return dict(max_native_logit_error=error,unnormalized_gap_floor=float(margin),changed_on_path=0)

def hull(stage,private):
    f=np.load(private/"family.npz",allow_pickle=False);fm=np.load(private/"sample.npz",allow_pickle=False)
    require(sha((private/'family.npz').read_bytes())=='420926740d97320b01af9b02713d4919fe38481dec8a45776e65c6d3456108f4','family binding')
    require(sha((private/'sample.npz').read_bytes())=='d48d8d4ebb8eb3ef9a4af42a21b100d02a4b030c57580d836215d797ecea935a','control binding')
    receipt=json.loads((Path(__file__).resolve().parent/"evidence/runtime.json").read_text())
    error=receipt["runtime"]["replay"]["panel_vs_svd"]["max_abs"]
    z=f['score'][:114,177:]
    require(z.shape==(114,399,7) and np.array_equal(z[-1],fm['A_z']),"alignment")
    require(np.array_equal(fm['A_ix'],f['ix']-32),"slot binding")
    e,rem=exp_intervals(z)
    result={"sample_hash":sha((private/"sample.npz").read_bytes())}
    for mode in ['raw','v8']:
        winner,events,out=cut(stage,z,fm,mode,e,rem)
        paths=paths_from_states(fm,winner,events)
        out['merged_control']=merged_path(fm,mode,f['score'][114,177:],paths[0],error)
        out.update(unique_paths=len(paths),uncertain_slots=len(set(i for i,j,h,k,col in events)),
                   max_path_hamming=int(np.sum(paths!=paths[:1],axis=1).max()),
                   oracle_ranges=payoffs(fm,paths))
        result[mode]=out
    return result

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("stage",type=Path)
    p.add_argument("private",type=Path)
    args=p.parse_args()
    print(json.dumps(hull(args.stage,args.private),indent=2,sort_keys=True))
