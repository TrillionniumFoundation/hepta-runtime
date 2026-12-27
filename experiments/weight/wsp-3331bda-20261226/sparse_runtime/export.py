"""Export targeted E6 states and all hypothetical continuations, no evaluation law."""
from pathlib import Path
import sys
sys.path.insert(1,str(Path(__file__).resolve().parent.parent/"actuation_e6"))
from sparse_action import (BASE,CTX,MODEL,action,descendants,orbit,options,Counter,
                           LABELS,next_state,F,NONE,FAIL)
from sparse_testset import SEED
from policy import np,worlds,codec
import oracle

CASES=[(False,0),(False,3),(False,47),(True,0),(True,3),(True,4),
       (True,15),(True,45),(True,49),(True,102),(True,165)]


def panel():
    originals=worlds.sample(SEED,166,"act_sparse")
    return [next(orbit(originals[i],stress)) for stress,i in CASES]


def snapshot():
    n=BASE.network
    w=np.r_[n["w1"].ravel(),n["b1"],np.column_stack((n["w2"],n["b2"])).ravel()]
    return oracle.serialize(w)


def gather(public):
    s=CTX.initial(public)
    pred=BASE.predict(public,s)
    x=[*CTX.public_features(public,s),*pred["mass"],*pred["bank"]]
    assert len(x)==85
    act=action(public,s,pred)
    raw=descendants(public,s,(),None,[])
    leaves=[([v for _,v in path],int(y),float(cost)) for path,y,cost in raw]
    # At the root the cumulative expense is an exact binary64 endpoint.
    assert all(F(float(c))==c for _,_,c in raw)
    tables=[]
    for r in public["reliability"]:
        mat=np.array([[r,1-r],[1-r,r]])@np.array(MODEL["confusion"])
        tables.append(mat.tolist())
    row=dict(x=[float(v) for v in x],legal=CTX.legal(public,s),
             f=public["failure_probability"],tables=tables,leaves=leaves)
    if act not in LABELS:
        ref=options(public,s,pred,raw,Counter(),("direct",),(1,2,3))
        q=oracle.certificate(row,pred["belief"])
        assert q==(None if "mix" not in ref else ref["mix"][0])
    return row


def build():
    rows=[]
    for (pressure,i),p in zip(CASES,panel(),strict=True):
        row=gather(p)
        rows.append(dict(row,case=("pressure" if pressure else "iid")+str(i),budget=3,invert=-1))
    rows.append(dict(rows[10],case="two_only",budget=2))
    rows.append(dict(rows[6],case="inverted",invert=1))
    blob=snapshot()+oracle.encode(rows)
    return blob


if __name__=="__main__":
    import zlib
    data=build()
    Path(sys.argv[1]).write_bytes(zlib.compress(data,9))
    print(oracle.sha(data),len(data))
