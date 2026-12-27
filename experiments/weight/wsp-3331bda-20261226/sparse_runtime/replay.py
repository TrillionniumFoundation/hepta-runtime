"""Rebuild E6 gzip checkpoints from the returned REA words and undo each edit."""
from pathlib import Path
from fractions import Fraction as F
from contextlib import nullcontext
from collections import Counter
import sys,copy,gzip,json,math,struct,zlib
import oracle
from export import (build,panel,snapshot,BASE,CTX,MODEL,action,options,descendants,
                    codec,LABELS)
from execute import RUNTIME
from policy import np
from sparse_action import bernoulli,support

HERE=Path(__file__).resolve().parent
PUBLIC=gzip.compress(codec.canonical(MODEL),mtime=0)


def matrix(network):
    return np.column_stack((network["w2"],network["b2"]))


def payload(network):
    return oracle.serialize(np.r_[np.asarray(network["w1"]).ravel(),network["b1"],
                                  matrix(network).ravel()])


def update(model,i,v):
    row,col=divmod(i,49)
    assert 0<=row<4 and type(v) is float and math.isfinite(v)
    if col==48:
        model["network"]["b2"][row]=v
    else:
        model["network"]["w2"][row][col]=v


def apply(blob,entries):
    if blob!=PUBLIC:
        raise ValueError("expected pinned parent gzip")
    m=codec.decode(blob)
    old=matrix(m["network"]).ravel()
    indexes=[i for i,_ in entries]
    if not (1<=len(indexes)<=3 and all(type(i) is int and 0<=i<196 for i in indexes)
            and indexes==sorted(set(indexes))):
        raise ValueError("invalid support")
    inverse=[]
    radius=F(0)
    for i,hexword in entries:
        x=float(old[i])
        y,=struct.unpack("<d",bytes.fromhex(hexword))
        if not math.isfinite(y) or y==x:
            raise ValueError("invalid new word")
        update(m,i,y)
        inverse.append((i,x))
        radius+=(F(x)-F(y))**2
    if radius>F(25,64):
        raise ValueError("radius")
    candidate=gzip.compress(codec.canonical(m),mtime=0)
    seen=codec.decode(candidate)
    assert oracle.sha(payload(seen["network"]))==oracle.sha(payload(m["network"]))
    differing=np.where(matrix(seen["network"]).ravel().view("u8")!=old.view("u8"))[0]
    assert differing.tolist()==indexes
    return candidate,dict(parent=oracle.sha(blob),digest=oracle.sha(candidate),
                          inverse=inverse,squared=str(radius))


def restore(blob,receipt):
    if oracle.sha(blob)!=receipt["digest"] or receipt["parent"]!=oracle.sha(PUBLIC):
        raise ValueError("stale or mismatched stage")
    m=codec.decode(blob)
    for i,prior in receipt["inverse"]:
        update(m,i,prior)
    after=gzip.compress(codec.canonical(m),mtime=0)
    if after!=PUBLIC:
        raise ValueError("rollback integrity")
    return after


def check_record(row,p,state,record,edits):
    blob,receipt=apply(PUBLIC,record["edits"])
    try:
        candidate=codec.decode(blob)
        actor=CTX.deploy["NumpyPolicy"](candidate)
        full=payload(actor.network)
        assert oracle.sha(full)==record["candidate"]
        assert record["squared"]==receipt["squared"]
        pred=actor.predict(p,state)
        got=action(p,state,pred)
        assert got==record["action"]
        y=record["target"]
        alternatives=[v for j,v in enumerate(pred["q"]) if j!=4+y and row["legal"][j]]
        margin=pred["q"][4+y]-max(alternatives)
        assert abs(margin-record["margin"])<2.e-13
        assert int(margin>=2.**-17 and got==4+y)==record["allow"]
        assert len(record["edits"])==record["words"]<=row["budget"]
        if record["allow"]:
            assert edits is not None
            single=support(p,state,BASE.predict(p,state),[y],record["words"],"direct")
            d=single["joint",y][0]
            expected=sorted((r*49+j,v) for r,j,v in d)
            assert [j for j,_ in expected]==[j for j,_ in record["edits"]]
            delta=matrix(actor.network).ravel()-matrix(BASE.network).ravel()
            error=max(abs(delta[j]-v) for j,v in expected)
            assert error<=.5/oracle.Q+1.e-13
        else:
            error=None
        return dict(case=row["case"],label=y,words=record["words"],valid=record["allow"],
                    e6_margin=margin,peak_dose_change=error,checkpoint=receipt["digest"],
                    prior_common_k_words=len(edits[y][0]) if edits else None)
    finally:
        assert restore(blob,receipt)==PUBLIC
        actor=CTX.deploy["NumpyPolicy"](codec.decode(PUBLIC))
        assert actor.predict(p,state)==BASE.predict(p,state)


def validate(tape,records,native):
    blob,rows=oracle.load(tape)
    assert blob==snapshot()
    assert zlib.decompress(Path(tape).read_bytes())==build()
    assert records["base"]==oracle.sha(blob) and records["tape"]==oracle.PIN
    assert records["activated"] is False and records["executor"]==oracle.sha((HERE/"execute.py").read_bytes())
    assert records["oracle"]==oracle.sha((HERE/"oracle.py").read_bytes())
    if native:
        assert records["native"]["source"]==oracle.sha((HERE/"solver.hia").read_bytes())
        assert records["runtime"]==RUNTIME
        assert records["counts"]["patch"]==records["counts"]["rollback"]==14
        assert sum(records["checks"].values())>=24000
    else:
        assert records["native"] is None
    panels=panel()
    ps=panels+[panels[10],panels[6]]
    seen=[]
    seq=[]
    tallies=Counter()
    decisions=[]
    for p,row,actual in zip(ps,rows,records["records"],strict=True):
        expected=oracle.evaluate(oracle.Golden,blob,row,lambda entries,b:nullcontext(b))
        local=copy.deepcopy(actual)
        for r,e in zip(local["records"],expected["records"],strict=True):
            assert abs(r["margin"]-e["margin"])<2.e-13
            r["margin"]=e["margin"]
        assert local==expected
        state=CTX.initial(p)
        pred=BASE.predict(p,state)
        old=action(p,state,pred)
        assert actual["prior"]==old
        opts={}
        if old not in LABELS:
            leaves=descendants(p,state,(),None,[])
            opts=options(p,state,pred,leaves,Counter(),("direct",),(1,2,3))
        q=opts.get("mix",(None,None))[0]
        assert actual["q"]==(str(q) if q is not None else None)
        budget_choice=opts.get("direct_"+str(row["budget"]),(None,None))
        edits=opts.get("direct_3",(None,None))[1]
        for item in actual["records"]:
            seq.append(item["candidate"])
            result=check_record(row,p,state,item,edits)
            seen.append(result)
            tallies["gzip_restored"]+=1
            tallies["approved" if item["allow"] else "rejected"]+=1
        pass_all=actual["verified"]==actual["required"] and actual["required"]!=0
        assert pass_all==(budget_choice[0] is not None and row["invert"]<0)
        actions=[]
        for bit in (0,1):
            if q is None:
                chosen=old
            else:
                sampled=bernoulli(q,lambda:bit)
                chosen=actual["actions"][sampled]
                assert chosen==(4+sampled if pass_all else old)
            actions.append(chosen)
        if not pass_all:
            assert actions==[old,old]
        decisions.append(dict(case=row["case"],prior=old,admitted=pass_all,actions=actions))
    if native:
        assert oracle.sha(oracle.encode(seq))==records["artifact_sequence"]
    return dict(model=codec.pin(PUBLIC),checks=tallies,full_reload=seen,decisions=decisions,
                minimum_approved_margin=min(r["e6_margin"] for r in seen if r["valid"]),
                maximum_dose_rounding=max(r["peak_dose_change"] for r in seen if r["valid"]),
                input_count=len(rows),receipt=records,activated=False)


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("assertions are required")
    source=Path(sys.argv[2])
    if source.suffix==".json":
        obj=json.loads(source.read_bytes())
        replay=validate(sys.argv[1],obj["receipt"],True)
        assert replay==obj
        print("replay OK")
    else:
        records=json.loads(zlib.decompress(source.read_bytes()))
        obj=validate(sys.argv[1],records,"--oracle" not in sys.argv)
        print(json.dumps(obj,indent=1,sort_keys=True,allow_nan=False))
