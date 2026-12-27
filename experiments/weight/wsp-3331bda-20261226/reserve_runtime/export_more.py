"""Construct actual reachable E6 prefixes for read-only stress checks."""
from pathlib import Path
import sys,zlib
HERE=Path(__file__).resolve().parent
sys.path.insert(1,str(HERE.parent/"policy_memory"))
from memory import (BASE,CTX,MODEL,pressure,request,worlds,descendants,action,
                    NONE,FAIL,LABELS,F,json,sha256,np)
from reserve import OLD_SEED,SEED
from edits import next_state
sys.path.insert(1,str(HERE.parent/"sparse_runtime"))
import oracle

NEW=5741120071


def extract(p,s,name):
    pred=BASE.predict(p,s)
    x=[*CTX.public_features(p,s),*pred["mass"],*pred["bank"]]
    leaves=descendants(p,s,(),None,[])
    packed=[([NONE]*s["tick"]+[e for a,e in path],int(y),str(cost))
            for path,y,cost in leaves]
    tables=[(np.array([[r,1-r],[1-r,r]])@np.array(MODEL["confusion"])).tolist()
            for r in p["reliability"]]
    row=dict(case=name,x=list(map(float,x)),legal=CTX.legal(p,s),
             f=p["failure_probability"],tables=tables,leaves=packed,budget=5,invert=-1)
    if action(p,s,pred) not in LABELS:
        assert oracle.certificate(row,pred["belief"])==request(p,pred,leaves,s)[0]
    return row


def records():
    for filename,seed,count,tag in [("closure.json",OLD_SEED,2048,"pm_closure"),
                                     ("reserve.json",SEED,4096,"pm_reserve")]:
        rows=worlds.sample(seed,count,tag)
        d=json.loads((HERE.parent/"policy_memory"/filename).read_text())
        for kind,panel in d["panels"].items():
            for v in panel["examples"]:
                i=int(v["id"].split("/")[-1])
                p=pressure(rows[i],kind)
                s=CTX.initial(p)
                for a,e in v["prefix"]:
                    assert action(p,s,BASE.predict(p,s))==a
                    s=next_state(p,s,a,e)
                yield p,s,kind+"-"+str(i)+"-"+str(s["tick"])
    for i,p in enumerate(worlds.sample(NEW,24,"reserve_native")):
        for name in ("iid","stress","mixed"):
            q=pressure(p,name)
            yield q,CTX.initial(q),"new-"+name+"-"+str(i)


def build():
    payload=oracle.encode([extract(*case) for case in records()])
    return payload


if __name__=="__main__":
    payload=build()
    raw=zlib.compress(payload,9)
    Path(sys.argv[1]).write_bytes(raw)
    print(len(payload),len(raw),sha256(payload).hexdigest())
