"""Offline revalidation only. No Runtime service or deployment operations."""
from pathlib import Path
import sys,copy,gzip
from readonly import (HERE,old,load_extra,table,sha,encode,prepare,Golden,
                      EXTRA,F,Q,struct,math,json,zlib)
from execute_native import evaluate,TABLE
from export_more import records,build
from export import panel,snapshot
from memory import (BASE,MODEL,CTX,PUBLIC,action,request,descendants,codec,np)
from reserve import Reserve
from closure import Complete
from generate import generate


def verify_actor(public,state,slots,obs):
    m=codec.decode(PUBLIC)
    network=m["network"]
    prior=copy.deepcopy(network)
    indexes=[j for j,i in obs["indices"]]
    assert indexes==sorted(set(indexes)) and len(indexes)==obs["words"]
    radius=F(0)
    for j,i in obs["indices"]:
        assert type(j) is int and type(i) is int and 0<=j<196 and 0<=i<127
        a,b=divmod(j,49)
        part,k=(network["b2"],a) if b==48 else (network["w2"][a],b)
        radius+=(F(part[k])-F(slots[i]))**2
        part[k]=slots[i]
    assert radius<=F(25,64)
    blob=gzip.compress(codec.canonical(m),mtime=0)
    try:
        actor=CTX.deploy["NumpyPolicy"](codec.decode(blob))
        result=actor.predict(public,state)
        got=action(public,state,result)
        y=obs["target"]
        others=max(v for j,v in enumerate(result["q"]) if j!=4+y and CTX.legal(public,state)[j])
        margin=result["q"][4+y]-others
        assert got==obs["action"] and abs(margin-obs["margin"])<=2.e-13
        assert obs["allowed"]==int(got==4+y and margin>=2.**-17)
        return sha(blob),float(margin),str(radius)
    finally:
        for j in indexes:
            a,b=divmod(j,49)
            if b==48:
                network["b2"][a]=prior["b2"][a]
            else:
                network["w2"][a][b]=prior["w2"][a][b]
        assert gzip.compress(codec.canonical(m),mtime=0)==PUBLIC


def validate(primary,extra,received,native):
    assert received["native"]==native and not received["activated"]
    assert received["inputs"]==[old.PIN,EXTRA]
    for path,digest in received["sources"].items():
        assert sha((HERE/path).read_bytes())==digest
    assert generate()==(HERE/"dispatch.hia").read_bytes()
    if native:
        assert received["source"]["source"]==received["sources"]["dispatch.hia"]
        assert received["baseline"]["source"]==received["sources"]["../sparse_runtime/solver.hia"]
        assert set(received["calls"])=={"rea_model_session_open","rea_model_session_read"}
        assert received["calls"]["rea_model_session_open"]==2
    assert zlib.decompress(Path(extra).read_bytes())==build()
    source,rows=old.load(primary)
    assert source==snapshot() and sha(source)==received["model"]
    rows+=load_extra(extra)
    words,_=table(old.parse(source))
    assert sha(words)==TABLE==received["bank"]
    slots=struct.unpack("<127d",words)
    library=Reserve(Complete())
    assert np.asarray(slots[:20],dtype="<f8").tobytes()==library.base.words[4:].tobytes()
    assert np.asarray(slots[20:],dtype="<f8").tobytes()==library.extra.tobytes()
    assert sha(library.base.payload+library.extra.tobytes())==library.audit["sha"]
    trials,counts,_,_=evaluate(Golden,old.Golden,source,words,rows)
    assert counts==received["counts"]
    prior=json.loads((HERE.parent/"sparse_runtime"/"result.json").read_bytes())["receipt"]
    if native:
        assert prior["runtime"]==received["runtime"]
    roots=panel()
    states=[(p,CTX.initial(p)) for p in roots+[roots[10],roots[6]]]
    states.extend([(p,s) for p,s,name in records()])
    summary={}
    maximum=F(0)
    checks=[]
    bound_count=0
    for i,(row,expected,entry,(p,s)) in enumerate(zip(rows,trials,received["records"],states,strict=True)):
        obs=copy.deepcopy(entry)
        for r,e in zip(obs["records"],expected["records"],strict=True):
            assert abs(r["margin"]-e["margin"])<2.e-13
            r["margin"]=e["margin"]
        assert obs==expected
        if i<13:
            root=prior["records"][i]
            assert all(root[k]==obs[k] for k in ("case","q","prior","required","verified","actions"))
        group="paired" if i<13 else "challenge" if i<20 else "fresh"
        counts=summary.setdefault(group,dict(n=0,accepted=0,abstain=0,untouched=0,
                    readouts=0,exact_bounds=0,all_bounds=0,changed_prob=0,
                    peak_q_error=0.,word_histogram=[0]*6,negative=0))
        counts["n"]+=1
        counts["exact_bounds"]+=obs["active"]
        counts["all_bounds"]+=obs["lines"]
        counts["accepted"]+=int(bool(obs["required"]) and obs["verified"]==obs["required"])
        counts["abstain"]+=int(obs["required"]!=obs["verified"])
        counts["untouched"]+=int(not obs["records"])
        pred=BASE.predict(p,s)
        assert action(p,s,pred)==obs["prior"]
        if obs["prior"] not in (4,5):
            leaves=descendants(p,s,(),None,[])
            q,_=request(p,pred,leaves,s)
            if q is None:
                assert obs["q"] is None
            else:
                assert abs(q-F(obs["q"]))<F(1,10**13)
        assert obs["inner_same"]
        if obs["q"] is not None:
            gap=abs(F(obs["q"])-F(obs["inner_q"]))
            counts["changed_prob"]+=int(gap!=0)
            counts["peak_q_error"]=max(counts["peak_q_error"],float(gap))
            maximum=max(maximum,gap)
        for r in obs["records"]:
            assert r["words"]<=row["budget"]
            digest,margin,radius=verify_actor(p,s,slots,r)
            counts["readouts"]+=1
            counts["word_histogram"][r["words"]]+=1
            counts["negative"]+=int(not r["allowed"])
            checks.append(dict(case=obs["case"],target=r["target"],full_margin=margin,
                               model=digest,squared=radius,allow=r["allowed"]))
    result=dict(receipt=received,summary=summary,actor_checks=checks,actor_count=len(checks),
                upstream_bank=library.audit,receipt_sha=sha(encode(received)),model=codec.pin(PUBLIC),
                max_q_gap=float(maximum),mean_change_bound=float(2*maximum),
                cvar_change_bound=float(40*maximum),J_change_bound=float(12*maximum),
                lowest_passed_margin=min(v["full_margin"] for v in checks if v["allow"]))
    return result


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("enable assertions")
    primary,extra,reply=sys.argv[1:4]
    if reply.endswith(".json"):
        saved=json.loads(Path(reply).read_bytes())
        out=validate(primary,extra,saved["receipt"],True)
        assert out==saved
        print("replay OK")
    else:
        received=json.loads(zlib.decompress(Path(reply).read_bytes()))
        result=validate(primary,extra,received,"--reference" not in sys.argv)
        print(json.dumps(result,indent=1,sort_keys=True,allow_nan=False))
