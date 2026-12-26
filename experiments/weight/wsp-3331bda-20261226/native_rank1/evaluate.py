"""Full saved-checkpoint Actor and two-law comparisons with a matched gradient fit."""
import argparse
import base64
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from fractions import Fraction as F
import json
import sys
import time
from pathlib import Path
from model import (Q,ROOT,check,digest,fixture,probes,teacher,view,wire)

SEED=877914216
COUNT=512
EVIDENCE="f35f47bdecad65bb6a4527669503d0fa047e2c342858d63200cc0e8fe3ad9ec2"
LABELS=("clean","damaged","repair","wrong","gd_half4")


def configure(evidence,payload,receipt):
    global g,np,actors
    check(digest((evidence/"guard.py").read_bytes())==EVIDENCE,"wrong simulator revision")
    sys.path.insert(0,str(evidence.resolve()))
    import guard as g
    import numpy as np
    native=json.loads(receipt.read_bytes())
    raw=g.E6
    data=fixture(raw)
    check(digest(wire(data)+b"\n")==native["calibration_sha256"],"fixture identity")
    clean=np.asarray(teacher(raw),dtype=np.float64).reshape(3,48)/Q
    corrupted=np.asarray(data["damaged"],dtype=np.float64).reshape(3,48)/Q
    X=np.array(probes(),dtype=np.float64)
    Y=X@clean.T
    check(np.array_equal(X.T@X,np.eye(48)*64),"probe Gram")
    check(np.array_equal((Y-X@corrupted.T).T*(1<<20),data["residuals"]),"probe arithmetic")
    def fit(rate,steps):
        w=corrupted.copy()
        for i in range(steps):
            w-=rate*((X@w.T-Y).T@X/64)
        return w
    def edit(initial,before,after):
        change=np.zeros((3,49))
        change[:,:48]=after-before
        saved,entry=g.codec.apply(initial,change,F(1,8))
        actual=np.array(g.codec.decode(saved)["network"]["w2"],dtype="<f8")[:3]
        check(actual.tobytes()==after.astype("<f8").tobytes(),"model word mismatch")
        check(g.codec.restore(saved,initial,entry)==initial,"full restore mismatch")
        return saved,entry
    damaged,original_receipt=edit(raw,clean,corrupted)
    matrices={"clean":clean,"damaged":corrupted}
    for label,key in (("repair","correct"),("wrong","wrong")):
        body=base64.b64decode(payload[key],validate=True)
        measured=native["outcomes"][key]
        check(digest(view(body))==measured["candidate_sha256"],"wrong candidate digest")
        check(digest(view(corrupted.astype("<f8").tobytes()))==
              measured["source_sha256"]==measured["restored_sha256"],"damaged binding")
        matrices[label]=np.frombuffer(body,dtype="<f8").reshape(3,48).copy()
    matrices.update(gd_half4=fit(.5,4),gd_unit=fit(1.,1))
    check(np.array_equal(matrices["repair"],clean) and
          np.array_equal(matrices["gd_unit"],clean),"expected equality")
    check(np.array_equal((matrices["gd_half4"]-clean)*16,corrupted-clean),"four-step control")
    check(np.array_equal(matrices["wrong"]-clean,2*(corrupted-clean)),"wrong sign")
    actors={}
    report={}
    for label,w in matrices.items():
        if label=="clean":
            saved=raw
        elif label=="damaged":
            saved=damaged
        else:
            saved,changes=edit(damaged,corrupted,w)
            check(changes["changed_saved_coordinates"]==126,"change count")
        model=g.codec.decode(saved)
        check(g.codec.protected_words(model)==g.codec.protected_words(g.codec.decode(raw)),"protected")
        del model["nominal_raw"]
        if label in LABELS:
            actors[label]=g.CTX.deploy["NumpyPolicy"](model)
        report[label]=dict(file_sha256=digest(saved),w2_sha256=digest(w.astype("<f8").tobytes()),
                           error_words=int(np.count_nonzero(w!=clean)),frobenius=float(np.linalg.norm(w-clean)),
                           calibration_half_sq=float(np.sum((X@w.T-Y)**2)/128))
    check(report["gd_unit"]["file_sha256"]==report["repair"]["file_sha256"],"unit gradient mismatch")
    check(g.codec.restore(damaged,raw,original_receipt)==raw,"parent restoration")
    return report


def plan(public):
    ctx=g.CTX
    root=ctx.initial(public)
    policies={}
    counts=Counter()
    cache={}
    def predict(label,s):
        key=(label,g.context.canonical(s))
        if key not in cache:
            q=actors[label].predict(public,s)["q"]
            check(np.isfinite(q).all(),"non-finite score")
            action=int(np.argmax(np.where(ctx.legal(public,s),q,-np.inf)))
            cache[key]=(action,np.array(q,dtype="<f8"))
            counts["forward_calls"]+=1
        return cache[key]
    for slot,label in zip(g.LABELS,LABELS,strict=True):
        chosen={}
        def visit(s):
            key=g.context.canonical(s)
            if key in chosen:
                return
            a,_=predict(label,s)
            chosen[key]=a
            if a not in g.TERMINAL:
                for child in g.children(public,s,a):
                    visit(child)
        visit(root)
        policies[slot]=chosen
        counts[label+"_changed_plan"]=int(chosen!=policies[g.LABELS[0]])
    def check_state(s):
        key=g.context.canonical(s)
        if key in seen:
            return
        seen.add(key)
        a,x=predict("clean",s)
        counts["parent_states"]+=1
        for label in LABELS[1:]:
            b,y=predict(label,s)
            check(y[[0,4,5]].tobytes()==x[[0,4,5]].tobytes(),"terminal changed")
            counts[label+"_wrong_actions"]+=int(a!=b)
            counts[label+"_wrong_score_words"]+=int((y.view("u8")!=x.view("u8")).sum())
        if a not in g.TERMINAL:
            for child in g.children(public,s,a):
                check_state(child)
    seen=set()
    check_state(root)
    check(policies[g.LABELS[0]]==policies[g.LABELS[2]],"repair plan differs")
    return public,policies,counts


def main():
    if not __debug__:
        raise SystemExit("assertions required")
    parser=argparse.ArgumentParser()
    parser.add_argument("--evidence",type=Path,required=True)
    parser.add_argument("--bodies",type=Path,required=True)
    parser.add_argument("--receipt",type=Path,default=ROOT/"native.json")
    args=parser.parse_args()
    start=time.perf_counter()
    report=configure(args.evidence,json.loads(args.bodies.read_bytes()),args.receipt)
    sample=g.worlds.sample(SEED,COUNT,"rank-one")
    with ProcessPoolExecutor(3) as pool:
        plans=list(pool.map(plan,sample,chunksize=8))
    stats=Counter()
    for _,_,counts in plans:
        stats.update(counts)
    check(stats["repair_wrong_score_words"]==stats["repair_changed_plan"]==0,"repair not bit-exact")
    with ProcessPoolExecutor(3,initializer=g.eval_init) as pool:
        scores=list(pool.map(g.score,plans,chunksize=8))
    # Score keys are simple storage slots. Restore their public labels here.
    metrics,checks,_=g.analyze([s for s,_ in scores])
    def rename(rows):
        return {law:{label:values[slot] for slot,label in zip(g.LABELS,LABELS,strict=True)}
                for law,values in rows.items()}
    metrics,checks=rename(metrics),rename(checks)
    for law in g.ex.LAWS:
        check(metrics[law]["repair"]==metrics[law]["clean"],"quality changed")
    print(json.dumps(dict(
        seed=SEED,worlds=COUNT,reference="clean",arms=report,quality=metrics,checks=checks,counts=stats,
        unit_rate_same_serialized_model_as_repair=True,unit_rate_separate_forwards=False,
        original_restored=True,production_adopted=False,wall_seconds=time.perf_counter()-start,
        source_sha256=digest(Path(__file__).read_bytes()),protocol_sha256=digest((ROOT/"PROTOCOL.md").read_bytes()),
        native_receipt_sha256=digest(args.receipt.read_bytes())),sort_keys=True,indent=2,allow_nan=False))


if __name__=="__main__":
    main()
