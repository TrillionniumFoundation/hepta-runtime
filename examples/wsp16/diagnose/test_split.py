"""Phase-isolation tests on real causal inputs with purely synthetic scores and cash."""
from pathlib import Path
import sys,io,json,contextlib,tempfile
from types import SimpleNamespace
import numpy as np
from fresh16 import require,seal,score,filehash,CLOCKS

def run(wsp16,build,agent,states,law):
    rng=np.random.default_rng(16039)
    fixture=dict(np.load(states,allow_pickle=False))
    for k in CLOCKS:
        n=len(fixture[k+"_ix"])
        fixture[k+"_z"]=rng.normal(size=(n,7))
        fixture[k+"_act"]=rng.normal(size=(n,2))
    rejected=[]
    def reject(label,fn,error=ValueError):
        try:fn()
        except error:rejected.append(label);return
        raise AssertionError(label)
    with tempfile.TemporaryDirectory()as td,contextlib.redirect_stdout(io.StringIO()):
        d=Path(td)
        obj=SimpleNamespace(wsp16=wsp16,build=build,agent=agent,states=states,law=law,allow_shadow=True,
                            out=d/"output",view=d/"mock.npz",clock="F",payments=d/"payout.npz")
        np.savez(obj.view,**fixture,F_pay=np.zeros((1,3,2)))
        reject("payment field present during seal",lambda:seal(obj))
        original=fixture["B_cost"].copy();fixture["B_cost"][0]+=1
        np.savez(obj.view,**fixture)
        reject("state drift",lambda:seal(obj))
        fixture["B_cost"]=original
        np.savez(obj.view,**fixture)
        obj.allow_shadow=False
        reject("missing shadow permission",lambda:seal(obj))
        obj.allow_shadow=True
        seal(obj)
        reject("repeat seal",lambda:seal(obj),FileExistsError)
        sealpath=obj.out/"seal.json"
        obj.seal_sha256="0"*64
        reject("wrong pin before payment open",lambda:score(obj))
        obj.seal_sha256=filehash(sealpath)
        paths=obj.out/"sealed_paths.npz"
        raw=paths.read_bytes();paths.write_bytes(raw+b"x")
        reject("action file drift before payment open",lambda:score(obj))
        paths.write_bytes(raw)
        n=len(fixture["F_t"]);r=rng.normal(size=(n,3,2));r[:,:,1]=abs(r[:,:,1])
        np.savez(obj.payments,F_pay=r,F_t=fixture["F_t"]+1)
        reject("misaligned dates",lambda:score(obj))
        np.savez(obj.payments,F_pay=r[:n-4])
        reject("short payment archive",lambda:score(obj))
        r[0,0,0]=np.nan
        np.savez(obj.payments,F_pay=r)
        reject("asymmetric quote hole",lambda:score(obj))
        r[0,0,1]=np.nan
        np.savez(obj.payments,F_pay=r)
        score(obj)
        reject("score overwrite",lambda:score(obj),FileExistsError)
    return dict(seed=16039,synthetic_logits_and_cash=True,denied=rejected,
                valid_seal_accepted=True,valid_score_accepted=True)

if __name__=="__main__":print(json.dumps(run(*map(Path,sys.argv[1:])),indent=2,sort_keys=True))
