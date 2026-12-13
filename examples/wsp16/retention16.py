"""Read-only PRICE retention audit after both T-only searches have been frozen."""
from pathlib import Path
import sys,json
import numpy as np
from replay16 import lines,panel,load
from engine import I,C,L,bind,digest,simplex,require

SCORE="10ac20ccccf628489bb0b76af4475fd05d4d57915f4cabd297300ff4a78529ff"

def main(root,source,labels,out):
    z=load(source)
    require(digest(labels.read_bytes())==SCORE,"score digest")
    s=np.load(labels)
    i=z["A_ix"];ix=i+32
    require(np.array_equal(s["z"][32:],z["A_z"]) and
            np.array_equal(s["ts"][ix],z["A_t"][i]-z["A_age"]) and
            np.allclose(s["pay"][32:],z["A_pay"],equal_nan=True),"unaligned scores")
    laws={k:simplex(np.stack([a,b]),C)for k,a,b in lines(z)}
    frozen=json.loads((out/"commitment.json").read_text())
    diag=laws[frozen["line"]]
    cal=(L-frozen["u"])*diag[0]+frozen["u"]*diag[1]
    require(digest(cal.tobytes())==frozen["weight_digest"],"line commitment mismatch")
    full=np.load(out/"support_private.npy",allow_pickle=False)
    prior=json.loads((out/"support_commitment.json").read_text())
    require(digest((L*full[1]).tobytes())==prior["law_digest"],"simplex commitment mismatch")
    call=bind(root)
    original=np.r_[z["alpha"],z["beta"]]
    baseline={}
    for name in "TNDWXYZ":
        p=panel(call,z,name)
        p.line(full)
        p.eval(0)
        act,_=p.actions(full[0]*L,0)
        baseline[name]=int(np.count_nonzero(act!=p.float_actions(original)))
    p=panel(call,z,"A")
    target=s["y"][ix]
    ok=target>=0
    def score(w):
        q=w[0]*p.prob[ok]+w[1:]
        y=target[ok].astype(I)
        log=np.log(q[np.arange(len(y)),y])
        return dict(n=int(ok.sum()),nll=float(-log.mean()),hits=int((q.argmax(1)==y).sum()),
            brier=float(np.sum((q-np.eye(7)[y])**2,axis=1).mean()))
    result=dict(score_digest=SCORE,baseline_action_mismatches=baseline,
                original=score(original),rounded=score(full[0]/C),line=score(cal/(L*C)),
                simplex=score(full[1]/C))
    print(result)
    (out/"retention.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")

if __name__=="__main__":main(*map(Path,sys.argv[1:]))
