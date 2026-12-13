"""Private quote request list for all overlapping raw/calibrated payout gaps."""
from pathlib import Path
import argparse
import hashlib
import json
import sys

import numpy as np

from audit import C, L, SETTLE, VIEW, bind, preflight, require, sha
D = Path(__file__).resolve().parent


def inputs(x,k):
    prefix = "A" if k in "ND" else k
    t,idx,age = [x[prefix+"_"+suffix] for suffix in ("t","ix","age")]
    keep = np.ones(len(t),bool) if k not in "ND" else ((t//86400000 < 20788)==(k=="N"))
    return t[keep],age[keep[idx]]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("libs",type=Path)
    p.add_argument("--wsp16",type=Path,default=D.parent)
    for name in ("sample","view","payments","build","out"):
        p.add_argument("--"+name,type=Path,required=True)
    a = p.parse_args()
    sys.path.insert(0,str(a.wsp16.resolve()))
    import replay16 as module
    native,call = module.bind(a.build),bind(a.libs)
    old = module.load(a.sample)
    require(sha(a.view.read_bytes())==VIEW and sha(a.payments.read_bytes())==SETTLE,"input")
    new = dict(np.load(a.view,allow_pickle=False))
    new.update(np.load(a.payments,allow_pickle=False))
    rows = {}
    for k in "TNDYWXZBCF":
        x = new if k in "BCF" else old
        times,ages = inputs(x,k)
        panel = module.panel(native,x,k)
        prior = module.simplex(np.r_[x["alpha"],x["beta"]],C)
        law = np.stack([prior,np.r_[C,np.zeros(7,dtype="<i8")]])
        panel.line(law)
        acts = np.stack([panel.actions(law[i]*L,i*L)[0]for i in (1,0)],1)
        has = np.zeros(len(times),bool)
        has[panel.idx] = True
        available = np.isfinite(panel.pay[:,:,0])
        _,missing = preflight(call,acts,has,available)
        for i,t in enumerate(times[panel.idx]):
            q = int(t)
            require(q not in rows,"duplicate decision timestamp")
            values = [None if not np.isfinite(d) else [round(d*1e8),round(c*1e8)]
                      for d,c in panel.pay[panel.idx[i]]]
            rows[q] = [q,q-int(ages[i]),int(missing[panel.idx[i]].any()),values,k]
    focus = {q for q,r in rows.items() if r[2]}
    complete = [q for q,r in sorted(rows.items()) if None not in r[3]]
    controls = set()
    for q in sorted(focus):
        pool = [t for t in complete if t//3600000==q//3600000]
        if pool:
            controls.add(min(pool,key=lambda x:(abs(x-q),x)))
    require(len(focus)==284 and sum(rows[q][3].count(None)for q in focus)==664,"target count")
    wire = (json.dumps([rows[q]for q in sorted(focus|controls)],separators=(",",":"))+"\n").encode()
    with a.out.open("xb") as f:
        f.write(wire)
    print(len(rows),len(focus),len(controls),len(wire),hashlib.sha256(wire).hexdigest())


if __name__=="__main__":
    main()
