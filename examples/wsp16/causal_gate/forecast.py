"""Build the label-free masks and reference paths on a stripped causal view."""
from pathlib import Path
import argparse
import ctypes as ct
import json
import sys
import numpy as np

from request import sha,require,KEYS
from prepare import QUERY,QUOTES

D = Path(__file__).resolve().parent
PROTOCOL = "e83cf8a4331ee87b38f3590a532e9429d82bf30b2e166a7f29f57e3adf17d605"
DT = np.dtype("<i8")
FIELDS = ("age","cost","code","post","z","t","ix","V","M","alpha","beta","statistics")


def bind(path):
    ref = json.loads((D/"evidence/build.json").read_text())["guard16"]
    lib = path/"libguard16.so"
    require(sha((D/"code/guard16.hepta").read_bytes())==ref["source_sha256"] and
            sha(lib.read_bytes())==ref["artifact_sha256"],"HIA guard identity")
    fn = ct.CDLL(str(lib.resolve())).guard16
    fn.argtypes = [ct.c_void_p,ct.c_uint64]*2
    fn.restype = ct.c_uint64

    def guard(data,expected=0):
        x = np.ascontiguousarray(data,DT)
        y = np.zeros((len(data),5),DT)
        r = fn(x.ctypes.data,x.nbytes,y.ctypes.data,y.nbytes)
        require(r==expected,"guard status")
        return y
    return guard


def policies(x,protocol):
    age,cost = x["age"],x["cost"]
    clock = (x["t"][x["ix"]]//3600000)%24
    m,s,g,l,a = x["statistics"].T
    rules = {"all":np.ones(len(m),bool),"primary":(age<=1000)&(m>=300)&(s>=60)&(g<=5000)&(a==0)}
    grid = protocol["grid"]
    for key,values in [("age_ms",age),("spread_bp",cost),("gap_ms",g)]:
        for b in grid[key]:
            rules[f"{key}_{b}"] = values<=b
    for start,end in grid["utc_hours_half_open"]:
        rules[f"utc_{start}_{end}"] = (clock>=start)&(clock<end)
    for b in grid["timeout_per_mille"]:
        rules[f"timeout_{b}"] = 1000*l<=b*295001
    for y,z in zip(grid["n300"],grid["n60"]):
        rules[f"n300_{y}"] = m>=y
        rules[f"n60_{z}"] = s>=z
        rules[f"rate_{y}"] = (m>=y)&(s>=z)
        rules[f"rate_gap_{y}"] = (m>=y)&(s>=z)&(g<=5000)
    return rules


def follow(table,mask):
    # table has dimensions [slot, readout, remaining rights minus one].
    # mask has dimensions [systems,slot]. Ordinary rejection spends no rights.
    n = len(table)
    p = table.reshape(-1,4,2,2)
    m = np.atleast_2d(mask).reshape(-1,n//4,4)
    left = np.full((len(m),n//4,2),2,DT)
    out = np.zeros((len(m),n//4,4,2),dtype="i1")
    for j in range(4):
        signal = np.where(left==2,p[None,:,j,:,1],p[None,:,j,:,0])
        action = np.where(m[:,:,j,None] & (left>0),signal,0)
        out[:,:,j] = action
        left -= np.abs(action)
    return out.reshape(len(m),n,2)


def signals(e,core,x):
    idx,cost,logits = x["ix"],x["cost"],x["z"]
    v = x["V"]*15/16
    h = np.stack([np.clip(s*x["M"]-cost[:,None,None]-.1+v[idx%4,:2,None],-4,4)
                  -v[idx%4,1:,None] for s in (1,-1)],axis=2)
    p = np.exp(logits-logits.max(1,keepdims=True))
    p /= p.sum(1,keepdims=True)
    w = e.simplex(np.r_[x["alpha"],x["beta"]],e.C)
    law = np.stack([np.r_[e.C,np.zeros(7,DT)],w])
    _,cuts = e.native_cuts(core,law,np.rint(e.H*h).astype(DT).reshape(-1,2,7),
                           np.repeat(e.simplex(p,e.P),2,axis=0))
    table = np.zeros((len(x["t"]),2,2),DT)
    for side,u in enumerate((0,e.L)):
        c,d,pc = e.truth(cuts,u)[:,:3].T
        fixed = np.where(c|d,np.where(pc,-1,1),0).reshape(-1,2)
        q = (law[side,0]*p+law[side,1:])/e.C
        values = (h*q[:,None,None,:]).sum(3)
        binary = np.where(values.max(2)>0,np.where(values[:,:,1]>values[:,:,0],-1,1),0)
        require(np.array_equal(fixed,binary),"signal mismatch")
        table[idx,side] = fixed
    return table


def exercise(guard):
    rng = np.random.default_rng(16052)
    n = 4092
    rows = np.zeros((n,11),DT)
    rows[:,0] = 1
    rows[:,1] = rng.integers(0,1500,n)
    rows[:,2] = rng.integers(260,900,n)
    rows[:,3] = rng.integers(40,160,n)
    rows[:,4] = rng.integers(0,6500,n)
    rows[:,5] = rng.integers(0,295001,n)
    rows[:,6] = rng.integers(0,2,n)
    rows[:,7:] = rng.integers(-1,2,(n,4))
    rows[0] = [1,1000,300,60,5000,0,0,1,1,-1,-1]
    y = guard(rows)
    a = rows.T
    mask = (a[1]<=1000)&(a[2]>=300)&(a[3]>=60)&(a[4]<=5000)&(a[6]==0)
    table = rows[:,7:].reshape(-1,2,2)
    reference = follow(table,np.ones(n,bool))[0]
    require(mask[0] and np.array_equal(y,np.c_[mask,follow(table,mask)[0],reference*mask[:,None]]),
            "dual budgets")
    for j,v in enumerate([2,5001,-1,301,300001,295002,-1,2,-2,-2,2]):
        bad = rows[:4].copy()
        bad[0,j]=v
        guard(bad,1)
    guard(rows[:3],1)
    guard(np.zeros((4,10)),1)
    guard(np.zeros((4096,11)),1)
    return dict(synthetic_rows=n,rejected_inputs=14)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("guard",type=Path)
    p.add_argument("--wsp16",type=Path,default=D.parent)
    for name in ("view","build","out"):
        p.add_argument("--"+name,type=Path)
    a = p.parse_args()
    guard = bind(a.guard)
    tests = exercise(guard)
    print(tests)
    if not a.view:
        return
    protocol = D/"protocol.json"
    require(sha(protocol.read_bytes())==PROTOCOL,"policy revision")
    spec = json.loads(protocol.read_text())
    sys.path.insert(0,str(a.wsp16.resolve()))
    import engine as e
    require(json.loads((a.build/"build.json").read_text())==
            json.loads((a.wsp16/"evidence/build.json").read_text()),"build identity")
    core = e.bind(a.build)
    view = np.load(a.view,allow_pickle=False)
    require(set(view.files)=={k+"_"+key for k in KEYS for key in FIELDS},"causal fields")
    record = dict(tests=tests,protocol=PROTOCOL,query=QUERY,quotes=QUOTES,view=sha(a.view.read_bytes()),
                  code=sha(Path(__file__).read_bytes()),panels={})
    archive = {}
    for k in KEYS:
        x = {f:view[k+"_"+f]for f in FIELDS}
        rules = policies(x,spec)
        names = list(rules)
        require(record.setdefault("names",names)==names,"policy order")
        mask = np.zeros((len(rules),len(x["t"])),bool)
        ix = x["ix"]
        mask[:,ix] = np.stack(list(rules.values()))
        table = signals(e,core,x)
        sent = follow(table,mask)
        virtual = sent[0]*mask[:,:,None]
        wire = np.zeros((len(table),11),DT)
        wire[ix,:7] = np.c_[np.ones(len(ix),DT),x["age"],x["statistics"]]
        wire[:,7:] = table.reshape(-1,4)
        out = guard(wire)
        require(np.array_equal(out,np.c_[mask[1],sent[1],virtual[1]]),"HIA and Python disagree")
        record["panels"][k] = dict(rows=len(ix),primary=int(mask[1].sum()),
                                   base_raw=sha(sent[0,:,0].tobytes()),base_cal=sha(sent[0,:,1].tobytes()),
                                   masks=sha(mask.tobytes()),physical=sha(sent.tobytes()),virtual=sha(virtual.tobytes()))
        for name,value in [("actions",sent),("virtual",virtual),("masks",mask),("signals",table)]:
            archive[k+"_"+name] = value
    a.out.mkdir(exist_ok=True)
    path = a.out/"causal.npz"
    with path.open("xb") as f:
        np.savez_compressed(f,**archive)
    record["archive"] = sha(path.read_bytes())
    doc = (json.dumps(record,sort_keys=True,indent=2)+"\n").encode()
    with (a.out/"seal.json").open("xb") as f:
        f.write(doc)
    print(sha(doc),len(names),sum(r["primary"] for r in record["panels"].values()))


if __name__=="__main__":
    main()
