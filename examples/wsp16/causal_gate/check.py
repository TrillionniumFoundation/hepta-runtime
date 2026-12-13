"""Independent replays and exhaustive small instances for the closure upper bounds."""
import argparse
import itertools
import json
from pathlib import Path

import numpy as np

from request import require,sha,KEYS
from evaluate import ALL,SEAL,bound
from forecast import follow


def scalar(table,opened,virtual):
    left = [2,2]
    rows = []
    for i,(keep,channels) in enumerate(zip(opened,table)):
        if i%4==0:
            left = [2,2]
        row = []
        for j,actions in enumerate(channels):
            a = int(actions[left[j]-1]) if left[j] else 0
            row.append(a if keep else 0)
            if virtual or keep:
                left[j] -= abs(a)
        rows.append(row)
    return np.asarray(rows,dtype="i1")


def validate_bounds():
    rng = np.random.default_rng(16053)
    masks = np.asarray(list(itertools.product((False,True),repeat=8)))
    tight = 0
    for _ in range(64):
        on = rng.random(8)>.15
        available = rng.random((8,3))>.15
        signals = rng.integers(-1,2,(8,2,2))
        signals[~on] = 0
        base = scalar(signals,on,False)
        risk = rng.integers(0,4,(8,3))
        group = rng.integers(0,2,8)
        items = (signals,base,on,available,risk,group)
        for fields,session in [(None,False),([0,1],False),([0,1,2],True)]:
            feasible = ~(masks&~on).any(1)
            if fields is not None:
                for i,j in itertools.permutations(np.flatnonzero(on),2):
                    if (not session or group[i]==group[j]) and np.all(risk[i,fields]<=risk[j,fields]):
                        feasible &= masks[:,i]|~masks[:,j]
            for method in ("virtual","actions"):
                best = 0
                largest = 0
                for mask in masks[feasible]:
                    a = scalar(signals,mask,method=="virtual")
                    if np.any(a[~available.all(1)]):
                        continue
                    kept = int(((base!=0)&(base==a)).sum())
                    best = max(kept,best)
                    largest = max(mask.sum(),largest)
                result = bound(items,method,fields,session)
                require(best<=result["retention_upper"] and largest<=result["observation_upper"],"false exclusion")
                require(not result["retention_attained"] or best==result["retention_upper"],"false sharpness")
                tight += int(best==result["retention_upper"])
    print("validated",64*3*2,"exhaustive comparisons, tight",tight)
    return dict(instances=64,masks_per_instance=256,comparisons=384,tight=tight)


def support(root):
    seal = root/"seal.json"
    require(sha(seal.read_bytes())==SEAL,"seal")
    summary = json.loads(seal.read_text())
    for k,name in [("archive","causal.npz"),("view","view.npz")]:
        require(sha((root/name).read_bytes())==summary[k],"archive binding")
    view = np.load(root/"view.npz",allow_pickle=False)
    data = np.load(root/"causal.npz",allow_pickle=False)
    result = {}
    for key in KEYS:
        table = data[key+"_signals"]
        masks = data[key+"_masks"]
        acts = data[key+"_actions"]
        virtual = data[key+"_virtual"]
        dates = view[key+"_t"]//86400000
        for mask,a,b in zip(masks,acts,virtual):
            require(np.array_equal(a,scalar(table,mask,False)),"ordinary rights mismatch")
            require(np.array_equal(b,scalar(table,mask,True)),"virtual rights mismatch")
        record = {}
        for name in ("primary","gap_ms_4000","n300_900"):
            j = summary["names"].index(name)
            observed = view[key+"_ix"]
            age = view[key+"_age"]
            n5,n1,gap,_,ambiguity = view[key+"_statistics"].T
            allowed = {
                "primary":(age<=1000)&(n5>=300)&(n1>=60)&(gap<=5000)&(ambiguity==0),
                "gap_ms_4000":gap<=4000,"n300_900":n5>=900
            }[name]
            require(np.array_equal(np.flatnonzero(masks[j]),observed[allowed]),"rule drift")
            actions = acts[j]
            record[name] = dict(
                observed=int(masks[j].sum()),active=int(actions.any(1).sum()),executions=int((actions!=0).sum()),
                retained=int(((actions==acts[0])&(actions!=0)).sum()),
                days=[len(np.unique(dates[actions[:,s]!=0])) for s in range(2)])
        attainable = follow(table,np.tile(ALL,(1,len(table)//4))&masks[0])
        envelope = np.any(table!=0,axis=2)
        require(np.all(~np.any(attainable!=0,axis=0)|envelope),"signal envelope")
        record["signal_days"]=[len(np.unique(dates[envelope[:,s]])) for s in range(2)]
        record["legal_days"]=[len(np.unique(dates[np.any(attainable[:,:,s]!=0,axis=0)])) for s in range(2)]
        record["calibrated_call_signals"] = int((table[:,1,:]==1).sum())
        result[key] = record
    require(result["D"]["signal_days"]==[3,2] and result["D"]["legal_days"]==[3,2],"D support")
    require(all(row["calibrated_call_signals"]==0 for row in result.values()),"v8 calibration")
    return result


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--frozen",type=Path)
    p.add_argument("--out",type=Path)
    a = p.parse_args()
    result = {"tests":validate_bounds()}
    if a.frozen:
        result["support"] = support(a.frozen)
    if a.out:
        with a.out.open("x") as f:
            json.dump(result,f,sort_keys=True,indent=2)
            f.write("\n")


if __name__=="__main__":
    main()
