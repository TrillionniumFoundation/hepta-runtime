"""After freezing masks, count missing quote paths. No sign or magnitude of profit is scored."""
from pathlib import Path
from itertools import product
import argparse
import json
import numpy as np

from request import sha,require,KEYS,OLD
from forecast import follow,PROTOCOL,D
SETTLE = "707a50ee0f092a9b00eeb0610e5553ba7c4b6f53fba68dd608e42874889c46d3"
SEAL = "d0f78f8fdee7d89e5bdcea2e55e5572cbe5285b47221bab101c3e71ba6ac2248"
ALL = np.asarray(list(product((False,True),repeat=4)))


def avail(k,old,new):
    if k in "BCF":
        pay = new[k+"_pay"]
    elif k in "ND":
        t = old["A_t"]
        pay = old["A_pay"][(t//86400000<20788)==(k=="N")]
    else:
        pay = old[k+"_pay"]
    valid = np.isfinite(pay)
    require(np.array_equal(valid[:,:,0],valid[:,:,1]),"inconsistent coverage")
    return valid[:,:,0]


def stats(acts,mask,old,have):
    opened,initial = acts!=0,old!=0
    hits = initial & (acts==old)
    holes = opened.any(2)[:,:,None]&~have[None]
    return {
        "eligible":mask.sum(1),
        "emitted":opened.sum((1,2)),
        "active":opened.any(2).sum(1),
        "unchanged":hits.sum((1,2)),
        "raw_retained":hits[:,:,0].sum(1),
        "cal_retained":hits[:,:,1].sum(1),
        "new":(opened&~hits).sum((1,2)),
        "hole_slots":holes.any(2).sum(1),
        "slot_lag":holes.sum((1,2)),
        "failed_rows":((opened[:,:,:,None]&~have[None,:,None,:]).any(1)).sum((1,2))*4,
        "new_hole_slots":((opened&~hits).any(2)&~have.all(1)).sum(1),
    }


def summarize(policies,panels,have):
    aggregate = {}
    by_clock = {}
    for k,data in panels.items():
        old,mask,times = data["actions"][0],data["masks"],data["t"]
        by_clock[k] = {}
        for mode in ("actions","virtual"):
            A = data[mode]
            z = stats(A,mask,old,have[k])
            days = np.unique(times//86400000)
            per = np.stack([(A[:,times//86400000==day]!=0).any(1) for day in days],1).sum(1)
            target = aggregate.setdefault(mode,{})
            for key,values in z.items():
                target[key] = target.get(key,0)+values
            target["clocks_with_three_days_per_readout"] = target.get(
                "clocks_with_three_days_per_readout",0)+(per.min(1)>=3).astype(int)
            target["complete_clocks"] = target.get("complete_clocks",0)+(z["hole_slots"]==0).astype(int)
            by_clock[k][mode] = {
                policies[j]:dict({name:int(v[j])for name,v in z.items()},days=per[j].tolist())
                for j in (0,1)
            }
    result = {}
    for mode,v in aggregate.items():
        result[mode] = {name:{key:int(val[j])for key,val in v.items()}for j,name in enumerate(policies)}
    return result,by_clock


def stack(panels,have):
    # Every clock contributes an integral number of episodes.
    table = np.concatenate([p["signals"] for p in panels.values()])
    old = np.concatenate([p["actions"][0] for p in panels.values()])
    observed = np.concatenate([p["masks"][0] for p in panels.values()])
    time = np.concatenate([p["t"] for p in panels.values()])
    require(len(np.unique(time[observed]))==observed.sum()==2569,"timestamp indexing")
    known = np.concatenate(list(have.values()))
    risk = np.zeros((len(time),6),float)
    risk[observed,:2] = np.concatenate([np.c_[p["age"],p["cost"]] for p in panels.values()])
    n300,n60,gap,late,ambiguity = np.concatenate([p["statistics"] for p in panels.values()]).T
    require(not np.any(ambiguity),"unexpected ambiguity")
    risk[observed,2:] = np.c_[gap,late,-n300,-n60]
    return table,old,observed,known,risk,(time//3600000%24)//4


def closure(observed,unsafe,risks,session):
    # A gate monotone in these hazards must close every state weakly worse
    # than a mandatory closure within its comparability class.
    closed = np.zeros(len(observed),bool)
    for j in np.flatnonzero(unsafe):
        worse = observed & (session==session[j])
        for row in risks.T:
            worse &= row>=row[j]
        closed |= worse
    return closed


def bound(data,mode,fields=None,session_specific=False):
    table,old,observed,known,risk,session = data
    virtual = mode=="virtual"
    n = len(table)//4
    masks = np.tile(ALL,(1,n))&observed
    sent = old*masks[:,:,None] if virtual else follow(table,masks)
    holes = (sent!=0).any(2)&~known.all(1)
    retained = (((old!=0)&(sent==old)).sum(2)).reshape(16,n,4).sum(2)
    valid = ~holes.reshape(16,n,4).any(2)
    M = masks.reshape(16,n,4)
    forced = np.zeros(len(observed),bool)
    rounds = 0
    if fields is not None:
        risk = risk[:,fields]
        if not session_specific:
            session = np.zeros_like(session)
        # Enforce necessary within-episode closure constraints exactly.
        for p in range(4):
            for q in range(4):
                lower = (risk[p::4]<=risk[q::4]).all(1)&(session[p::4]==session[q::4])&observed[p::4]
                valid &= ~(lower[None,:]&M[:,:,q]&~M[:,:,p])
    while True:
        rounds += 1
        require(np.all(valid[0]),"the all-WAIT schedule must remain feasible")
        blocked = observed & ~np.any(M & valid[:,:,None],axis=0).ravel()
        updated = blocked if fields is None else closure(observed,blocked,risk,session)
        require(np.all(updated[forced]),"nonmonotone exclusions")
        if np.array_equal(updated,forced):
            break
        forced = updated
        valid &= ~(M&forced.reshape(1,n,4)).any(2)
    maximum = int(np.where(valid,retained,-1).max(0).sum())
    mask_max = int(np.where(valid,M.sum(2),-1).max(0).sum())
    # A downward-closed maximal mask is a witness only if its actual
    # recomputed path is itself fully quoted.
    test = (~forced&observed)[None,:]
    path = old*test[:,:,None] if virtual else follow(table,test)
    u = {k:int(v[0])for k,v in stats(path,test,old,known).items()}
    result = dict(forced_closed=int(forced.sum()),rounds=rounds,retention_upper=maximum,
                  observation_upper=mask_max,maximal_mask=u,
                  retention_attained=bool(u["unchanged"]==maximum and u["slot_lag"]==0))
    if fields is None:
        # Separability proves the upper bound is sharp for a hindsight
        # selector unconstrained by state sharing.
        winner = np.where(valid,retained,-1).argmax(0)
        proposed = M[winner,np.arange(n)].reshape(1,-1)
        realization = old*proposed[:,:,None] if virtual else follow(table,proposed)
        detail = {k:int(v[0])for k,v in stats(realization,proposed,old,known).items()}
        require(detail["unchanged"]==maximum and not detail["slot_lag"],"independent witness")
        result.update(independent_mask=detail,retention_attained=True)
    if virtual:
        require(result["retention_attained"],"virtual closure must be sharp")
    return result


def fit_bounds(data):
    comparisons = {
        "unconstrained":(None,False),"age_spread":([0,1],False),"silence":([2,3],False),
        "rate":([4,5],False),"arrival":([2,3,4,5],False),
        "arrival_age_spread":(list(range(6)),False),
        "arrival_age_spread_sessions":(list(range(6)),True)
    }
    return {mode:{k:bound(data,mode,*opts)for k,opts in comparisons.items()}
            for mode in ("actions","virtual")}


def load(args):
    check = args.frozen/"seal.json"
    require(sha(check.read_bytes())==SEAL,"rule set")
    r = json.loads(check.read_text())
    tape = args.frozen/"causal.npz"
    inputs = args.frozen/"view.npz"
    require(sha(tape.read_bytes())==r["archive"] and sha(inputs.read_bytes())==r["view"] and
            r["protocol"]==PROTOCOL and r["code"]==sha((D/"forecast.py").read_bytes()),"forecast binding")
    arrays = np.load(tape,allow_pickle=False)
    x = np.load(inputs,allow_pickle=False)
    require(sha(args.sample.read_bytes())==OLD and sha(args.settlements.read_bytes())==SETTLE,"labels")
    old,new = [np.load(p,allow_pickle=False)for p in (args.sample,args.settlements)]
    reference = json.loads((args.preflight/"evidence/coverage.json").read_text())["panels"]
    panels,have = {},{}
    for k in KEYS:
        p = {f:x[k+"_"+f] for f in ("statistics","age","cost","t")}
        p.update({f:arrays[k+"_"+f] for f in ("masks","actions","virtual","signals")})
        require(np.array_equal(follow(p["signals"],p["masks"]),p["actions"]),"recomputed paths")
        require(np.array_equal(p["actions"][0]*p["masks"][:,:,None],p["virtual"]),"virtual paths")
        for i,field in enumerate(("raw_path","calibrated_path")):
            require(sha(p["actions"][0,:,i].tobytes())==reference[k][field],"historical base")
        panels[k] = p
        have[k] = avail(k,old,new)
    return r["names"],panels,have


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--preflight",type=Path,default=D.parent/"preflight")
    for name in ("frozen","sample","settlements","output"):
        p.add_argument(name,type=Path)
    args = p.parse_args()
    names,panels,have = load(args)
    aggregate,by_clock = summarize(names,panels,have)
    data = stack(panels,have)
    bounds = fit_bounds(data)
    for mode,rules in aggregate.items():
        require(rules["all"]["hole_slots"]==284 and rules["all"]["slot_lag"]==664,"original gaps")
        print(mode,rules["all"],rules["primary"])
        print("zero holes",[(n,r["unchanged"])for n,r in rules.items()if r["slot_lag"]==0])
        for name,z in bounds[mode].items():
            print(mode,name,z["retention_upper"],z["retention_attained"],z["maximal_mask"]["hole_slots"])
    result = dict(seal=SEAL,policies=aggregate,by_clock=by_clock,hindsight_bounds=bounds)
    with args.output.open("x") as f:
        json.dump(result,f,sort_keys=True,indent=2)
        f.write("\n")


if __name__=="__main__":
    main()
