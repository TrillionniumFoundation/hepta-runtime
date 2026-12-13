"""Cheap admissibility check followed by a separate hindsight capacity audit."""
from __future__ import annotations

import argparse
import ctypes as ct
import hashlib
import itertools
import json
from pathlib import Path
import sys

import numpy as np

D = Path(__file__).resolve().parent
DT = np.dtype("<i8")
Q, C, L, MISS = 2**32, 2**20, 2**14, -(2**62)
SCHEDULES = np.array([r for r in itertools.product((0,1,-1),repeat=4) if sum(map(abs,r))<=2],DT)
VIEW = "1bc69f7c57198431b5fece813609f05d97ec54c895f57cf65a3c0481fa678e87"
SETTLE = "707a50ee0f092a9b00eeb0610e5553ba7c4b6f53fba68dd608e42874889c46d3"
BASE = "30456a0cdfc5d7b52836d7564eac3e0acf605e06e7d2abf6ab1220edba0e0f85"


def require(x, label):
    if not x:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(path, record):
    with path.open("x") as f:
        json.dump(record, f, sort_keys=True, indent=2, allow_nan=False)
        f.write("\n")


def bind(libs):
    reference = json.loads((D/"evidence/build.json").read_text())
    kernels = {}
    for name in ("preflight16", "capacity16"):
        path = libs/f"lib{name}.so"
        expect = reference[name]
        require(sha(path.read_bytes())==expect["artifact_sha256"] and
                sha((D/"code"/f"{name}.hepta").read_bytes())==expect["source_sha256"], "kernel identity")
        fn = getattr(ct.CDLL(str(path.resolve())),name)
        fn.argtypes = [ct.c_void_p, ct.c_uint64]*2
        fn.restype = ct.c_uint64
        kernels[name] = fn

    def call(name, data, shape, status=0):
        x = np.ascontiguousarray(data,dtype=DT)
        z = np.zeros(shape,DT)
        result = kernels[name](x.ctypes.data,x.nbytes,z.ctypes.data,z.nbytes)
        require(result==status, name+" unexpected status")
        return z
    return call


def preflight(call, actions, observed, available, mutable=(1,1)):
    a = np.asarray(actions,DT)
    n = len(a)
    require(a.shape==(n,2) and 4<=n<=4092 and n%4==0, "action layout")
    require(np.all(np.abs(a)<=1) and np.all(np.abs(a.reshape(-1,4,2)).sum(1)<=2), "rights")
    require(observed.shape==(n,) and available.shape==(n,3) and available.dtype==observed.dtype==bool,"mask")
    require(not np.any(a[~observed]),"unobserved action")
    wire = np.r_[16051, mutable, np.c_[a,observed,available].ravel()]
    out = call("preflight16", wire, 13)
    raw, cal = ((a[:,i]!=0)[:,None] & ~available for i in range(2))
    missing = raw|cal
    flags = (1-mutable[0]) + 2*(1-mutable[1]) + 4*int(missing.any())
    reference = np.r_[flags,(a!=0).sum(0),raw.sum(0),cal.sum(0),missing.sum(0),missing.any(1).sum()]
    require(np.array_equal(reference,out),"preflight disagreement")
    return out, missing


def brute_force(pay, on):
    # All 33 legal tapes per episode. Signed floor division and parity handle
    # negative half-ticks independently of the native absolute-value design.
    n = len(pay)
    legitimate = np.ones((n,len(SCHEDULES)),bool)
    value = np.zeros(legitimate.shape,DT)
    for j in range(3,-1,-1):
        side = SCHEDULES[None,:,j]
        legitimate &= (side==0) | on[:,j,None]
        reward = np.where(side>0,pay[:,j,0,None],np.where(side<0,pay[:,j,1,None],0))
        q,r = np.divmod(15*value,16)
        discount = q + ((r>8)|((r==8)&(q%2==1)))
        value = np.clip(reward+discount,-4*Q,4*Q)
    return np.where(legitimate,value,-5*Q).max(1)


def best(call, pay, on):
    n = len(pay)
    require(pay.shape==(n,4,2) and on.shape==(n,4) and on.dtype==bool,"capacity layout")
    x = np.concatenate((on[:,:,None],np.where(on[:,:,None],pay,0)),axis=2).astype(DT)
    val,code = call("capacity16",x,(n,2)).T
    require(np.array_equal(val,brute_force(x[:,:,1:],on)),"exhaustive comparison")
    require(np.all((code>=0)&(code<81)), "invalid ternary schedule")
    actions = np.array([0,1,-1],DT)[(code[:,None]//np.array([1,3,9,27],DT))%3]
    require(not np.any(actions[~on]) and np.all(abs(actions).sum(1)<=2), "invalid tape")
    v = np.zeros(n, DT)
    for j in range(3,-1,-1):
        payment = np.where(actions[:,j]==0,0,np.where(actions[:,j]>0,pay[:,j,0],pay[:,j,1]))
        v = np.clip(payment+np.rint(15*v.astype(float)/16).astype(DT),-4*Q,4*Q)
    require(np.array_equal(v,val),"tape does not attain value")
    return val, actions


def test(call):
    rng = np.random.default_rng(16051)
    for n in (1,3,257,4096):
        on = rng.integers(0,2,(n,4)).astype(bool)
        pay = rng.integers(-128*Q,128*Q+1,(n,4,2),dtype=DT)
        pay[::2] = rng.integers(-6*Q,6*Q,(len(pay[::2]),4,2),dtype=DT)
        if n>1:
            pay[1] = [[-20*Q,-45*Q],[8,8],[8,8],[8,8]]
            on[1] = True
        best(call,pay,on)
    counts = 0
    for n in (4,12,52,4092):
        for mutable in itertools.product([0,1],repeat=2):
            for pattern in range(12):
                a = SCHEDULES[rng.integers(0,len(SCHEDULES),(n//4,2))].transpose(0,2,1).reshape(n,2)
                on = rng.integers(0,2,n).astype(bool)
                a[~on] = 0
                have = rng.integers(0,2,(n,3)).astype(bool)
                if pattern%2==0:
                    have[:] = True
                preflight(call,a,on,have,mutable)
                counts += 1
    base = np.r_[16051,1,1,np.tile([0,0,1,1,1,1],4)]
    corrupt = 0
    for i,x in [(0,-1),(1,2),(2,-1),(3,2),(4,-2),(5,2),(6,-1),(7,2),(8,2),(26,2)]:
        a = base.copy()
        a[i] = x
        call("preflight16",a,13,1)
        corrupt += 1
    a = base.copy()
    a[3:6]=[1,1,0]
    call("preflight16",a,13,1)
    a = base.copy()
    a[3::6] = 1
    call("preflight16",a,13,1)
    for n in (0,1,9,26,28):
        call("preflight16",np.zeros(n,DT),13,1)
    call("preflight16",base,12,1)
    for n in (0,1,11,13):
        call("capacity16",np.zeros(n,DT),2,1)
    for i,x in [(0,2),(1,128*Q+1),(8,-128*Q-1)]:
        wire=np.zeros(12,DT)
        wire[i] = x
        call("capacity16",wire,2,1)
    return dict(preflights=counts,rejections=corrupt+15,episodes=4357,schedules_per_episode=len(SCHEDULES))


def summarize(panel, act, native):
    # Recompute details rather than extracting compressed metrics from the old records.
    panel.base = None
    summary = panel.settle(act)
    out = np.zeros((12,panel.ep,4),DT)
    native("settle",panel.rewards,out)
    require(np.array_equal(out,panel.base),"repeat mismatch")
    return summary,out


def analyze(module, native, call, x, key):
    panel = module.panel(native,x,key)
    base = module.simplex(np.r_[x["alpha"],x["beta"]],C)
    require(sha((base/C).astype("<f4").tobytes())==BASE,"base payload mismatch")
    law = np.stack([base,np.r_[C,np.zeros(7,DT)]])
    panel.line(law)
    paths = []
    for i in (1,0):
        a,_ = panel.actions(law[i]*L, i*L)
        require(np.array_equal(a,panel.float_actions(law[i]/C)),"float action disagreement")
        paths.append(a)
    acts = np.stack(paths,1)
    observed = np.zeros(panel.n,bool)
    observed[panel.idx] = True
    available = np.isfinite(panel.pay[:,:,0])
    require(np.array_equal(available,np.isfinite(panel.pay[:,:,1])), "directional payoff availability")
    flags, holes = preflight(call,acts,observed,available)
    frozen,_ = preflight(call,acts,observed,available,(0,1))
    counts = dict(raw_executions=int(flags[1]),calibrated_executions=int(flags[2]),
                  raw_by_lag=flags[3:6].tolist(),calibrated_by_lag=flags[6:9].tolist(),
                  union_by_lag=flags[9:12].tolist(),union_slots=int(flags[12]),
                  union_slot_lags=int(flags[9:12].sum()),unlocked_mask=int(flags[0]),
                  frozen_price_mask=int(frozen[0]))
    # All computations below are diagnostic, after seeing outcomes. No actual model is fitted.
    ok = (observed & available.all(1)).reshape(-1,4)
    source = []
    for i,a in enumerate(paths):
        _,r = summarize(panel,a,native)
        u = r[:,:,1].sum(1)
        require(np.array_equal(u,np.repeat(flags[3+i*3:6+i*3],4)), "fee sharing")
        source.append(r)
    source = np.stack(source)
    pay = panel.rewards[:,:,:,1:].copy()
    caps = np.stack([best(call,scenario,ok)[0] for scenario in pay])
    envelope, witness = best(call,pay.min(0),ok)
    _,r = summarize(panel,witness.ravel(),native)
    require(np.all(r[:,:,1]==0) and np.all(r[:,:,2]>=envelope) and
            np.all(r[:,:,2]<=caps) and np.array_equal(r[:,:,2],r[:,:,3]), "capacity sandwich")
    # Cross-check cash, lower NDU and paired lower-minus-upper under all date deletions.
    robust = []
    for i in (0,1):
        panel.base = source[i]
        robust.append(panel.settle(witness.ravel()))
    old = source[:,:,:,2].sum(2)//panel.ep
    trial = r[:,:,2].sum(1)//panel.ep
    upper = caps.sum(1)//panel.ep
    unknown = source[:,:,:,1].sum(2)
    threshold = np.maximum(old,0)
    details = dict(
        episodes=panel.ep,observations=len(panel.idx),coverage=counts,
        unknown_scenarios=int((unknown>0).sum()),missing_total_across_fees=int(unknown.sum()),
        source_mean_lower_q32=old.tolist(),source_unknown=unknown.tolist(),
        optimistic_mean_ceiling_q32=upper.tolist(),hindsight_mean_q32=trial.tolist(),
        ceiling_disqualifications=int((upper<=threshold).sum()),
        hindsight_hash=sha(witness.astype("i1").tobytes()),hindsight_worst_mean_gain_q32=int((trial-old).min()),
        hindsight_calls=int((witness==1).sum()),hindsight_puts=int((witness==-1).sum()),
        hindsight_robust_absolute=robust[0]["robust"],
        hindsight_robust_relative=[rec["gain"] for rec in robust],
        raw_path=sha(acts[:,0].astype("i1").tobytes()),calibrated_path=sha(acts[:,1].astype("i1").tobytes()))
    # Unique keys within a clock are schedule index and delay. Across clocks numerical
    # timestamps can coincide. Do not assume that two protocols share one raw observation.
    require(int(holes.sum())==counts["union_slot_lags"], "union disagreement")
    return details


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("libs",type=Path)
    parser.add_argument("--wsp16",type=Path,default=D.parent)
    parser.add_argument("--build",type=Path)
    parser.add_argument("--sample",type=Path)
    parser.add_argument("--view",type=Path)
    parser.add_argument("--payments",type=Path)
    parser.add_argument("--out",type=Path)
    args = parser.parse_args()
    call = bind(args.libs)
    record = test(call)
    print(record)
    if not args.sample:
        return
    sys.path.insert(0,str(args.wsp16.resolve()))
    import replay16 as module
    require(json.loads((args.build/"build.json").read_text())==
            json.loads((args.wsp16/"evidence/build.json").read_text()),"historical kernel manifest")
    native = module.bind(args.build)
    old = module.load(args.sample)
    require(sha(args.view.read_bytes())==VIEW and sha(args.payments.read_bytes())==SETTLE,"new clocks")
    new = dict(np.load(args.view,allow_pickle=False))
    new.update(np.load(args.payments,allow_pickle=False))
    panels = {}
    for key in "TNDYWXZBCF":
        x = new if key in "BCF" else old
        panels[key] = row = analyze(module,native,call,x,key)
        print(key,row["coverage"]["union_slot_lags"],row["unknown_scenarios"],
              row["ceiling_disqualifications"],row["hindsight_worst_mean_gain_q32"],
              row["hindsight_robust_absolute"],row["hindsight_robust_relative"])
    save(args.out,dict(panels=panels,tests=record,source=module.SAMPLE,view=VIEW,payments=SETTLE,
                       readout_order=["raw","calibrated"],lags_ms=[1,250,1000],fees=[0,0.1,0.25,0.5],
                       scope="Bound historical diagnostics. Capacity witness uses future payments."))


if __name__=="__main__":
    main()
