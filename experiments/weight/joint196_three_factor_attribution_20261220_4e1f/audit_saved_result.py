"""Read-only audit of saved fixed16 factorial results; never runs Actor or DP."""
from pathlib import Path
from fractions import Fraction as F
import argparse,gzip,hashlib,json
ARMS=tuple(format(i,"03b") for i in range(8));FACTORS={"A":4,"Q":2,"B":1}
EXPECTED_FREEZE="3f4d0e8eb6d67d3f09e192985ad9b64217456a4d7d0477e54a8688e7545f3f23"
EXPECTED_PROTOCOL="c1cf807579e5b02cf5e3a0a0389dd89ca3c7f20e21844ef82e75743c281432ad"
EXPECTED_RELEASE="0b53bfcea80e931c4835fe02a656106069a30762688df835f9d6e090b1771798"
def require(ok,message):
    if not ok:raise ValueError(message)
def digest(b):return hashlib.sha256(b).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()+b"\n"
def pair(v):
    if type(v)is list:
        require(len(v)==2,"fraction pair");n,d=(int(x,16) for x in v)
    else:n,d=int(v["numerator_hex"],16),int(v["denominator_hex"],16)
    require(d>0,"positive denominator");return F(n,d)
def exact(v):return {"numerator_hex":hex(v.numerator),"denominator_hex":hex(v.denominator),"display_float":float(v)}
def derived(v):
    d={}
    for t in range(1,8):
        total=F(0);u=t
        while True:
            total+=(-1)**(t.bit_count()-u.bit_count())*v[format(u,"03b")]
            if u==0:break
            u=(u-1)&t
        d[format(t,"03b")]=total
    p={f:sum((x/F(int(t,2).bit_count()) for t,x in d.items() if int(t,2)&bit),F(0)) for f,bit in FACTORS.items()}
    require(sum(d.values(),F(0))==sum(p.values(),F(0))==v["111"]-v["000"],"exact reconstruction and efficiency")
    for s in range(8):
        require(v["000"]+sum((x for t,x in d.items() if int(t,2)&s==int(t,2)),F(0))==v[format(s,"03b")],"each cell reconstructed")
    return d,p
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--event-root",required=True);ap.add_argument("--output",required=True);a=ap.parse_args()
    root=Path(a.event_root).resolve();out=Path(a.output).resolve();require(not out.exists(),"new audit output")
    pins={}
    for n,expected in [("FREEZE.json",EXPECTED_FREEZE),("PROTOCOL.json",EXPECTED_PROTOCOL),("ROOT_REVIEW.json",EXPECTED_RELEASE)]:
        b=(root/n).read_bytes();require(digest(b)==expected,"named frozen identity");pins[n]={"bytes":len(b),"sha256":digest(b)}
    freeze=json.loads((root/"FREEZE.json").read_bytes())
    for rec in freeze["files"]:
        b=Path(rec["path"]).read_bytes();require(len(b)==rec["bytes"] and digest(b)==rec["sha256"],"all frozen files unchanged")
    protocol=json.loads((root/"PROTOCOL.json").read_bytes())
    sup=json.loads((root/"SUPERVISOR_RESULT.json").read_bytes());outer=json.loads((root/"OUTER_RESULT.json").read_bytes())
    require(sup["status"]=="COMPLETE" and sup["exit_code"]==0 and sup["termination"] is None and sup["supervisor_exception"] is None and sup["identity_recheck_error"] is None,"successful observed supervisor")
    require(outer["status"]=="OWNER_COMPLETE" and outer["exit_code"]==0 and outer["exception"] is None,"successful observed owner")
    require(not (root/"run/FAILURE.json").exists(),"no concealed failure output")
    manifest=json.loads((root/"run/MANIFEST.json").read_bytes());recorded=manifest["files"]
    actual={str(p.relative_to(root/"run")) for p in (root/"run").rglob("*") if p.is_file()}
    require(actual==set(recorded)|{"MANIFEST.json"},"all science output files accounted")
    total=0
    for name,pin in recorded.items():
        b=(root/"run"/name).read_bytes();require(len(b)==pin["bytes"] and digest(b)==pin["sha256"],"saved output bytes");total+=len(b)
    total+=(root/"run/MANIFEST.json").stat().st_size
    require(total==sup["output_bytes"],"supervisor actual output byte count")
    require(sup["supervisor_entry_to_final_check_wall_seconds"]<=180 and sup["combined_cpu_seconds"]<=120 and sup["worker_peak_rss_bytes"]<=536870912 and total<=134217728,"admitted resource bounds")
    result=json.loads((root/"run/RESULT.json").read_bytes());c=result["counts"]
    require(result["status"]=="COMPLETE_PENDING_SUPERVISOR" and result["bindings_before"]==result["bindings_after"]==sup["bindings"],"worker identity before/after")
    targets={"worlds_completed":16,"states_total":6197,"Actor_instances_started":6,"Actor_instances_completed":6,
        "Actor_predictions_started":37182,"Actor_predictions_completed":37182,"fresh_value_passes":192,"fresh_value_updates":74364,
        "cached_action_mask_rows":12394,"baseline_residual_rows":24788,"law_graphs_validated":32,"all_action_edges_validated":13248,
        "attribution_world_law_states":12394,"dividend_values":86758,"shapley_values":37182,
        "metadata_worlds_verified_before_science":16,"execution_world_input_reads":16,"actor_source_reads":3,"original_actor_AST_loads":1}
    for k,v in targets.items():require(c[k]==v,"exact operation count "+k)
    forbidden=("RNG_calls","entropy_calls","new_worlds","new_laws","Oracle_instances","context_policy_instances","optimizer_calls","gradient_steps","parameter_edits_during_execution")
    require(all(c[k]==0 for k in forbidden),"zero forbidden scientific work")
    checks=0;worlds=[]
    for wi in range(16):
        wr=json.loads((root/"run"/("WORLD_"+format(wi,"02d")+"_COMPLETE.json")).read_bytes())
        require(wr==result["worlds"][wi],"world summary matches complete result")
        detail=json.loads(gzip.decompress((root/"run/private"/("world_"+format(wi,"02d"))/"FACTORIAL_EXACT_VALUES_AND_ATTRIBUTION.private.json.gz").read_bytes()))
        origroot=root/"inputs"/("world_"+format(wi,"02d"))
        original=json.loads(gzip.decompress((origroot/"ALL_EXACT_VALUES.json.gz").read_bytes()))
        original_receipt=json.loads((origroot/"WORLD_COMPLETE.json").read_bytes())
        require(wr["world"]==detail["world"]==wi and wr["split"]==("iid" if wi<8 else "ood") and wr["split_index"]==(wi if wi<8 else wi-8),"fixed domain-local mapping")
        require(wr["states"]==original_receipt["states"] and wr["root"]==detail["root"]==original_receipt["root"],"fixed extent")
        require(wr["state_order_sha256"]==detail["state_order_sha256"]==original_receipt["state_order_sha256"],"same original state order")
        n=wr["states"];ri=wr["root"]
        for law in ("learned","independent"):
            dr=detail["law_results"][law];vals={arm:[pair(x) for x in dr["values"][arm]] for arm in ARMS}
            require(all(len(x)==n for x in vals.values()),"eight complete saved value vectors")
            for arm,label in [("000","parent"),("111","reference")]:
                require(vals[arm]==[pair(x) for x in original["values"][law][label]],"cached endpoint values unchanged")
            for i in range(n):
                ds,ps=derived({arm:vals[arm][i] for arm in ARMS});checks+=1
                for t,v in ds.items():require(v==pair(dr["dividends"][t][i]),"independent exact dividend")
                for f,v in ps.items():require(v==pair(dr["shapley"][f][i]),"independent exact Shapley")
            lr=wr["laws"][law]
            for arm in ARMS:
                require(pair(lr["root_values"][arm])==vals[arm][ri],"root value from actual all-state vector")
                for label,bits in [("parent","000"),("reference","111")]:
                    diffs=[x-y for x,y in zip(vals[arm],vals[bits])];s=lr["all_state_vs_"+label][arm]
                    require(s["negative"]==sum(x<0 for x in diffs) and s["zero"]==sum(x==0 for x in diffs) and s["positive"]==sum(x>0 for x in diffs),"all-state comparison counts")
                    require(pair(s["minimum"])==min(diffs) and pair(s["maximum"])==max(diffs),"all-state comparison extrema")
            ds,ps=derived({arm:vals[arm][ri] for arm in ARMS})
            for t,v in ds.items():require(v==pair(lr["root_dividends"][t]),"root dividend summary")
            for f,v in ps.items():require(v==pair(lr["root_shapley"][f]),"root Shapley summary")
        worlds.append(wr)
    require(checks==12394,"all exact attribution groups checked")
    for split in ("iid","ood"):
        group=[w for w in worlds if w["split"]==split];require(len(group)==8,"eight independent world units per endpoint")
        for law in ("learned","independent"):
            agg=result["aggregate"][split+"/"+law];require(agg["n_worlds"]==8,"endpoint sample count")
            rows=[w["laws"][law] for w in group]
            for arm in ARMS:
                vs=[pair(r["root_values"][arm]) for r in rows];ds=[v-pair(r["root_values"]["000"]) for v,r in zip(vs,rows)]
                ar=agg["arms"][arm]
                require(pair(ar["mean_root_value"])==sum(vs,F(0))/8 and pair(ar["mean_root_delta_vs_parent"])==sum(ds,F(0))/8,"endpoint means exact")
                require(ar["negative_worlds"]==sum(x<0 for x in ds) and ar["equal_worlds"]==sum(x==0 for x in ds) and ar["positive_worlds"]==sum(x>0 for x in ds),"endpoint sign counts")
                require(pair(ar["worst_root_delta_vs_parent"])==min(ds) and pair(ar["best_root_delta_vs_parent"])==max(ds),"endpoint extrema")
            for t in ARMS[1:]:require(pair(agg["mean_root_dividends"][t])==sum((pair(r["root_dividends"][t]) for r in rows),F(0))/8,"mean dividend")
            for f in FACTORS:require(pair(agg["mean_root_shapley"][f])==sum((pair(r["root_shapley"][f]) for r in rows),F(0))/8,"mean Shapley")
    public={"schema":"wsp.factorial.saved-result-audit.v1","status":"COMPLETE_SAVED_RESULT_INDEPENDENTLY_AUDITED",
      "root_release_sha256":EXPECTED_RELEASE,"freeze_sha256":EXPECTED_FREEZE,"protocol_sha256":EXPECTED_PROTOCOL,
      "scientific_counts":c,"resource_receipt":sup,"outer_owner":outer,
      "audit":{"frozen_files":len(freeze["files"]),"science_output_files":len(actual),"science_output_bytes":total,
               "exact_attribution_groups":checks,"new_Actor":0,"new_DP":0,"new_RNG":0},
      "aggregate":result["aggregate"],"worlds":worlds,"posthoc":True,"quality_admission":False,
      "scope":"All16 already-exposed simulated worlds; selected parameter blocks; descriptive root endpoints n=8 each.",
      "not_claimed":["fresh generalization","independent natural mechanisms","training causality","production admission"]}
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("xb") as f:f.write(canonical(public))
    print(json.dumps({"status":public["status"],"path":str(out),"sha256":digest(out.read_bytes()),"new_DP":0,"new_Actor":0,"groups":checks},sort_keys=True))
if __name__=="__main__":main()

