"""Artificial attribution/crossover and AST checks only; no real forward or DP."""
from pathlib import Path
from fractions import Fraction as F
import ast,copy,json
from attribution_core import ARMS,FACTORS,SHAPES,NEW_ARMS,audit_pair,crossover,verify_crossover,attribution,canonical,need
ROOT=Path(__file__).resolve().parent
def main():
    checks=0
    def check(ok,msg):
        nonlocal checks
        need(ok,msg);checks+=1
    coef={"001":F(3),"010":F(2),"100":F(1),"011":F(6),"101":F(5),"110":F(4),"111":F(7)}
    v={s:F(10)+sum((x for t,x in coef.items() if all(a=="0" or b=="1" for a,b in zip(t,s))),F(0)) for s in ARMS}
    d,p=attribution(v)
    for k in coef:check(d[k]==coef[k],"known synthetic dividend")
    for f,want in {"A":F(47,6),"Q":F(28,3),"B":F(65,6)}.items():check(p[f]==want,"known synthetic Shapley")
    for s in ARMS:
        vv={a:F(a==s) for a in ARMS};dd,pp=attribution(vv)
        check(sum(pp.values(),F(0))==vv["111"]-vv["000"],"basis-cell efficiency")
    dd,pp=attribution({s:F(7) for s in ARMS})
    check(all(x==0 for x in list(dd.values())+list(pp.values())),"constant dummy")
    dd,pp=attribution({s:F(int(s[0])) for s in ARMS})
    check(pp=={"A":F(1),"Q":F(0),"B":F(0)},"single causal block artificial")
    parent={"schema":"joint-policy-v1","head_dimensions":[85,48,4],"family":"renewal","network":{},"unchanged":"fixture"}
    for name,shape in SHAPES.items():
        parent["network"][name]=([[float(i*shape[1]+j+1) for j in range(shape[1])] for i in range(shape[0])]
                                 if len(shape)==2 else [float(i+1) for i in range(shape[0])])
    ref=copy.deepcopy(parent)
    for i in range(48):ref["network"]["w1"][i][3]+=0.25
    for i in range(4):
        ref["network"]["b2"][i]+=0.5
        for j in range(48):ref["network"]["w2"][i][j]+=0.75
    a=audit_pair(parent,ref);check(a["changed_words"]=={"A":48,"Q":147,"B":49},"block cardinalities")
    for s in ARMS:check(verify_crossover(parent,ref,crossover(parent,ref,s),s),"word-exact crossover")
    check(canonical(crossover(parent,ref,"000"))==canonical(parent),"parent reconstruction")
    check(canonical(crossover(parent,ref,"111"))==canonical(ref),"reference reconstruction")
    bad=copy.deepcopy(ref);bad["network"]["b1"][0]+=1
    try:audit_pair(parent,bad)
    except ValueError:check(True,"outside block rejected")
    else:raise ValueError("outside-block change admitted")
    for name in ["attribution_core.py","actor_loader.py","run_factorial.py","support.py","launch_once.py","owner_once.py","observe_runtime.py","build_candidates.py"]:
        ast.parse((ROOT/name).read_bytes(),filename=name);check(True,"source parses")
    mapping=json.loads((ROOT/"WORLD_MAPPING.json").read_bytes())["worlds"]
    check(len(mapping)==16 and sum(w["states"] for w in mapping)==6197,"fixed complete original metadata")
    for i,w in enumerate(mapping):
        check(w["global_index"]==i and w["split"]==("iid" if i<8 else "ood") and w["split_index"]==(i if i<8 else i-8),"global/domain-local receipt mapping")
    original=ast.parse((ROOT/"inputs/original_sources/legacy_task.py").read_bytes())
    feature=next(n for n in original.body if isinstance(n,ast.FunctionDef) and n.name=="public_features")
    vector=next(n.value for n in feature.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="v" for t in n.targets))
    charge=vector.elts[3]
    check(isinstance(charge,ast.Subscript) and isinstance(charge.value,ast.Name) and charge.value.id=="state" and isinstance(charge.slice,ast.Constant) and charge.slice.value=="charges","original zero-based charges column3")
    result={"status":"PASS_ARTIFICIAL_METADATA_ONLY","checks":checks,"real_Actor_calls":0,"real_DP_passes":0,
            "RNG_calls":0,"real_candidate_construction_in_this_qualification":0,
            "scope":"Synthetic literal finite cells and tensors; AST parse only. No actual model execution."}
    with (ROOT/"ARTIFICIAL_METADATA_QUALIFICATION.json").open("xb") as f:f.write(canonical(result))
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()

