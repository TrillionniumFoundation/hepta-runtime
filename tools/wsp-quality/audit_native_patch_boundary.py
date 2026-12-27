"""Read-only precision audit for the actual 147-coordinate E6 head footprint."""
import argparse, ast, gzip, hashlib, json, struct
from pathlib import Path
import numpy as np
PARENT="da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d"
CHILD="1b557abbd3826a8e280da9d60c33cc42a731413f8c9fb244335344a61b33f3c7"
DEPLOY="c91ef40c484000e2a2b923425467c03fbbfb4e15a1f54856f6c850f9242c8e26"
def sha(raw): return hashlib.sha256(raw).hexdigest()
def read(path,pin):
    raw=Path(path).read_bytes()
    if sha(raw)!=pin: raise ValueError("SOURCE_IDENTITY")
    return raw
def word(x): return struct.pack("<d",float(x))
def f32exact(x):
    try: return word(struct.unpack("<f",struct.pack("<f",float(x)))[0])==word(x)
    except OverflowError: return False
def diffs(a,b,path=()):
    if type(a) is not type(b): raise ValueError("STRUCTURE")
    if isinstance(a,dict):
        if a.keys()!=b.keys(): raise ValueError("KEYS")
        return sum((diffs(a[k],b[k],path+(k,)) for k in a),[])
    if isinstance(a,list):
        if len(a)!=len(b): raise ValueError("SHAPE")
        return sum((diffs(x,y,path+(i,)) for i,(x,y) in enumerate(zip(a,b))),[])
    if isinstance(a,(float,int)) and not isinstance(a,bool):
        return [path] if word(a)!=word(b) else []
    if a!=b: raise ValueError("NONNUMERIC_CHANGE")
    return []
def main():
    p=argparse.ArgumentParser()
    for x in ["parent","candidate","deploy-source","out"]: p.add_argument("--"+x,required=True)
    args=p.parse_args()
    parent_raw=read(args.parent,PARENT); child_raw=read(args.candidate,CHILD)
    a=json.loads(gzip.decompress(parent_raw)); b=json.loads(gzip.decompress(child_raw))
    source=read(args.deploy_source,DEPLOY); chosen=[]
    for node in ast.parse(source).body:
        if isinstance(node,ast.ClassDef) and node.name=="NumpyPolicy": chosen.append(node)
        elif isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and node.targets[0].id in {"SCHEMA","THRESHOLDS"}:
            ast.literal_eval(node.value); chosen.append(node)
    if len(chosen)!=3: raise ValueError("ORIGINAL_CONSTRUCTOR")
    ns={"np":np}
    exec(compile(ast.fix_missing_locations(ast.Module(body=chosen,type_ignores=[])),"pinned-original-constructor","exec"),ns)
    actors=[ns["NumpyPolicy"](v) for v in [a,b]]
    for actor in actors:
        if actor.network["w2"].shape!=(4,48) or actor.network["b2"].shape!=(4,): raise ValueError("HEAD_SHAPE")
        if any(x.dtype!=np.dtype("float64") for x in actor.network.values()): raise ValueError("DTYPE")
    coords=[("network","w2",i,j) for i in range(3) for j in range(48)]+[("network","b2",i) for i in range(3)]
    rows=[]
    for i,path in enumerate(coords):
        x,y=a,b
        for k in path: x,y=x[k],y[k]
        rows.append(dict(footprint_index=i,checkpoint_path=list(path),parent_f64_le_hex=word(x).hex(),candidate_f64_le_hex=word(y).hex(),changed=word(x)!=word(y),parent_f32_lossless=f32exact(x),candidate_f32_lossless=f32exact(y)))
    changed=[r for r in rows if r["changed"]]
    if set(diffs(a,b))!={tuple(r["checkpoint_path"]) for r in changed}: raise ValueError("OUTSIDE_FOOTPRINT")
    inv=dict(schema="wsp.actual-e6-head-147-word-inventory.v1",parent_checkpoint_sha256=PARENT,candidate_checkpoint_sha256=CHILD,original_deploy_source_sha256=DEPLOY,storage_dtype="F64",elements=147,layout="w2 rows 0..2 row-major, followed by b2 indices 0..2",words=rows)
    encode=lambda v:(json.dumps(v,sort_keys=True,indent=2)+"\n").encode()
    invraw=encode(inv); pw=b"".join(bytes.fromhex(r["parent_f64_le_hex"]) for r in rows); cw=b"".join(bytes.fromhex(r["candidate_f64_le_hex"]) for r in rows)
    out=Path(args.out); out.mkdir(parents=True,exist_ok=False)
    (out/"HEAD147_WORDS.private.json").write_bytes(invraw)
    (out/"PARENT_HEAD147.f64le").write_bytes(pw); (out/"CANDIDATE_HEAD147.f64le").write_bytes(cw)
    summary=dict(schema="wsp.actual-e6-native-patch-boundary.v1",audit_passed=True,parent_checkpoint_sha256=PARENT,candidate_checkpoint_sha256=CHILD,original_deploy_source_sha256=DEPLOY,original_constructor_executed=True,actual_network_dtypes=[{k:str(v.dtype) for k,v in x.network.items()} for x in actors],footprint_words=147,actually_changed_words=len(changed),unchanged_footprint_words=147-len(changed),all_numeric_changes_inside_footprint=True,changed_candidate_words_lossless_as_f32=sum(r["candidate_f32_lossless"] for r in changed),changed_parent_words_lossless_as_f32=sum(r["parent_f32_lossless"] for r in changed),head147_manifest_sha256=sha(invraw),parent_head147_f64le_sha256=sha(pw),candidate_head147_f64le_sha256=sha(cw),current_native_patch_tensor_dtypes=["F32","F16","BF16"],current_native_patch_accepts_F64=False,native_patch_invoked=False,native_inverse_invoked=False,native_exact_edit_closed=False,boundary="The pinned original constructor uses F64. All changed candidate coefficients lose information in F32, so the exposed F32/F16/BF16-only native element API cannot represent this exact candidate.",host_quantization_performed=False,f64_reinterpreted_as_f32_halves=False,production_writes=0,python_version=__import__("platform").python_version(),numpy_version=np.__version__,source_script_sha256=sha(Path(__file__).read_bytes()))
    raw=encode(summary); (out/"NATIVE_PATCH_BOUNDARY.json").write_bytes(raw)
    if read(args.parent,PARENT)!=parent_raw or read(args.candidate,CHILD)!=child_raw: raise ValueError("SOURCE_CHANGED")
    print(json.dumps(dict(summary=summary,public_sha256=sha(raw),out=str(out)),sort_keys=True))
if __name__=="__main__": main()
