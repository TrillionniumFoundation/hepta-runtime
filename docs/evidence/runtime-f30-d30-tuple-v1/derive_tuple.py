#!/usr/bin/env python3
"""Derive exact F30/D30 Runtime tuple data from original D30 delivery."""
import copy,difflib,hashlib,json,pathlib
ROOT=pathlib.Path(__file__).resolve().parent
D30=pathlib.Path("/tmp/d30-original-derivation-v1")
F="cba82f3bfc9b9ca849d48227d4fcc38dedc5f113"
FT="84329d15a34fdbc7c39f90936e6504bb4e6e2aec"
D="cebadcf62caa95c50ba989751963c5edc82b42de"
DT="a9d166a94f1398bee7841a74c4b65b53fece69af"
OLD_F="ab64d469e4ea90e8196cc8e2c95c499dd3e90dd9"
OLD_FT="2333c1f60b154adc8512c117bd6ca19e76b72ccf"
OLD_D="e8a5be5ee8da35f89abd7205ca7da2af1e03c105"
OLD_DT="b013f5220880fd9b579a657f894378d23d454f06"
def pin(b):
    return {"bytes":len(b),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest(),"sha256":hashlib.sha256(b).hexdigest()}
def encode(x):
    return (json.dumps(x,indent=2,sort_keys=True)+"\n").encode()
def read(p):
    return p.read_bytes()
def save(p,b):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open("xb") as f:f.write(b)
    assert read(p)==b
    return pin(b)
cur_raw=read(ROOT/"before/current.json")
com_raw=read(ROOT/"before/common.json")
assert pin(cur_raw)=={"bytes":4522,"git_blob":"ea99a84f2e2ec628f62cfd29603d4ef34f19a331","sha256":"c6f97145e495dc3c910c5f09fd6d0e5d9e40e648539ef277f5239f64a20aee08"}
assert pin(com_raw)=={"bytes":932,"git_blob":"384ec5507d72fdc509e6543a5ea2bc53ca1de44b","sha256":"1f26f48d0f05b7f49cad8baca6593a6de32629eb73cdce4782af8cd7ad489c85"}
cur=json.loads(cur_raw); com=json.loads(com_raw)
assert encode(cur)==cur_raw and encode(com)==com_raw
old_author=json.loads(read(ROOT/"before/root-f29-d29-author.json"))
assert old_author["current_tuple"]==cur and old_author["common_tuple"]==com
assert old_author["runtime_product_commit"] is None
assert (cur["hepta_source"],cur["hepta_source_tree"],cur["hepta_distribution"],cur["hepta_distribution_tree"])==(OLD_F,OLD_FT,OLD_D,OLD_DT)
assert com["current"]["hepta_source"]["commit"]==OLD_F
assert com["current"]["bootstrap_distribution"]=={"commit":OLD_D,"parent":OLD_F,"tree":OLD_DT}
manifest_raw=read(D30/"delivery/selected/delivery-manifest.json")
assert hashlib.sha256(manifest_raw).hexdigest()=="20687c63f4c8d2852935c9a310a35bf0fb80d117154003b7baf436c669c42970"
m=json.loads(manifest_raw)
assert m["passed"] is True and m["source_derivation_only"] is True
assert m["source"]=={"head":F,"tree":FT,"tracked_status":""}
assert m["github_run_id"]=="47425662068" and m["github_run_attempt"]=="1"
assert m["whole_cold_qualified"] is False and m["whole_native_delivery_qualified"] is False
source_tree=json.loads(read(D30/"peer-review/source/f30-full-tree-api.json"))
assert source_tree["sha"]==FT and source_tree["truncated"] is False
cats=[x for x in source_tree["tree"] if x["path"]=="docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"]
assert len(cats)==1 and cats[0]["sha"]=="9e9df0c266e0d7d5e2c16ad30938b4eb55cbffe5" and cats[0]["size"]==233965
hc=read(ROOT/"catalog/hepta.json");rc=read(ROOT/"catalog/runtime.json")
assert hc==rc and pin(hc)=={"bytes":233965,"git_blob":"9e9df0c266e0d7d5e2c16ad30938b4eb55cbffe5","sha256":"bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26"}
derived=json.loads(read(D30/"peer-review/source/derived-commit-api.json"))
assert derived["sha"]==D and derived["tree"]["sha"]==DT and [p["sha"] for p in derived["parents"]]==[F]
native=json.loads(read(D30/"peer-review/source/derived-native-api.json"))
assert native["truncated"] is False
native_rows={"native/"+x["path"]:x for x in native["tree"] if x["type"]=="blob"}
fields=("bytes","git_blob","git_mode","path","sha256")
rows=[]
for path,x in sorted(m["files"].items()):
    raw=read(D30/"product"/path)
    assert pin(raw)=={k:x[k] for k in ("bytes","git_blob","sha256")}
    assert x["mode"] in (0o400,0o500) and x["git_mode"]==("100755" if x["mode"]==0o500 else "100644")
    assert native_rows[path]["sha"]==x["git_blob"] and native_rows[path]["mode"]==x["git_mode"]
    rows.append({k:(path if k=="path" else x[k]) for k in fields})
assert len(rows)==13 and [r["path"] for r in rows]==[r["path"] for r in cur["delivery"]]
changed=[{"path":a["path"],"before":a,"after":b} for a,b in zip(cur["delivery"],rows) if a!=b]
assert [x["path"] for x in changed]==["native/bootstrap/linux-x86_64/manifest.json","native/frontend/linux-x86_64/manifest.json"]
newcur=copy.deepcopy(cur)
newcur.update(hepta_source=F,hepta_source_tree=FT,hepta_distribution=D,hepta_distribution_tree=DT,delivery=rows)
newcom=copy.deepcopy(com)
newcom["current"]["hepta_source"].update(commit=F,tree=FT)
newcom["current"]["bootstrap_distribution"]={"commit":D,"parent":F,"tree":DT}
history={"bootstrap_distribution_commit":OLD_D,"hepta_source_commit":OLD_F}
assert history not in newcom["historical_references"]
newcom["historical_references"].append(history)
assert newcom["historical_references"][:-1]==com["historical_references"]
inversecur=copy.deepcopy(newcur); inversecur.update(hepta_source=OLD_F,hepta_source_tree=OLD_FT,hepta_distribution=OLD_D,hepta_distribution_tree=OLD_DT,delivery=cur["delivery"])
inversecom=copy.deepcopy(newcom);inversecom["current"]=copy.deepcopy(com["current"]);assert inversecom["historical_references"].pop()==history
assert encode(inversecur)==cur_raw and encode(inversecom)==com_raw
paths=[(".github/hia-current-native-source-tuple.json",cur_raw,encode(newcur)),(".github/hia-common-source-tuple.json",com_raw,encode(newcom))]
changes=[]
for path,before,after in paths:
    out=ROOT/"after"/path
    p=save(out,after)
    forward="".join(difflib.unified_diff(before.decode().splitlines(keepends=True),after.decode().splitlines(keepends=True),fromfile="a/"+path,tofile="b/"+path))
    inverse="".join(difflib.unified_diff(after.decode().splitlines(keepends=True),before.decode().splitlines(keepends=True),fromfile="b/"+path,tofile="a/"+path))
    save(ROOT/"diff"/(path.rsplit("/",1)[-1]+".forward.diff"),forward.encode())
    save(ROOT/"diff"/(path.rsplit("/",1)[-1]+".inverse.diff"),inverse.encode())
    changes.append({"path":path,"before":pin(before),"after":p,"full_inverse_exact":True})
report={"schema":"hepta.runtime.f30-d30.actual-original-tuple-source-author.v1","status":"PASS_EXACT_SOURCE_TUPLE_AUTHOR_PENDING_PRODUCT_AND_195","source":F,"source_tree":FT,"distribution":D,"distribution_tree":DT,"source_derivation_run":47425662068,"source_derivation_job":145365377758,"original_delivery_manifest":pin(manifest_raw),"actual_catalogs_whole_bytes_equal":True,"catalog":pin(hc),"runtime_functional_tree_requested_by_root":"dc8532f1eed87a1f46722c5224fa971fa4ea9f5e","runtime_functional_tree_independently_fetched":False,"runtime_functional_tree_fetch_failure":"connector Transport closed; no claim tree absent","runtime_product_commit":None,"old_tuple_provenance":{"repository":"TrillionniumFoundation/hepta-runtime","current_blob":pin(cur_raw),"common_blob":pin(com_raw),"root_previous_source_author":pin(read(ROOT/"before/root-f29-d29-author.json")),"previous_runtime_product_commit_in_author":None},"changes":changes,"delivery_rows":13,"delivery_changed_rows":changed,"unchanged_delivery_rows":11,"current_tuple":newcur,"common_tuple":newcom,"all_prior_historical_references_retained":True,"old_current_pair_appended":history,"full_inverse_exact":True,"native_or_rust_executed":False,"original_195_executed":False,"new_installed_qualification":False,"whole_cold_qualification_inherited":False}
save(ROOT/"author.json",encode(report))
print(json.dumps({"changes":changes,"author":pin(encode(report)),"delivery_changed_rows":len(changed),"historical_rows":len(newcom["historical_references"])},indent=2))
