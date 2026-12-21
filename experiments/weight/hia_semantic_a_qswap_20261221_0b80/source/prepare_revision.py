"""Prepare v2 from v1 immutable bytes, selecting the original pinned direct ld."""
from pathlib import Path
import json,hashlib,shutil,time
SRC=Path("/tmp/wsp0b80-hia-A-swap-v1/event")
DST=Path("/tmp/wsp0b80-hia-A-swap-v2/event")
def pin(x):return {"bytes":len(x),"sha256":hashlib.sha256(x).hexdigest()}
def jb(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
t=time.process_time();oldraw=(SRC/"PROTOCOL.json").read_bytes();assert pin(oldraw)=={"bytes":141590,"sha256":"7188f99ce16b98eecb095e7579edd2c07841f9b4351b37026843fc40c825f008"}
old=json.loads(oldraw);failure=(SRC/"actual/RESULT.json").read_bytes();fr=json.loads(failure);assert not fr["passed"] and fr["counts"]["native_returns"]==0 and fr["counts"]["compile_returns"]==1
for item in old["pins"]:assert pin(Path(item["path"]).read_bytes())=={k:item[k] for k in ("bytes","sha256")}
assert not DST.exists();DST.mkdir(parents=True)
for name in ("source","compiler","inputs","binding"):shutil.copytree(SRC/name,DST/name)
for name in ("endpoint_swap.hepta","MATHEMATICS.zh.md","SOURCE_ARCHIVE_RECONSTRUCTION.json"):shutil.copyfile(SRC/name,DST/name)
for name in ("build_driver.py","run_once.py","prepare.py"):
 p=DST/"source"/name;s=p.read_text().replace("wsp0b80-native-semantic-A-qswap-fixed177-20261221-v1","wsp0b80-native-semantic-A-qswap-fixed177-20261221-v2")
 if name=="prepare.py":s=s.replace('shutil.which("cc")','shutil.which("ld")')
 p.write_text(s)
def relocate(x):
 if isinstance(x,str):return str(DST)+x[len(str(SRC)):] if x.startswith(str(SRC)+"/") else x
 if isinstance(x,list):return [relocate(v) for v in x]
 if isinstance(x,dict):return {k:relocate(v) for k,v in x.items()}
 return x
cases=relocate(json.loads((SRC/"cases.json").read_bytes()));(DST/"cases.json").write_bytes(jb(cases))
(DST/"binding/V1_FAILURE_RESULT.json").write_bytes(failure);(DST/"binding/V1_FROZEN_PROTOCOL.json").write_bytes(oldraw)
ld=Path(shutil.which("ld")).resolve();expected={"bytes":1861256,"sha256":"d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b"};assert pin(ld.read_bytes())==expected
record={"original_protocol":pin(oldraw),"original_failure":pin(failure),"prior_native_calls":0,"change":"Select identical original qualified direct ld, not GCC driver; do not relax imports, ABI or compile-entry guards.","linker":{"path":str(ld),**expected},"HIA_source_identical":(SRC/"endpoint_swap.hepta").read_bytes()==(DST/"endpoint_swap.hepta").read_bytes(),"compiler_files_identical":all((SRC/p.relative_to(DST)).read_bytes()==p.read_bytes() for p in (DST/"compiler").rglob("*") if p.is_file()),"new_reference_candidate":0,"new_Actor":0,"new_DP":0,"preparation_cpu_seconds":time.process_time()-t}
(DST/"PREPARATION_REVISION.json").write_bytes(jb(record))
p=relocate(old);p["key"]="wsp0b80-native-semantic-A-qswap-fixed177-20261221-v2";p["host"]["linker"]={"path":str(ld),**expected};p["revision"]=record
p["cases"]={"path":str(DST/"cases.json"),**pin((DST/"cases.json").read_bytes())};p["generated_hia"]={"path":str(DST/"endpoint_swap.hepta"),**pin((DST/"endpoint_swap.hepta").read_bytes())}
p["pins"]=[{"path":str(f),**pin(f.read_bytes())} for f in sorted(DST.rglob("*")) if f.is_file()]+[p["host"]["python"],p["host"]["linker"]]
raw=jb(p);(DST/"PROTOCOL.json").write_bytes(raw);rec={"protocol":{"path":str(DST/"PROTOCOL.json"),**pin(raw)},"counts":p["counts"],"native_calls_so_far":0,"compiler_calls_so_far":0,"revision":record};(DST/"FREEZE_RECEIPT.json").write_bytes(jb(rec));print(json.dumps(rec,sort_keys=True))
