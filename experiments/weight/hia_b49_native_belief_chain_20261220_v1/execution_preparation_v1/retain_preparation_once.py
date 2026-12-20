from pathlib import Path
import hashlib,json,zipfile
R=Path('/workspace/scratch/601614ff46a5/research_resume21/hia_common/belief_chain_execution_preparation_v1')
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
p=json.loads((R/"PROTOCOL_FROZEN.json").read_text())
assert not Path(p["execution_root"]).exists() and not Path(p["durable_claim_root"]).exists()
entries={}
def add(name,path):
 raw=path.read_bytes();assert name not in entries
 entries[name]={"origin":str(path),"raw":raw,**pin(raw)}
for path in sorted(R.rglob("*")):
 if path.is_file():add("preparation/"+path.relative_to(R).as_posix(),path)
for item in p["source_files"]:
 path=Path(p["source_root"])/item["path"];raw=path.read_bytes()
 assert pin(raw)=={k:item[k] for k in ("bytes","sha256")}
 add("source/"+item["path"],path)
for item in p["compiler_files"]:
 path=Path(p["compiler_root"])/item["path"];raw=path.read_bytes()
 assert pin(raw)=={k:item[k] for k in ("bytes","sha256")}
 add("retained_compiler/"+item["path"],path)
for i,item in enumerate(p["bound_files"]):
 path=Path(item["path"]);raw=path.read_bytes()
 assert pin(raw)=={k:item[k] for k in ("bytes","sha256")}
 add("bound_sources/%02d_%s"%(i,path.name),path)
manifest={"schema":"hepta.b49-chain.functional14-preparation-archive.v1",
 "execution_key":p["execution_key"],"protocol_sha256":pin((R/"PROTOCOL_FROZEN.json").read_bytes())["sha256"],
 "files":[{"path":n,**{k:v[k] for k in ("origin","bytes","sha256")}} for n,v in sorted(entries.items())],
 "new_fixtures_references_compiler_native_model_calls":0}
raw=(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode()
with (R/"PREPARATION_ARCHIVE_MANIFEST.json").open("xb") as f:f.write(raw)
entries["PREPARATION_ARCHIVE_MANIFEST.json"]={"origin":str(R/"PREPARATION_ARCHIVE_MANIFEST.json"),"raw":raw,**pin(raw)}
archive=Path("/tmp/Hepta_HIA_B49_Native_Chain_Functional14_Preparation_20261220_v1.zip")
with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 for n,v in sorted(entries.items()):z.writestr(n,v["raw"])
with zipfile.ZipFile(archive) as z:
 assert set(z.namelist())==set(entries) and len(z.namelist())==len(entries)
 for n,v in entries.items():assert z.read(n)==v["raw"],n
receipt={"archive_path":str(archive),**pin(archive.read_bytes()),"all_members_verified":True,
 "members":len(entries),"uncompressed_bytes":sum(v["bytes"] for v in entries.values()),
 "protocol_sha256":manifest["protocol_sha256"],"new_native_or_compiler_calls":0}
with (R/"PREPARATION_ARCHIVE_RECEIPT.json").open("x") as f:json.dump(receipt,f,sort_keys=True,indent=2);f.write("\n")
print(json.dumps(receipt,sort_keys=True))

