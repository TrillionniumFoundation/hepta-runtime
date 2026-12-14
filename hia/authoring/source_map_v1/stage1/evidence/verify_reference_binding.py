from pathlib import Path,PurePosixPath
import hashlib,json,tarfile,subprocess,sys
ROOT=Path("/home/qq/hia-source-map-cf09-stage1")
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
archives={
"fixtures.tar.gz":dict(bytes=186519,sha256="97e5f97546009690ca5497213dce4a7889f48a95c109e9c18191a805cb0e5002"),
"upstream-native-cases.tar.gz":dict(bytes=415166,sha256="7f3ef823638524cae0083356d58b6aede26e15afe8f628b7d5e78e8a83d9ea46")}
verified={}
for name,pin in archives.items():
 archive=ROOT/"reference-v1"/name;assert PIN(archive.read_bytes())==pin
 prefix=ROOT/"reference-v1"/("fixtures" if name=="fixtures.tar.gz" else "upstream")
 rows={};seen=set()
 with tarfile.open(archive,"r:gz") as tf:
  for item in tf:
   rel=PurePosixPath(item.name)
   assert item.isfile() and not rel.is_absolute() and ".." not in rel.parts and item.name not in seen
   seen.add(item.name)
   if name!="fixtures.tar.gz" and not item.name.endswith("/request/input.bin"):continue
   raw=tf.extractfile(item).read();actual=(prefix/item.name).read_bytes()
   assert actual==raw,item.name
   rows[item.name]=PIN(raw)
 assert set(rows)=={str(x.relative_to(prefix)) for x in prefix.rglob("*") if x.is_file()}
 verified[name]=dict(archive=pin,all_archived_members=len(seen),referenced_files=rows)
original=(ROOT/"prepare_refusal_references.py").read_text()
before='OUT=ROOT/"reference-negatives-v2"';after='OUT=ROOT/"reference-negatives-rebound-v1"'
assert original.count(before)==1
rebound=original.replace(before,after)
with (ROOT/"prepare_refusal_references_rebound.py").open("x") as f:f.write(rebound)
result=subprocess.run([sys.executable,"-I","-B",str(ROOT/"prepare_refusal_references_rebound.py")],capture_output=True,timeout=60)
(ROOT/"reference-binding.stdout").write_bytes(result.stdout);(ROOT/"reference-binding.stderr").write_bytes(result.stderr)
assert result.returncode==0,result.stderr
left=ROOT/"reference-negatives-v2";right=ROOT/"reference-negatives-rebound-v1"
files={str(p.relative_to(left)):PIN(p.read_bytes()) for p in left.rglob("*") if p.is_file()}
assert files=={str(p.relative_to(right)):PIN(p.read_bytes()) for p in right.rglob("*") if p.is_file()}
for name in files:assert (left/name).read_bytes()==(right/name).read_bytes(),name
negative=json.loads((left/"MANIFEST.json").read_bytes())
receipt=dict(schema="hepta.runtime.source-map-stage1.reference-binding.v1",status="PASS",
 pipeline=verified,refusal_files=files,refusal_manifest=PIN((left/"MANIFEST.json").read_bytes()),
 refusal_source_inputs=negative["source_archives"],original_preparer=PIN(original.encode()),
 rebound_preparer=PIN(rebound.encode()),only_preparer_change=dict(before=before,after=after),
 stdout=PIN(result.stdout),stderr=PIN(result.stderr),native_calls=0,rust_calls=0,
 all_original_qualification_inputs_byte_equal_fixed_archives=True)
(ROOT/"REFERENCE_BINDING.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
print(json.dumps({"status":"PASS","pipeline_files":sum(len(r["referenced_files"]) for r in verified.values()),
 "refusal_files":len(files),"binding":PIN((ROOT/"REFERENCE_BINDING.json").read_bytes())}),flush=True)
