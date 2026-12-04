from pathlib import Path,PurePosixPath
import base64,gzip,hashlib,json,os,stat,time
ROOT=Path("/tmp/hia-r10-integration-root-v1")
FOLDER=ROOT/"original195-readback-transport"
OUT=ROOT/"original195-complete-readback"
FIELDS=("st_dev","st_ino","st_mode","st_nlink","st_uid","st_gid","st_size","st_mtime_ns","st_ctime_ns")
seen={}
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def read(p):
 a=p.lstat();assert stat.S_ISREG(a.st_mode) and a.st_nlink==1
 b=p.read_bytes();z=p.lstat();assert all(getattr(a,k)==getattr(z,k) for k in FIELDS)
 row={"pin":pin(b),"identity":{k:str(getattr(a,k)) for k in FIELDS}}
 if str(p) in seen:assert seen[str(p)]==row
 seen[str(p)]=row;return b
def strict(b):
 def pairs(items):
  d={}
  for k,v in items:
   assert k not in d,k
   d[k]=v
  return d
 return json.loads(b,object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError(x)))
state=strict(read(ROOT/"task-state.json"));m=strict(read(FOLDER/"tail-manifest.json"));chunks=[];offset=0
for i in range(40):
 stem=FOLDER/f"chunk-{i:03d}";r=strict(read(stem.with_suffix(".json")));s=read(stem.with_suffix(".b64")).rstrip(b"\n")
 b=base64.b64decode(s,validate=True);assert base64.b64encode(b)==s
 assert r["offset"]==offset and r["next_offset"]==offset+len(b) and r["version"]==state["transport"]["version"]
 assert r["size"]==state["transport"]["bytes"] and hashlib.sha256(b).hexdigest()==r["chunk_sha256"]
 chunks.append(b);offset+=len(b)
assert offset==m["prefix_already_read"]==2621400
for i,e in enumerate(m["rows"]):
 stem=FOLDER/f"tail-{i:03d}";r=strict(read(stem.with_suffix(".json")));s=read(stem.with_suffix(".b64")).rstrip(b"\n")
 assert all(r[k]==v for k,v in e.items()) and len(s)==e["text_bytes"] and hashlib.sha256(s).hexdigest()==e["text_sha256"]
 b=base64.b64decode(s,validate=True);assert base64.b64encode(b)==s
 assert e["offset"]==offset and e["next_offset"]==offset+len(b) and e["source_version"]==state["transport"]["version"]
 assert hashlib.sha256(b).hexdigest()==e["chunk_sha256"]
 chunks.append(b);offset+=len(b)
compressed=b"".join(chunks);assert pin(compressed)=={k:state["transport"][k] for k in ("bytes","sha256","git_blob")}
raw=gzip.decompress(compressed);assert pin(raw)==state["transport"]["decoded"]
packet=strict(raw);assert packet["schema"]=="hepta.runtime.r10.original195.complete-result-and-derived-readback.v1"
assert packet["source_product"]==state["functional"]["commit"] and packet["native_or_installed_qualified"] is False
OUT.mkdir(exist_ok=False)
(OUT/"complete-packet.json.gz").write_bytes(compressed)
(OUT/"complete-packet.json").write_bytes(raw)
files={}
for name,row in packet["files"].items():
 parts=PurePosixPath(name).parts
 assert parts and not PurePosixPath(name).is_absolute() and all(p not in ("",".","..") for p in parts)
 b=row["text"].encode();assert pin(b)==row["pin"],name
 p=OUT/"files"/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b);files[name]=pin(b)
assert len(files)==49
for row in state["derived"]:
 b=(OUT/"files"/"source"/row["path"]).read_bytes()
 assert pin(b)=={k:row[k] for k in ("bytes","sha256","git_blob")}
for p,row in list(seen.items()):read(Path(p));assert seen[p]==row
result={"schema":"hepta.runtime.r10.original195.complete-transport-readback.v1","status":"PASS_ALL_FIXED_VERSION_CHUNKS_AND_49_COMPLETE_FILES","compressed":pin(compressed),"decoded":pin(raw),"full_remote_zip_independently_read":False,"input_source_version":state["transport"]["version"],"all_local_inputs_unchanged":True,"source_inputs":seen,"files":files}
(OUT/"transport-review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
report=strict((OUT/"files/actual/report.json").read_bytes())
print(json.dumps({"status":result["status"],"files":len(files),"decoded_bytes":len(raw),"report_keys":list(report),"author_keys":list(report["author_result"]),"groups":[{"label":g["label"],"tests":g["actual_unique_ok"],"first_case":g["cases"][0]} for g in report["author_result"]["groups"]],"review":pin((OUT/"transport-review.json").read_bytes())},sort_keys=True))

