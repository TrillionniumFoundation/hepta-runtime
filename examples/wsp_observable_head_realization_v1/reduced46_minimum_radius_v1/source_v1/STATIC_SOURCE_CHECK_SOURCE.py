"""AST/JSON only. This does not import any research or numeric module."""
import argparse,ast,hashlib,json,os,resource,sys,time
from pathlib import Path
ap=argparse.ArgumentParser();ap.add_argument("--source",required=True);ap.add_argument("--manifest-sha256",required=True)
args=ap.parse_args();root=Path(args.source).resolve();wall=time.monotonic();cpu=time.process_time()
resource.setrlimit(resource.RLIMIT_AS,(128*1024*1024,)*2);resource.setrlimit(resource.RLIMIT_CPU,(10,)*2)
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
raw=(root/"PRE_AST_SOURCE_MANIFEST.json").read_bytes()
assert hashlib.sha256(raw).hexdigest()==args.manifest_sha256
manifest=json.loads(raw);records={};py_count=json_count=0
for name,pin in manifest["files"].items():
    data=(root/name).read_bytes()
    actual={"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}
    assert actual==pin,(name,"source identity")
    if name.endswith(".py"):ast.parse(data.decode("utf-8"),filename=name);py_count+=1
    if name.endswith(".json"):assert isinstance(json.loads(data),dict);json_count+=1
    records[name]=actual
result={"schema":"reduced46-source-static-check-v1","status":"PASS_AST_JSON_AND_SOURCE_BYTES_ONLY",
 "files":records,"Python_AST_files":py_count,"JSON_files":json_count,
 "source_manifest":{"bytes":len(raw),"sha256":args.manifest_sha256},"Python":sys.version,
 "research_modules_imported":0,"numpy_scipy_imported":0,"private_input_numeric_decodes":0,
 "solver_model_DP_HIA_calls":0,"candidate_encodings":0,
 "wall_seconds":time.monotonic()-wall,"CPU_seconds":time.process_time()-cpu}
b=(json.dumps(result,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
fd=os.open(root/"STATIC_SOURCE_CHECK.json",os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
print(json.dumps({"status":result["status"],"Python_AST_files":py_count,"JSON_files":json_count,
 "result":{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()},"wall_seconds":result["wall_seconds"],
 "CPU_seconds":result["CPU_seconds"]},sort_keys=True))
