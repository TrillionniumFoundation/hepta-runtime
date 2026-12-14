from pathlib import Path
import hashlib,json,os,resource,subprocess,sys,time
root=Path("/workspace/scratch/51771058d29e/q32_root_transcript_audit_20261214_5177_v1")
assert hashlib.sha256((root/"audit.py").read_bytes()).hexdigest()=="83320a5b79fd05cb528bc5f004cc659863b59e070a9fd8965d674249a5546c61"
request=root/"OPERATOR_REQUEST.json"
with request.open("x") as f:json.dump({"attempts":1,"cpu_seconds":5,"wall_seconds":15,"memory_bytes":268435456,"new_native_calls":0,"source_sha256":"83320a5b79fd05cb528bc5f004cc659863b59e070a9fd8965d674249a5546c61"},f,sort_keys=True,indent=2);f.write("\n")
def limit():
 resource.setrlimit(resource.RLIMIT_CPU,(5,5));resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
 os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
start=time.monotonic()
with (root/"stdout.log").open("xb") as out,(root/"stderr.log").open("xb") as err:
 r=subprocess.run([sys.executable,"-I","-S","-B",str(root/"audit.py"),str(root/"envelope.json"),str(root/"audit_result_v1")],stdout=out,stderr=err,preexec_fn=limit,timeout=15)
receipt={"exit_code":r.returncode,"wall_seconds":time.monotonic()-start,"attempts":1,"native_calls":0}
with (root/"OPERATOR_RECEIPT.json").open("x") as f:json.dump(receipt,f,sort_keys=True,indent=2);f.write("\n")
print(json.dumps({"operator":receipt,"stdout":(root/"stdout.log").read_text(),"stderr":(root/"stderr.log").read_text()},sort_keys=True))
