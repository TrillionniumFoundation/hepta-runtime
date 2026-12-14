from pathlib import Path
import hashlib,json,os,resource,subprocess,sys,time
root=Path("/workspace/scratch/51771058d29e/wsp_affine_clock_20261214_5177_v1")
source=root/"affine_clock_program.py";protocol=root/"PROTOCOL.json"
assert hashlib.sha256(source.read_bytes()).hexdigest()=="906c8d8ff57245c300309b766b7073928cf09523d0bfae0964bca58c1224cb9a"
assert hashlib.sha256(protocol.read_bytes()).hexdigest()=="d9bbc8246dc4c3fd653c279a5b8a9cdbb2716c692e728e3230514584c75d5893"
transport=root/"transport_v1";transport.mkdir(exist_ok=False)
def put(name,value):
 with (transport/name).open("x") as f:
  json.dump(value,f,indent=2,sort_keys=True);f.write("\n");f.flush();os.fsync(f.fileno())
put("REQUEST.json",{"publication_commit":"8df42761de8904b6261dde4774263268606f9bd1","maximum_attempts":1,"cpu_seconds":3,"wall_seconds":10,"memory_bytes":134217728,"source_sha256":"906c8d8ff57245c300309b766b7073928cf09523d0bfae0964bca58c1224cb9a","protocol_sha256":"d9bbc8246dc4c3fd653c279a5b8a9cdbb2716c692e728e3230514584c75d5893","checkpoint_reads":0,"solver_calls":0})
def limit():
 resource.setrlimit(resource.RLIMIT_CPU,(3,3))
 resource.setrlimit(resource.RLIMIT_AS,(134217728,134217728))
 os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
start=time.monotonic()
with (transport/"stdout.log").open("xb") as stdout,(transport/"stderr.log").open("xb") as stderr:
 completed=subprocess.run([sys.executable,"-I","-S","-B",str(source),str(root/"result_v1")],stdout=stdout,stderr=stderr,preexec_fn=limit,timeout=10)
record={"exit_code":completed.returncode,"elapsed_seconds":time.monotonic()-start,"attempts":1,"actual_checkpoint_reads":0,"solver_calls":0}
put("OPERATOR_RECEIPT.json",record)
for name in ("ATTEMPT.json","RESULT.json","FAILURE.json"):
 path=root/"result_v1"/name
 if path.exists():
  data=path.read_bytes()
  print(json.dumps({"name":name,"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"content":data.decode()},sort_keys=True))
print(json.dumps({"operator":record,"stdout":(transport/"stdout.log").read_text(),"stderr":(transport/"stderr.log").read_text()},sort_keys=True))
