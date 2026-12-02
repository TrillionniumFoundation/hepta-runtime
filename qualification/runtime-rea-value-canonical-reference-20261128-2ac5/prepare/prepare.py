from pathlib import Path
import sys,os,json,hashlib,subprocess,shlex,time
os.umask(0o022)
q=Path("/Users/qianqi/work/hia-runtime-rea-value-canonical-reference-20261128-2ac5");q.mkdir(mode=0o700,exist_ok=False)
old=Path("/Users/qianqi/work/hia-runtime-final-integration-20261128-2ac5/rea-value-stream-native-v2")
(q/"prepare.py").write_text(sys.argv[1]);(q/"canonical_reference.rs").write_text(sys.argv[2])
for n in ("dependency-projection.json","original-Cargo.lock","reference-Cargo.toml","reference.rs"):
 (q/n).write_bytes((old/n).read_bytes());(q/n).chmod(0o644)
remote='''from pathlib import Path
import os,sys,json,hashlib,stat
p=Path("/home/qian-qi/hia-runtime-rea-elf-zlib-public-20261128-2ac5/public-zlib-blocks-max512-pair-v1/original/stdout.gz")
s=p.stat();raw=p.read_bytes();before=(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
sys.stdout.buffer.write(raw);sys.stdout.buffer.flush()
t=p.stat();assert before==(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns)
assert hashlib.sha256(p.read_bytes()).digest()==hashlib.sha256(raw).digest()
sys.stderr.write(json.dumps({"source":str(p),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"mode":stat.S_IMODE(s.st_mode),"physical_unchanged":True})+"\\n")
'''
t=time.monotonic()
with (q/"original-worker-reply.gz").open("xb")as so,(q/"input-transfer.stderr").open("xb")as se:p=subprocess.run(["ssh","desktop",shlex.join(["/usr/bin/python3","-B","-c",remote])],stdout=so,stderr=se,timeout=30)
assert p.returncode==0,(q/"input-transfer.stderr").read_text()
meta=json.loads((q/"input-transfer.stderr").read_text());raw=(q/"original-worker-reply.gz").read_bytes();assert len(raw)==meta["bytes"]and hashlib.sha256(raw).hexdigest()==meta["sha256"]
files={p.name:{"bytes":p.stat().st_size,"sha256":hashlib.sha256(p.read_bytes()).hexdigest()}for p in q.iterdir()if p.is_file()}
report={"status":"EXACT_MAX_REPLY_AND_FROZEN_REFERENCE_INPUTS_READY","input":meta,"files":files,"seconds":time.monotonic()-t,"whole_runtime_qualified":False}
(q/"prepared.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report))
