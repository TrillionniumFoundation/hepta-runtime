import hashlib,json,pathlib,subprocess,sys,time
root=pathlib.Path(__file__).parent
child=(root/"fd_child.py").read_text();directory=(root/"directory.py").read_text()
result={"scope":"actual bounded FD reuse only; no actual lease release","source":{},"controls":{}}
for version in ("v1","v2"):
 raw=(root/("consumer_"+version+".py")).read_bytes()
 result["source"][version]={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
 start=time.monotonic_ns()
 proc=subprocess.run([sys.executable,"-I","-S","-B","-c",child],
  input=json.dumps({"root":str(root/("fd-"+version)),"source":raw.decode(),"directory":directory}).encode(),
  capture_output=True,timeout=15)
 (root/("fd-"+version+".stdout")).write_bytes(proc.stdout)
 (root/("fd-"+version+".stderr")).write_bytes(proc.stderr)
 result["controls"][version]={"returncode":proc.returncode,"elapsed_ns":time.monotonic_ns()-start,"result":json.loads(proc.stdout)}
a=result["controls"]["v1"]["result"];b=result["controls"]["v2"]["result"]
result["status"]="FINITE_FD_PASS" if (a["status"]=="EMFILE" and b["status"]=="PASS" and b["constant"] and b["before_fds"]==b["after_fds"]) else "HOLD"
raw=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode()
(root/"FD_RESULT.json").write_bytes(raw)
print(json.dumps({"status":result["status"],"path":str(root/"FD_RESULT.json"),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"controls":result["controls"]}))
sys.exit(0 if result["status"]=="FINITE_FD_PASS" else 1)
