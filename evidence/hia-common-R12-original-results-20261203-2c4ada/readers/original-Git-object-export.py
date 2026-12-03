import pathlib,subprocess,json,hashlib,base64,gzip,os,sys,time
root=pathlib.Path("/home/qq/HeptaRuntimeTasks/hia-common-R12-runtime-source-ai395-20261203-2c4ada-v1/runtime")
out=pathlib.Path("/home/qq/HeptaRuntimeTasks/hia-R12-actual-Git-object-export-ai395-20261203-2c4ada-v1");out.mkdir(mode=0o700,exist_ok=False)
head="265b8f3653ff99466f881749054416c259c15dc1";tree="a5ddc19f40ce2ecedc659a547f65441f4d3d16a9";base="aa5f85ab73fe7600fec96846876a9ef5a5878b1f"
env=dict(os.environ,GIT_TERMINAL_PROMPT="0",GIT_OPTIONAL_LOCKS="0",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_NO_REPLACE_OBJECTS="1")
calls=[]
def git(args):
 t=time.monotonic_ns();p=subprocess.run(["/usr/bin/git","--no-replace-objects","-c","core.hooksPath=/dev/null","-C",str(root),*args],env=env,capture_output=True,timeout=30)
 calls.append({"args":args,"returncode":p.returncode,"elapsed_ns":time.monotonic_ns()-t,"stdout_bytes":len(p.stdout),"stdout_sha256":hashlib.sha256(p.stdout).hexdigest(),"stderr_bytes":len(p.stderr),"stderr_sha256":hashlib.sha256(p.stderr).hexdigest()})
 if p.returncode:raise ValueError("Git read failed")
 return p.stdout
if git(["rev-parse","HEAD"]).decode().strip()!=head or git(["rev-parse","HEAD^{tree}"]).decode().strip()!=tree:raise ValueError("source head/tree")
if git(["rev-list","--parents","-n","1",head]).decode().split()!=[head,base]:raise ValueError("parent")
if git(["status","--porcelain=v1","--untracked-files=all"]):raise ValueError("source changed")
gd=pathlib.Path(git(["rev-parse","--absolute-git-dir"]).decode().strip())
if (gd/"objects/info/alternates").exists() or list((gd/"objects/pack").glob("*.promisor")):raise ValueError("alternate")
ids=git(["rev-list","--objects","--no-object-names",head,"^"+base]).decode().splitlines()
if not 0<len(ids)<=2048 or len(set(ids))!=len(ids):raise ValueError("delta size")
packet={"schema":"hepta.exact-git-object-packet.v1","head":head,"tree":tree,"parent":base,"required_base":base,"base_is_only_object_cache":True,"source_shallow_boundaries":(gd/"shallow").read_text().splitlines() if (gd/"shallow").exists() else [],"objects":[]}
for oid in ids:
 kind=git(["cat-file","-t",oid]).decode().strip()
 if kind not in ("commit","tree","blob"):raise ValueError("object type")
 b=git(["cat-file",kind,oid])
 if hashlib.sha1(kind.encode()+b" "+str(len(b)).encode()+b"\0"+b).hexdigest()!=oid:raise ValueError("actual Git object hash")
 packet["objects"].append({"sha":oid,"type":kind,"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"physical_git_object":True,"base64":base64.b64encode(b).decode()})
raw=(json.dumps(packet,sort_keys=True,separators=(",",":"))+"\n").encode();compressed=gzip.compress(raw,mtime=0)
(out/"physical-git-objects.json.gz").write_bytes(compressed)
report={"schema":"hia.actual-Git-object-export.v1","head":head,"tree":tree,"parent":base,"required_base":base,"objects":len(ids),"packet":{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()},"compressed_packet":{"bytes":len(compressed),"sha256":hashlib.sha256(compressed).hexdigest()},"source_shallow_boundaries":packet["source_shallow_boundaries"],"source_unchanged":not bool(git(["status","--porcelain=v1","--untracked-files=all"])),"native_calls":0,"model_requests":0,"calls":calls}
rr=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode();(out/"REPORT.json").write_bytes(rr)
print(json.dumps({"report":report,"report_path":str(out/"REPORT.json"),"report_pin":{"bytes":len(rr),"sha256":hashlib.sha256(rr).hexdigest()},"packet_gzip_base64":base64.b64encode(compressed).decode()},sort_keys=True))
