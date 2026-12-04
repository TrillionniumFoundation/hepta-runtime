import base64,hashlib,json,os,pathlib,signal,stat,subprocess,sys,time,traceback
os.umask(0o077)
payload=json.loads(sys.stdin.read())
out=pathlib.Path("/Users/qianqi/HeptaRuntimeTasks/hia-p1-source59-originals-git-blobs-20261203-2c4ada-v1")
out.mkdir(mode=0o700,exist_ok=False)
r={"schema":"hepta.runtime.public-test-originals-git-blob-transport.v1","status":"HOLD","branch_updates":0,"generation_requests":0,"input_count_requests":0,"source_reports_modified":False,"calls":[],"blobs":[]}
start=time.monotonic_ns()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def need(ok,msg):
 if not ok:raise ValueError(msg)
def save():
 r["elapsed_ns"]=time.monotonic_ns()-start;(out/"REPORT.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
def run(label,argv,stdin=b"",timeout=60):
 begin=time.monotonic_ns();p=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=out,start_new_session=True)
 timed=False
 try:o,e=p.communicate(stdin,timeout=timeout)
 except subprocess.TimeoutExpired:
  timed=True;os.killpg(p.pid,signal.SIGKILL);o,e=p.communicate(timeout=3)
 (out/(label+".stdout")).write_bytes(o);(out/(label+".stderr")).write_bytes(e)
 row={"label":label,"argv":argv,"returncode":p.returncode,"timed_out":timed,"wall_ns":time.monotonic_ns()-begin,"stdout":{"bytes":len(o),"sha256":sha(o)},"stderr":{"bytes":len(e),"sha256":sha(e)}}
 r["calls"].append(row);save();need(not timed and p.returncode==0,"public artifact transfer command failed: "+label)
 return o,e
try:
 a=payload["archive"];need(a["bytes"]==9471881 and a["sha256"]=="bad798e14cf6424d97e2cf47fb60f652059b231c86c15902eb7dc7050f94dd9e","original archive authority differs")
 (out/"frozen-input.json").write_text(json.dumps(payload,sort_keys=True,indent=2)+"\n")
 remote="""import hashlib,json,os,pathlib,stat,sys
p=pathlib.Path(%s);fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
def ident(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
before=os.fstat(fd)
assert stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid==os.getuid() and before.st_size==9471881
with os.fdopen(fd,'rb') as f:raw=f.read();after=os.fstat(f.fileno())
assert ident(before)==ident(after)==ident(p.lstat())
assert len(raw)==9471881 and hashlib.sha256(raw).hexdigest()=='bad798e14cf6424d97e2cf47fb60f652059b231c86c15902eb7dc7050f94dd9e'
head={'path':str(p),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'identity_before':ident(before),'identity_after':ident(after)}
sys.stdout.buffer.write(json.dumps(head,sort_keys=True).encode()+b'\\n'+raw);sys.stdout.buffer.flush()
"""%repr(a["path"])
 (out/"source-readonly-transfer.py").write_text(remote)
 argv=["/usr/bin/ssh","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","ForwardAgent=no","-o","ClearAllForwardings=yes","-o","RequestTTY=no","-o","PermitLocalCommand=no","desktop-ts","/usr/bin/python3","-I","-B","-"]
 frame,e=run("source-archive-transfer",argv,remote.encode(),120)
 need(not e,"public archive transport emitted stderr")
 header,raw=frame.split(b"\n",1);meta=json.loads(header)
 need(meta["path"]==a["path"] and meta["identity_before"]==meta["identity_after"] and len(raw)==a["bytes"] and sha(raw)==a["sha256"]==meta["sha256"],"complete original archive transport mismatch")
 (out/"ORIGINALS.tar.gz").write_bytes(raw);r["source_transfer"]=meta
 gh=pathlib.Path("/opt/homebrew/bin/gh");g=gh.stat();need(stat.S_ISREG(g.st_mode),"ordinary gh executable missing")
 r["normal_git_client"]={"path":str(gh),"bytes":g.st_size,"sha256":sha(gh.read_bytes()),"authentication_source":"unchanged host standard gh configuration; no credential material read or copied by this observer"}
 run("git-client-version",[str(gh),"--version"],timeout=10)
 parts=payload["parts"];need(len(parts)==25,"original part inventory differs");at=0
 for i,pin in enumerate(parts):
  need(pin["path"]=="ORIGINALS.part-"+str(i).zfill(3) and pin["offset"]==at,"part order/offset differs")
  part=raw[at:at+pin["bytes"]];at+=len(part)
  need(len(part)==pin["bytes"] and sha(part)==pin["sha256"] and blob(part)==pin["git_blob"],"complete archive part bytes differ")
  (out/pin["path"]).write_bytes(part)
  req=out/(pin["path"]+".request.json");req.write_text(json.dumps({"content":base64.b64encode(part).decode(),"encoding":"base64"},separators=(",",":"))+"\n")
  response,e=run("git-blob-"+str(i).zfill(3),[str(gh),"api","--method","POST","/repos/TrillionniumFoundation/hepta-runtime/git/blobs","--input",str(req)],timeout=60)
  value=json.loads(response);need(value.get("sha")==pin["git_blob"],"Git did not accept the exact original blob")
  r["blobs"].append({**pin,"accepted_sha":value["sha"]});save()
  print(json.dumps({"part":i,"sha":value["sha"],"bytes":len(part)},sort_keys=True),flush=True)
 need(at==len(raw),"unpublished original archive suffix")
 r["status"]="PASS_ALL_ORIGINAL_ARCHIVE_BLOBS_CREATED_INDEPENDENT_GIT_READBACK_AND_COMMIT_PENDING"
except BaseException as e:r["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:save()
report=(out/"REPORT.json").read_bytes()
print(json.dumps({"status":r["status"],"report":str(out/"REPORT.json"),"bytes":len(report),"sha256":sha(report),"accepted_blobs":len(r["blobs"]),"error":r.get("error")},sort_keys=True),flush=True)
sys.exit(0 if r["status"].startswith("PASS_") else 1)
