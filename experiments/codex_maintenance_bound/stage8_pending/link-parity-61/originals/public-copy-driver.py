import hashlib,json,os,pathlib,signal,stat,subprocess,sys,time,traceback
os.umask(0o077)
pins=json.loads(sys.stdin.read());out=pathlib.Path("/Users/qianqi/HeptaRuntimeTasks/hia-p1-source61-originals-public-copy-20261203-2c4ada-v1");out.mkdir(mode=0o700,exist_ok=False)
r={"schema":"hia.public-original-archive-copy.v1","status":"HOLD","models":0,"input_count_requests":0,"native_product_calls":0,"source_mutations":0};start=time.monotonic_ns()
def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,msg):
 if not ok:raise ValueError(msg)
try:
 need([p["name"] for p in pins]==["ORIGINALS.tar.gz","INDEX.json","REPORT.json"],"unexpected public copy selection")
 remote="""import hashlib,json,os,pathlib,stat,sys
pins=%s
parts=[];rows=[]
for pin in pins:
 p=pathlib.Path(pin['path']);fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 def identity(s):return[s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
 before=os.fstat(fd)
 assert stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid==os.getuid() and before.st_size==pin['bytes']
 with os.fdopen(fd,'rb') as f:raw=f.read();after=os.fstat(f.fileno())
 assert identity(before)==identity(after)==identity(p.lstat())
 assert len(raw)==pin['bytes'] and hashlib.sha256(raw).hexdigest()==pin['sha256']
 parts.append(raw);rows.append({'name':pin['name'],'path':str(p),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'identity_before':identity(before),'identity_after':identity(after)})
sys.stdout.buffer.write(json.dumps(rows,sort_keys=True).encode()+b'\\n')
for raw in parts:sys.stdout.buffer.write(raw)
sys.stdout.buffer.flush()
"""%repr(pins)
 (out/"source-readonly-transfer.py").write_text(remote);(out/"frozen-input.json").write_text(json.dumps(pins,sort_keys=True,indent=2)+"\n")
 argv=["/usr/bin/ssh","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","ForwardAgent=no","-o","ClearAllForwardings=yes","-o","RequestTTY=no","-o","PermitLocalCommand=no","desktop-ts","/usr/bin/python3","-I","-B","-"]
 p=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True,cwd=out);timed=False
 try:frame,stderr=p.communicate(remote.encode(),timeout=120)
 except subprocess.TimeoutExpired:
  timed=True;os.killpg(p.pid,signal.SIGKILL);frame,stderr=p.communicate(timeout=3)
 (out/"original-ssh-stdout.frame").write_bytes(frame);(out/"original-ssh-stderr").write_bytes(stderr)
 r["transfer"]={"argv":argv,"returncode":p.returncode,"timed_out":timed,"stdout_bytes":len(frame),"stdout_sha256":sha(frame),"stderr_bytes":len(stderr),"stderr_sha256":sha(stderr)}
 need(not timed and p.returncode==0 and not stderr,"public archive source transfer failed")
 header,body=frame.split(b"\n",1);rows=json.loads(header);need(len(rows)==len(pins),"source frame inventory differs")
 at=0;r["files"]=[]
 for pin,row in zip(pins,rows):
  need(row["name"]==pin["name"] and row["path"]==pin["path"] and row["identity_before"]==row["identity_after"],"source frame identity differs")
  raw=body[at:at+pin["bytes"]];at+=len(raw)
  need(len(raw)==pin["bytes"] and sha(raw)==pin["sha256"]==row["sha256"],"complete copied source bytes differ")
  dest=out/pin["name"];fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
  try:
   view=memoryview(raw)
   while view:
    n=os.write(fd,view);need(n>0,"copy short write");view=view[n:]
   os.fsync(fd)
  finally:os.close(fd)
  need(dest.read_bytes()==raw,"copy independent full-byte readback differs")
  r["files"].append({**row,"copy":str(dest)})
 need(at==len(body),"source frame has trailing bytes")
 r["status"]="PASS_EXACT_PUBLIC_ORIGINAL_COPY"
except BaseException as e:r["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
r["elapsed_ns"]=time.monotonic_ns()-start;raw=(json.dumps(r,sort_keys=True,indent=2)+"\n").encode();(out/"COPY-REPORT.json").write_bytes(raw)
print(json.dumps({"report":str(out/"COPY-REPORT.json"),"bytes":len(raw),"sha256":sha(raw),**r},sort_keys=True),flush=True)
sys.exit(0 if r["status"].startswith("PASS_") else 1)
