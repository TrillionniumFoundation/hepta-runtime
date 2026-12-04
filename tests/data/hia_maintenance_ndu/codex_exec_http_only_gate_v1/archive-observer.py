import base64,hashlib,io,json,lzma,os,pathlib,stat,sys,tarfile,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
payload=json.loads(sys.stdin.read())
out=base/"stage7d-complete-gate-evidence-v1"
out.mkdir(mode=0o700,exist_ok=False)
report={"schema":"hepta.runtime.codex-exec-http-only-complete-evidence.v1","status":"HOLD","model_requests":0,"input_count_requests":0,"new_test_calls":0,"original_failures_rewritten":False,"source_changed":False}
started=time.monotonic_ns()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def need(v,why):
 if not v:raise ValueError(why)
def identity(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def save():
 report["elapsed_ns"]=time.monotonic_ns()-started
 (out/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
def read(p,limit=32<<20):
 s=p.lstat();need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid() and s.st_size<=limit,"source evidence is not one bounded owned ordinary file: "+str(p))
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  need(identity(os.fstat(fd))==identity(s),"opened evidence identity differs")
  parts=[];n=0
  while True:
   b=os.read(fd,1<<20)
   if not b:break
   parts.append(b);n+=len(b);need(n<=limit,"evidence grew beyond cap")
  raw=b"".join(parts);need(identity(os.fstat(fd))==identity(s) and identity(p.lstat())==identity(s) and len(raw)==s.st_size,"evidence changed while reading")
  return raw,s
 finally:os.close(fd)
try:
 gatep=base/"stage7d-original-402-project-gate-v1/REPORT.json"
 graw,gs=read(gatep);need(sha(graw)=="6b02876d2cb9de8489360ff060307f04439486c6988671c18672e0d3f412ad1e","original complete-gate report differs")
 gate=json.loads(graw)
 need(gate["status"]=="PASS_ORIGINAL_402_PROJECT_GATE_WITH_EXPLICIT_EXEC_HTTP_ONLY_AND_LOCAL_GIT_FIXTURES" and gate["source_before_after_equal"] and gate["compiled_images_before_after_bytes_equal"],"original complete-gate contract did not pass")
 need(gate["summary_lines"]==["     Summary [ 171.366s] 402 tests run: 402 passed (13 slow), 0 skipped"],"original complete test summary differs")
 need(gate["test_receipt"]["returncode"]==0 and gate["test_receipt"]["termination_confirmed"] and gate["test_receipt"]["owned_descendants"]["complete"] and not gate["test_receipt"]["owned_descendants"]["remaining_pids"],"original owned cleanup incomplete")
 need(gate["test_receipt"]["timeout_s"]==1800 and gate["test_receipt"]["cleanup_s"]==3 and gate["original_test_seconds"]==60 and gate["original_test_retry_count"]==1,"original budget changed")
 for stream,pin in gate["test_receipt"]["files"].items():
  b,_=read(pathlib.Path(pin["path"]));need(len(b)==pin["bytes"] and sha(b)==pin["sha256"],"original stream differs: "+stream)
 report["complete_gate"]={"path":str(gatep),"bytes":len(graw),"sha256":sha(graw),"status":gate["status"],"summary_lines":gate["summary_lines"],"command_wall_ns":gate["test_receipt"]["wall_ns"],"cleanup_ns":gate["test_receipt"]["cleanup_wall_ns"],"tests":402,"passed":402,"skipped":0}
 supp=out/"supplemental";supp.mkdir(mode=0o700)
 for name,text in payload["supplemental"].items():
  q=pathlib.PurePosixPath(name);need(not q.is_absolute() and ".." not in q.parts and all(part for part in q.parts),"unsafe supplemental name")
  p=supp/q;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
  with p.open("xb") as f:f.write(text.encode())
 roots=[
 "stage7d-prior-image-custody-v1",
 "stage7d-original-nextest-build-v1",
 "stage7d-original-eight-targets-v1",
 "stage7d-formatter-auxiliary-custody-v1",
 "stage7d-formatter-auxiliary-custody-v2",
 "stage7d-formatter-auxiliary-custody-v3",
 "stage7d-original-eight-targets-v2",
 "stage7d-eight-targets-same-execution-readback-v1",
 "stage7d-original-402-project-gate-v1"]
 custody_raw,_=read(base/"stage7d-prior-image-custody-v1/REPORT.json")
 need(sha(custody_raw)=="7c0221c599caea6c0f81b30721c2408c1dbeabefdbc5aa062798a1fc29d4c8eb","prior image custody report differs")
 custody=json.loads(custody_raw)
 excluded={}
 for row in custody["retained_images"]:
  p=pathlib.Path(row["retained"]);s=p.lstat()
  need(p.is_relative_to(base/"stage7d-prior-image-custody-v1/prior-image-custody") and stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size==row["bytes"] and s.st_mode&0o777==0o500,"retained prior ELF custody metadata differs")
  excluded[str(p.relative_to(base))]={"path":str(p),"bytes":s.st_size,"mode":s.st_mode&0o777,"original_full_sha256":row["sha256"],"current_identity":identity(s),"not_archived":True,"not_rehashed_in_this_transport":True,"source_custody_report_sha256":sha(custody_raw)}
 need(len(excluded)==2,"prior images exclusion set differs")
 (supp/"EXCLUDED-LARGE-ELFS.json").write_text(json.dumps(excluded,sort_keys=True,indent=2)+"\n")
 nodes=[];contents={}
 def capture(p,rel):
  s=p.lstat();need(s.st_uid==os.getuid() and not stat.S_ISLNK(s.st_mode),"unowned or symbolic evidence member")
  r={"path":rel,"source_path":str(p),"mode":s.st_mode&0o777,"uid":s.st_uid,"gid":s.st_gid,"mtime_ns":s.st_mtime_ns,"identity":identity(s)}
  if stat.S_ISDIR(s.st_mode):
   r["kind"]="directory";r["bytes"]=0;nodes.append(r)
   for c in sorted(p.iterdir()):
    child=rel+"/"+c.name
    if child in excluded:continue
    capture(c,child)
  else:
   raw,s2=read(p);need(identity(s)==identity(s2),"evidence preimage changed")
   r.update(kind="file",bytes=len(raw),sha256=sha(raw));nodes.append(r);contents[rel]=raw
 for name in roots:
  p=base/name;need(p.is_dir(),"missing evidence root: "+name);capture(p,name)
 capture(supp,"supplemental")
 need(len(contents)>40 and sum(len(b) for b in contents.values())<=256<<20,"evidence scope size differs")
 index={"schema":"hepta.runtime.complete-evidence-index.v1","source_root":str(base),"roots":roots+["supplemental"],"excluded_large_images":excluded,"members":nodes,"files":len(contents),"logical_file_bytes":sum(len(b) for b in contents.values())}
 indexraw=(json.dumps(index,sort_keys=True,indent=2)+"\n").encode()
 (out/"INDEX.json").write_bytes(indexraw)
 archive=out/"complete-originals.tar.xz"
 with lzma.open(archive,"wb",format=lzma.FORMAT_XZ,check=lzma.CHECK_SHA256,preset=6) as compressed:
  with tarfile.open(fileobj=compressed,mode="w|",format=tarfile.PAX_FORMAT) as tf:
   for row in nodes:
    info=tarfile.TarInfo(row["path"]);info.mode=row["mode"];info.uid=row["uid"];info.gid=row["gid"]
    sec,ns=divmod(row["mtime_ns"],1_000_000_000);info.mtime=sec;info.pax_headers={"mtime":f"{sec}.{ns:09d}"}
    if row["kind"]=="directory":info.type=tarfile.DIRTYPE;info.size=0;tf.addfile(info)
    else:info.size=row["bytes"];tf.addfile(info,io.BytesIO(contents[row["path"]]))
    need(identity(pathlib.Path(row["source_path"]).lstat())==row["identity"],"original metadata changed while archiving")
 araw,ast=read(archive,64<<20)
 decoder=lzma.LZMADecompressor(format=lzma.FORMAT_XZ,memlimit=512<<20)
 tarbytes=decoder.decompress(araw,max_length=300<<20)
 need(decoder.eof and not decoder.unused_data and not decoder.needs_input,"XZ stream or trailer incomplete")
 observed=[]
 with tarfile.open(fileobj=io.BytesIO(tarbytes),mode="r:") as tf:
  for member in tf:
   need(len(observed)<len(nodes),"unexpected archive member")
   row=nodes[len(observed)];need(member.name==row["path"] and member.mode==row["mode"] and member.uid==row["uid"] and member.gid==row["gid"],"archive path or mode changed")
   sec,ns=divmod(row["mtime_ns"],1_000_000_000);need(member.pax_headers.get("mtime")==f"{sec}.{ns:09d}","archive original mtime differs")
   if row["kind"]=="directory":need(member.isdir() and member.size==0,"archive directory changed")
   else:
    need(member.isreg() and member.size==row["bytes"],"archive file kind or size changed")
    f=tf.extractfile(member);need(f is not None,"archive file missing");b=f.read()
    need(len(b)==row["bytes"] and sha(b)==row["sha256"] and b==contents[row["path"]],"archive file bytes differ")
   observed.append(member.name)
 need(len(observed)==len(nodes) and len(set(observed))==len(observed),"archive member set differs")
 for row in nodes:need(identity(pathlib.Path(row["source_path"]).lstat())==row["identity"],"original evidence changed after readback")
 chunkdir=out/"chunks";chunkdir.mkdir(mode=0o700)
 chunks=[]
 for i,offset in enumerate(range(0,len(araw),45000)):
  b=araw[offset:offset+45000];name=f"complete-originals.tar.xz.part{i:04d}"
  encoded=base64.b64encode(b)+b"\n";p=chunkdir/(name+".b64");p.write_bytes(encoded)
  chunks.append({"name":name,"encoded_path":str(p),"offset":offset,"bytes":len(b),"sha256":sha(b),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest(),"encoded_bytes":len(encoded),"encoded_sha256":sha(encoded)})
 report.update(status="COMPLETE_ARCHIVE_AND_INDEPENDENT_FULL_READBACK_PASS",archive={"path":str(archive),"bytes":len(araw),"sha256":sha(araw),"format":"tar.xz","check":"XZ SHA256","complete_stream_eof":True,"unused_compressed_bytes":0},index={"path":str(out/"INDEX.json"),"bytes":len(indexraw),"sha256":sha(indexraw)},members=len(nodes),files=len(contents),logical_file_bytes=index["logical_file_bytes"],chunks=chunks,original_bytes_and_metadata_unchanged=True,excluded_large_images=excluded)
except BaseException as e:
 report["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 save();raw=(out/"REPORT.json").read_bytes()
 print(json.dumps({"status":report["status"],"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"archive":report.get("archive"),"index":report.get("index"),"files":report.get("files"),"members":report.get("members"),"chunks":report.get("chunks"),"elapsed_ns":report["elapsed_ns"],"error":report.get("error")},sort_keys=True),flush=True)
sys.exit(0 if report["status"]=="COMPLETE_ARCHIVE_AND_INDEPENDENT_FULL_READBACK_PASS" else 1)
