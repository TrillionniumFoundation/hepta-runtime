from pathlib import Path
import json,sys,os,stat,hashlib,zipfile,time
os.umask(0o077);started=time.monotonic_ns();spec=json.load(sys.stdin)
root=Path(spec["root"]);out=Path(spec["output"]);out.mkdir(mode=0o700)
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def stamp(p):
 s=p.lstat();return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
before={};rows=[];archive=out/"complete-originals.zip"
with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 for p in sorted(root.rglob("*")):
  m=stamp(p);before[str(p)]=m;name="original/"+p.relative_to(root).as_posix()
  if stat.S_ISDIR(m[2]):rows.append({"path":name,"kind":"directory","stat":m});continue
  if stat.S_ISLNK(m[2]):
   raw=os.fsencode(os.readlink(p));kind="symlink"
  else:
   assert stat.S_ISREG(m[2]),"original special file"
   raw=p.read_bytes();kind="file"
  assert stamp(p)==m,"original changed during read"
  info=zipfile.ZipInfo(name);info.external_attr=m[2]<<16;info.compress_type=zipfile.ZIP_DEFLATED
  z.writestr(info,raw);rows.append({"path":name,"kind":kind,"stat":m,**pin(raw)})
 for name,text in sorted(spec.get("extra_sources",{}).items()):
  raw=text.encode();z.writestr("reader-source/"+name,raw);rows.append({"path":"reader-source/"+name,"kind":"reader-source",**pin(raw)})
 for name,item in sorted(spec.get("extra_original_files",{}).items()):
  p=Path(item["path"]);raw=p.read_bytes();assert pin(raw)==item["pin"],"exact additional original input"
  z.writestr("extra-original/"+name,raw);rows.append({"path":"extra-original/"+name,"kind":"extra-original",**pin(raw)})
expect={x["path"]:x for x in rows if x["kind"]!="directory"}
with zipfile.ZipFile(archive) as z:
 assert z.testzip() is None and set(z.namelist())==set(expect),"whole original ZIP inventory/CRC"
 for name,row in expect.items():assert pin(z.read(name))=={k:row[k] for k in ("bytes","sha256")},"full original member"
assert all(stamp(Path(name))==m for name,m in before.items()),"original metadata changed"
raw=archive.read_bytes();report={"schema":"hepta.remote-agent.O2-complete-component-originals.v1","status":"PASS_COMPLETE_ORIGINAL_CUSTODY","origin_host":spec["host"],"original_root":str(root),"model_invoked":False,"business_request_issued":False,"whole_agent_qualified":False,"original_all_files_unchanged_except_atime":True,"full_zip_crc_and_all_member_bytes":True,"archive":{"file":archive.name,**pin(raw),"git_blob_sha1":hashlib.sha1(("blob "+str(len(raw))+"\0").encode()+raw).hexdigest()},"members":rows,"elapsed_ns":time.monotonic_ns()-started}
encoded=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode();(out/"INDEX.json").write_bytes(encoded)
print(json.dumps({"status":report["status"],"archive":report["archive"],"index":pin(encoded),"nodes":len(rows),"files":len(expect),"elapsed_ns":report["elapsed_ns"]},sort_keys=True))
