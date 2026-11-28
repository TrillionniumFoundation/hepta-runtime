from pathlib import Path
import os,sys,json,tarfile,hashlib,stat,time,traceback
os.umask(0o022);Q=Path("/Users/qianqi/work/hia-runtime-rea-value-canonical-reference-20261128-2ac5/native-reference-transfer-v3");P=Q/"regular-readback-v1";P.mkdir(mode=0o700,exist_ok=False);(P/"driver.py").write_text(sys.argv[1]);cap=Q/"reference.tar.gz";start=time.monotonic();sha=lambda b:hashlib.sha256(b).hexdigest()
def pin(p):
 with p.open("rb")as f:d=hashlib.file_digest(f,"sha256").hexdigest()
 return {"bytes":p.stat().st_size,"sha256":d,"mode":stat.S_IMODE(p.stat().st_mode)}
before=pin(cap);dest=P/"extracted";dest.mkdir(mode=0o700);hardlinks=[]
try:
 with tarfile.open(cap,"r:gz")as tar:
  members=tar.getmembers();names=[m.name for m in members];assert len(names)==len(set(names))
  byname={m.name:m for m in members};manifest_member=byname["file-manifest.json"];assert manifest_member.isfile();manifest_raw=tar.extractfile(manifest_member).read();manifest=json.loads(manifest_raw)
  assert set(names)==set(manifest)|{"file-manifest.json"}
  for m in members:
   rel=Path(m.name);assert not rel.is_absolute()and all(x not in(".","..")for x in rel.parts)and(m.isfile()or m.islnk()),(m.name,m.type)
   if m.islnk():
    chain=[m.name];target=m
    while target.islnk():
     link=Path(target.linkname);assert not link.is_absolute()and all(x not in(".","..")for x in link.parts)and target.linkname in byname and target.linkname not in chain
     chain.append(target.linkname);target=byname[target.linkname]
    assert target.isfile()and m.name in manifest and target.name in manifest
    assert manifest[m.name]["bytes"]==manifest[target.name]["bytes"]and manifest[m.name]["sha256"]==manifest[target.name]["sha256"]
    hardlinks.append({"member":m.name,"target":target.name,"chain":chain})
   raw=tar.extractfile(m).read();row=manifest[m.name]if m.name!="file-manifest.json"else{"bytes":len(manifest_raw),"sha256":sha(manifest_raw),"mode":m.mode}
   assert len(raw)==row["bytes"]and sha(raw)==row["sha256"]and m.mode==row["mode"],m.name
   p=dest/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw);p.chmod(m.mode);assert p.lstat().st_nlink==1
 for name,row in manifest.items():assert pin(dest/name)==row,name
 assert pin(cap)==before
 native=json.loads((dest/"terminal.json").read_bytes());assert native["status"]=="ACTUAL_ORIGINAL_LOCKED_STREAMING_CANONICAL_REFERENCE_PASS"and native["canonical"]["bytes"]==3221225759
 assert pin(dest/"canonical.stdout.gz")==native["canonical"]["gzip"]
 report={"status":"COMPLETE_ARCHIVE_REGULAR_FILE_READBACK_PASS","archive":before,"files":len(members),"regularized_internal_hardlinks":hardlinks,"all_original_bytes_and_modes_preserved":True,"original_mac_first_reader_failure_preserved":True,"native_product_reexecuted":False,"seconds":time.monotonic()-start,"native":native,"canonical_gzip":str(dest/"canonical.stdout.gz")}
except BaseException:report={"status":"FAILED","error":traceback.format_exc(),"archive":before,"seconds":time.monotonic()-start}
(P/"terminal.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
if report["status"]=="FAILED":raise SystemExit(1)
