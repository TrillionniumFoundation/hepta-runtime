import pathlib,json,hashlib,os,stat,tarfile,gzip,io,time
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
out=base/"stage7c-complete-original-evidence-v1";out.mkdir(mode=0o700,exist_ok=False)
roots=["stage7c-http-only-source-custody-v1","stage7c-http-only-build-and-single-v1","stage7c-original-project-gate-http-only-v1"]
rows=[];source_rows=[]
def stamp(st):return [st.st_dev,st.st_ino,st.st_mode,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns]
tar_path=out/"original-evidence.tar.gz"
with tar_path.open("xb") as f:
 with gzip.GzipFile(fileobj=f,mode="wb",mtime=0) as z:
  with tarfile.open(fileobj=z,mode="w|",format=tarfile.PAX_FORMAT) as t:
   for name in roots:
    root=base/name
    for p in sorted(root.rglob("*")):
     rel=p.relative_to(base).as_posix()
     if p.is_dir():continue
     st=p.lstat()
     if name=="stage7c-http-only-source-custody-v1" and "prior-image-custody" in p.parts:continue
     assert stat.S_ISREG(st.st_mode) and st.st_nlink==1,rel
     assert st.st_size<10_000_000,rel
     raw=p.read_bytes();assert stamp(st)==stamp(p.lstat()),rel
     sha=hashlib.sha256(raw).hexdigest()
     ti=tarfile.TarInfo(rel);ti.mode=stat.S_IMODE(st.st_mode);ti.mtime=st.st_mtime_ns//1_000_000_000;ti.size=len(raw)
     t.addfile(ti,io.BytesIO(raw));rows.append({"path":rel,"mode":stat.S_IMODE(st.st_mode),"bytes":len(raw),"sha256":sha})
     source_rows.append({"path":str(p),"stat":stamp(st),"sha256":sha})
for row in source_rows:
 p=pathlib.Path(row["path"]);assert stamp(p.lstat())==row["stat"] and hashlib.sha256(p.read_bytes()).hexdigest()==row["sha256"]
read=[]
with gzip.open(tar_path,"rb") as z:
 with tarfile.open(fileobj=z,mode="r|") as t:
  for item in t:
   assert item.isfile()
   b=t.extractfile(item).read()
   read.append({"path":item.name,"mode":item.mode,"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()})
 while z.read(65536):pass
assert read==rows
stderr=base/roots[-1]/"original-project-tests/stderr";b=stderr.read_bytes()
assert len(b)==68691 and hashlib.sha256(b).hexdigest()=="a1fe93eda26223ad4640414594b5f7952a841408431241c44ebc45be2f35bf55"
for i,start in enumerate(range(0,len(b),40000)):(out/("full-gate-stderr.part"+str(i)+".txt")).write_bytes(b[start:start+40000])
parts=[];compressed=tar_path.read_bytes()
import base64
for i,start in enumerate(range(0,len(compressed),24000)):
 part=compressed[start:start+24000];p=out/("archive.part%03d.b64"%i);p.write_bytes(base64.b64encode(part)+bytes([10]))
 parts.append({"path":str(p),"index":i,"decoded_bytes":len(part),"decoded_sha256":hashlib.sha256(part).hexdigest(),"encoded_bytes":p.stat().st_size})
index={"schema":"hepta.runtime.codex-http-fixture-original-evidence.v1","status":"COMPLETE_ORIGINALS_READBACK_PASS","product_qualification":"HOLD","model_requests":0,"input_count_requests":0,"archive":{"path":str(tar_path),"bytes":len(compressed),"sha256":hashlib.sha256(compressed).hexdigest()},"members":rows,"parts":parts,"all_original_sources_before_after_equal":True,"gzip_full_eof":True}
raw=(json.dumps(index,sort_keys=True,indent=2)+chr(10)).encode();(out/"INDEX.json").write_bytes(raw)
print(json.dumps({"status":index["status"],"qualification":"HOLD","index":str(out/"INDEX.json"),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"archive":index["archive"],"members":len(rows),"parts":len(parts)}),flush=True)
