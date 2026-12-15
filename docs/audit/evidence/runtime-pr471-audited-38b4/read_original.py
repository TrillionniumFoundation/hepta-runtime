import hashlib,json,os,pathlib,ssl,sys,time,urllib.request,zipfile
base=pathlib.Path(sys.argv[1]); cfg=json.loads((base/"INPUTS.private.json").read_text()); started=time.monotonic()
target=base/"original-artifact.zip"; expected_size=cfg["bytes"]; expected_sha=cfg["sha256"]
ctx=ssl.create_default_context(cafile="/opt/codex/browser-runtime/acs-proxy-ca-bundle.pem")
h=hashlib.sha256(); count=0
with urllib.request.urlopen(cfg["download_url"],context=ctx,timeout=60) as response, target.open("xb") as out:
 while True:
  block=response.read(1024*1024)
  if not block:break
  count+=len(block)
  if count>expected_size:raise ValueError("archive larger than fixed original")
  h.update(block);out.write(block)
 out.flush();os.fsync(out.fileno())
if count!=expected_size or h.hexdigest()!=expected_sha:raise ValueError("archive identity mismatch")
rows=[];seen=set();total=0
with zipfile.ZipFile(target) as z:
 for info in z.infolist():
  if info.filename in seen:raise ValueError("duplicate ZIP name")
  seen.add(info.filename)
  path=pathlib.PurePosixPath(info.filename)
  if path.is_absolute() or ".." in path.parts:raise ValueError("nonrelative ZIP name")
  if info.is_dir():
   rows.append({"path":info.filename,"directory":True,"mode":(info.external_attr>>16)&65535});continue
  sha=hashlib.sha256();git=hashlib.sha1(b"blob "+str(info.file_size).encode()+b"\0");read=0
  with z.open(info) as f:
   while True:
    b=f.read(1024*1024)
    if not b:break
    sha.update(b);git.update(b);read+=len(b)
  if read!=info.file_size:raise ValueError("member size")
  total+=read
  rows.append({"path":info.filename,"bytes":read,"sha256":sha.hexdigest(),"git_blob":git.hexdigest(),"crc32":info.CRC,"mode":(info.external_attr>>16)&65535})
manifest=(json.dumps({"schema":"hepta.audit.original-artifact-members.v1","artifact_id":cfg["artifact_id"],"archive":{"bytes":count,"sha256":h.hexdigest()},"entries":rows},sort_keys=True,indent=2)+"\n").encode()
(base/"MEMBERS.json").write_bytes(manifest)
candidates=[r for r in rows if not r.get("directory") and (r["path"].endswith("report.json") or "hia-common-stage/" in r["path"] or pathlib.PurePosixPath(r["path"]).name in ("hia-common-cold.json","hia-common-language.json","hia-common-language.assertions.json"))]
result={"schema":"hepta.audit.pr471-original-artifact-readback.v1","status":"PASS","data_only":True,"native_executed":False,"product_tests_executed":False,"source_modified":False,"run_id":49467933533,"job_id":152280846191,"artifact_id":cfg["artifact_id"],"archive":{"path":str(target),"bytes":count,"sha256":h.hexdigest()},"members":len(rows),"file_members":sum(not r.get("directory",False) for r in rows),"expanded_bytes":total,"all_member_crc_and_full_hash_read":True,"member_manifest":{"bytes":len(manifest),"sha256":hashlib.sha256(manifest).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(manifest)).encode()+b"\0"+manifest).hexdigest()},"seconds":time.monotonic()-started,"report_candidates":candidates}
raw=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode();(base/"RESULT.json").write_bytes(raw)
small=pathlib.Path("/workspace/scratch/38b49c2e4241/runtime-38b4/pr471-audited-original")
small.mkdir(exist_ok=True);(small/"ARTIFACT-READBACK.json").write_bytes(raw)
print(json.dumps({"status":result["status"],"data_only":True,"archive":result["archive"],"members":result["members"],"expanded_bytes":total,"seconds":result["seconds"],"result_bytes":len(raw),"result_sha256":hashlib.sha256(raw).hexdigest(),"result_path":str(small/"ARTIFACT-READBACK.json"),"member_manifest":result["member_manifest"],"report_candidates":candidates},indent=2))
