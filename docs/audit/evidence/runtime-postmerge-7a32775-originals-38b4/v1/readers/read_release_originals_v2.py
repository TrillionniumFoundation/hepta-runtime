import pathlib,json,urllib.request,ssl,hashlib,io,zipfile,zlib,stat,time
root=pathlib.Path("/tmp/runtime-postmerge-7a32775-audited-38b4-v1/release-originals")
root.mkdir(exist_ok=False)
inputs=json.loads(INPUTS_WITH_BOUND_DOWNLOAD_LOCATORS)
ctx=ssl.create_default_context(cafile="/opt/codex/browser-runtime/acs-proxy-ca-bundle.pem")
def pin(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
records=[];start=time.monotonic_ns()
for item in inputs:
 with urllib.request.urlopen(item["url"],context=ctx,timeout=30) as response: raw=response.read(item["bytes"]+1)
 assert len(raw)==item["bytes"] and hashlib.sha256(raw).hexdigest()==item["sha256"]
 (root/("artifact-"+str(item["id"])+".zip")).write_bytes(raw)
 files=[];json_reports=[]
 with zipfile.ZipFile(io.BytesIO(raw)) as z:
  infos=z.infolist();assert len(infos)==len(set(x.filename for x in infos))
  for info in infos:
   p=pathlib.PurePosixPath(info.filename)
   assert p.as_posix()==info.filename and not p.is_absolute() and all(x not in ("",".","..") for x in info.filename.split("/")) and "\\" not in info.filename
   assert not info.is_dir() and not stat.S_ISLNK(info.external_attr>>16)
   b=z.read(info);assert len(b)==info.file_size and zlib.crc32(b)==info.CRC
   row=dict(path=info.filename,zip_mode=info.external_attr>>16,crc32=info.CRC,**pin(b));files.append(row)
   target=root/str(item["id"])/p;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(b)
   if info.filename.endswith(".json"):
    v=json.loads(b)
    json_reports.append(dict(path=info.filename,original=pin(b),value=v))
  assert z.testzip() is None
 record=dict(artifact_id=item["id"],name=item["name"],archive=pin(raw),files=files,json_reports=json_reports)
 records.append(record)
result=dict(schema="runtime.postmerge7a.three-release-artifact-readback.v1",run=49517351213,job=152447415143,source="7a32775a041bc6c6590fd545ba81775e61a053e4",status="COMPLETE_READBACK_PASS",native_reexecuted=False,files=sum(len(x["files"]) for x in records),records=records,elapsed_ns=time.monotonic_ns()-start)
(root/"READBACK.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
summary={"status":result["status"],"files":result["files"],"elapsed_ns":result["elapsed_ns"],"archives":[dict(id=x["artifact_id"],**x["archive"]) for x in records],"reports":[]}
for x in records:
 for y in x["json_reports"]:
  v=y["value"]
  summary["reports"].append({"artifact":x["artifact_id"],"path":y["path"],"keys":list(v) if isinstance(v,dict) else type(v).__name__,"scalars":{k:a for k,a in v.items() if isinstance(a,(str,int,float,bool,type(None)))} if isinstance(v,dict) else {}})
print(json.dumps(summary))
