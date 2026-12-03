#!/usr/bin/env python3
"""Read every byte of the frozen successful R5 native CI artifact.

This observer does not execute any extracted artifact and does not grant the
current D5/R5 installed campaign. It independently reads the historical native
component archive produced by the exact original successful CI run.
"""
import argparse,pathlib,json,hashlib,subprocess,time,os,signal,zipfile,tarfile,io,gzip,shutil,traceback,sys
from compression import zstd

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("--output",type=pathlib.Path,required=True)
args=parser.parse_args()
base=args.output.resolve()
base.mkdir(mode=0o700,parents=True,exist_ok=False)
gh=shutil.which("gh")
if gh is None:raise RuntimeError("the ordinary authenticated GitHub CLI is required")
repository="TrillionniumFoundation/hepta-runtime"
def read_github_json(endpoint,label):
    result=subprocess.run([gh,"api","https://api.github.com/repos/"+repository+endpoint,
                           "--method","GET"],capture_output=True,timeout=90)
    (base/(label+".stderr")).write_bytes(result.stderr)
    (base/(label+".json")).write_bytes(result.stdout)
    if result.returncode:raise RuntimeError(label+" metadata read failed; original streams retained")
    return json.loads(result.stdout)
try:
    run=read_github_json("/actions/runs/47023010044","github-run")
    artifact=read_github_json("/actions/artifacts/15687185653","github-artifact")
    if artifact["workflow_run"]["id"]!=run["id"] or artifact["workflow_run"]["head_sha"]!=run["head_sha"]:
        raise RuntimeError("artifact does not belong to the exact original run and source")
except BaseException as error:
    report={"status":"HOLD_ARCHIVE_METADATA","error":type(error).__name__+": "+str(error),
            "traceback":traceback.format_exc(),"product_execution_claimed_by_reader":False,
            "whole_current_installed_candidate_qualified":False}
    (base/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    raise
started=time.monotonic_ns();progress={"schema":"hepta.runtime.complete-native-artifact-readback.v1","status":"RUNNING","artifact_id":artifact["id"],"run_id":run["id"],"runtime_source":run["head_sha"],"product_execution_claimed_by_reader":False}
def need(ok,msg):
 if not ok:raise AssertionError(msg)
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def save():
 tmp=base/"progress.json.tmp";tmp.write_text(json.dumps(progress,sort_keys=True,indent=2)+"\n");os.replace(tmp,base/"progress.json")
class Count(io.RawIOBase):
 def __init__(self,raw):self.raw=raw;self.count=0;self.hasher=hashlib.sha256()
 def readable(self):return True
 def read(self,n=-1):
  b=self.raw.read(n)
  if b:self.count+=len(b);self.hasher.update(b)
  return b
 def readinto(self,b):
  raw=self.read(len(b));b[:len(raw)]=raw;return len(raw)
 def finish(self):return {"bytes":self.count,"sha256":self.hasher.hexdigest()}
progress["prior_observer_failure"]={"job_id":"1a23a49cab6-e37d-282f","phase":"before_download_or_artifact_read","error":"JSON boolean serialized as Python source","production_execution_affected":False}
progress["prior_observer_failures"]=[progress["prior_observer_failure"],
 {"job_id":"1a23a4a9141-e37d-283a","phase":"Mac download","status":"HOLD_ARCHIVE_READBACK","original_download_bound_seconds":3600,"original_partial_bytes_preserved":True},
 {"workflow_run":47046425819,"job_id":144047217481,"source":"24e4cfd44b311869c22f78a13f60aa21aa73278d","artifact_id":15690079002,"artifact_sha256":"694473f52153d738611c9a28d965059620fb3c2866e93d7eac196cc09f5f22c6","status":"HOLD_ARCHIVE_READBACK","error":"selected report capture ceiling","complete_original_zip_sha256_verified":True,"complete_nested_readback_finished":False}]
progress["optional_json_retention_ceiling_bytes"]=256*1024*1024
progress["all_archive_bytes_remain_mandatory"]=True
progress["observer_source"]=os.environ.get("GITHUB_SHA")
progress["profile"]="independent fresh hosted byte reader of historical R5 native CI"
progress["current_D5_installed_campaign_granted"]=False
selected=base/"selected";selected.mkdir(mode=0o700);selected_rows=[];selected_total=0
def capture(path,raw,layer):
 global selected_total
 if len(raw)>16*1024*1024:return
 name=hashlib.sha256((layer+"\0"+path).encode("utf-8","surrogatepass")).hexdigest()+".json"
 retained=selected_total+len(raw)<=256*1024*1024
 if retained:
  (selected/name).write_bytes(raw);selected_total+=len(raw)
 row={"original_name":path,"layer":layer,"stored_name":name if retained else None,
      "original_bytes_retained":retained,
      "retention_note":None if retained else "optional JSON copy omitted at the unchanged 256 MiB retention ceiling; all original bytes still fully hashed",
      **pin(raw)}
 try:
  value=json.loads(raw)
  if isinstance(value,dict):
   row["schema"]=value.get("schema");row["status"]=value.get("status");row["passed"]=value.get("passed");row["keys"]=list(value)
  else:row["json_kind"]=type(value).__name__
 except Exception as e:row["json_parse_error"]=type(e).__name__
 selected_rows.append(row)
def wanted(name,size):
 p=pathlib.PurePosixPath(name)
 return size<=16*1024*1024 and p.suffix==".json" and (len(p.parts)<=3 or p.name in ("result.json","manifest.json","qualification.json","regex-evidence-controls.json","group-receipt.json"))
zip_records=[];tar_records=[];tar_files=0;tar_total_bytes=0
try:
 need(run["status"]=="completed" and run["conclusion"]=="success" and run["head_sha"]=="2fdb394ddb2f0a2a7014f1ec30e783efab6fc1c2","exact original successful R5 workflow")
 need(artifact["size_in_bytes"]==4061483043 and artifact["digest"]=="sha256:f392b341418a3fc07f804e1d9c08b62241bf97640117954bcd0984853107d0f2","exact retained artifact")
 need(shutil.disk_usage(base).free>artifact["size_in_bytes"]+3*1024**3,"archive and bounded readback disk allowance")
 progress["phase"]="downloading_exact_original_zip";save()
 target=base/"original-artifact.zip";err=base/"download.stderr"
 with target.open("xb") as out,err.open("xb") as stderr:
  p=subprocess.Popen([gh,"api","https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/actions/artifacts/15687185653/zip","--method","GET"],stdin=subprocess.DEVNULL,stdout=out,stderr=stderr,start_new_session=True)
  try:rc=p.wait(timeout=3600)
  except subprocess.TimeoutExpired:
   os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=5);raise RuntimeError("original artifact download exceeded its separate 3600-second observation bound")
 need(rc==0,"GitHub artifact download failed; original stderr retained")
 need(target.stat().st_size==artifact["size_in_bytes"],"complete ZIP length")
 h=hashlib.sha256()
 with target.open("rb") as stream:
  while part:=stream.read(4*1024*1024):h.update(part)
 actual={"bytes":target.stat().st_size,"sha256":h.hexdigest()}
 need(actual["sha256"]==artifact["digest"].split(":",1)[1],"complete ZIP advertised SHA256")
 progress.update(phase="reading_every_zip_and_tar_member",archive=actual,download_seconds=(time.monotonic_ns()-started)/1e9);save()
 print(json.dumps({"phase":progress["phase"],"archive":actual,"download_seconds":progress["download_seconds"]}),flush=True)
 tar_index=(base/"complete-tar-members.jsonl").open("xb")
 with zipfile.ZipFile(target) as z:
  infos=z.infolist();need(len({x.filename for x in infos})==len(infos),"duplicate ZIP member")
  for index,info in enumerate(infos):
   with z.open(info,"r") as incoming:
    raw=Count(incoming)
    if info.filename.endswith((".tar.zst",".tar.zstd",".tar.gz",".tgz",".tar")):
     if info.filename.endswith((".tar.zst",".tar.zstd")):decoded=zstd.ZstdFile(raw,"rb")
     elif info.filename.endswith((".tar.gz",".tgz")):decoded=gzip.GzipFile(fileobj=raw,mode="rb")
     else:decoded=raw
     tar_raw=Count(decoded);count=0;bytes_total=0
     with tarfile.open(fileobj=tar_raw,mode="r|") as tf:
      for member in tf:
       record={"archive":info.filename,"name":member.name,"type":member.type.decode("ascii"),"mode":member.mode,"size":member.size,"linkname":member.linkname}
       if member.isfile():
        reader=tf.extractfile(member);hasher=hashlib.sha256();total=0;buf=bytearray() if wanted(member.name,member.size) else None
        while piece:=reader.read(1024*1024):
         hasher.update(piece);total+=len(piece)
         if buf is not None:buf.extend(piece)
        need(total==member.size,"complete tar member length")
        record.update(bytes=total,sha256=hasher.hexdigest());bytes_total+=total;tar_total_bytes+=total;tar_files+=1
        if buf is not None:capture(member.name,bytes(buf),info.filename)
       elif not (member.isdir() or member.issym() or member.islnk() or member.isfifo() or member.ischr() or member.isblk()):
        raise ValueError("unrecognized preserved Unix member type")
       tar_index.write((json.dumps(record,sort_keys=True,ensure_ascii=True)+"\n").encode());count+=1
       if count%10000==0:
        progress.update(current_archive=info.filename,tar_members_read=count,tar_regular_files_read=tar_files,tar_file_bytes_read=tar_total_bytes);save()
     while tar_raw.read(1024*1024):pass
     tar_records.append({"zip_member":info.filename,"members":count,"file_bytes":bytes_total,"complete_uncompressed_tar":tar_raw.finish()})
     if decoded is not raw:decoded.close()
    else:
     buf=bytearray() if wanted(info.filename,info.file_size) else None
     while piece:=raw.read(1024*1024):
      if buf is not None:buf.extend(piece)
     if buf is not None:capture(info.filename,bytes(buf),"zip")
    while raw.read(1024*1024):pass
    record={"name":info.filename,"compressed_bytes":info.compress_size,"declared_bytes":info.file_size,"crc32":info.CRC,"unix_mode":info.external_attr>>16,**raw.finish()}
    need(record["bytes"]==info.file_size,"complete ZIP member length")
    zip_records.append(record)
   progress.update(zip_members_read=index+1,zip_members_total=len(infos),tar_regular_files_read=tar_files,tar_file_bytes_read=tar_total_bytes);save()
 tar_index.flush();os.fsync(tar_index.fileno());tar_index.close()
 need(tar_records,"complete original Unix evidence archive missing")
 (base/"complete-zip-members.json").write_text(json.dumps(zip_records,sort_keys=True,indent=2)+"\n")
 (base/"selected-reports.json").write_text(json.dumps(selected_rows,sort_keys=True,indent=2)+"\n")
 progress.update(status="PASS_COMPLETE_ARCHIVE_BYTE_READBACK",phase="complete",zip_members=len(zip_records),tar_archives=tar_records,tar_regular_files=tar_files,tar_regular_file_bytes=tar_total_bytes,selected_reports=len(selected_rows),selected_reports_retained=sum(row["original_bytes_retained"] for row in selected_rows),selected_reports_not_copied=sum(not row["original_bytes_retained"] for row in selected_rows),selected_report_bytes=selected_total,wall_ns=time.monotonic_ns()-started,semantic_execution_qualification_source="original successful 47023010044 CI run",whole_current_installed_candidate_qualified=False)
 save();(base/"REPORT.json").write_text(json.dumps(progress,sort_keys=True,indent=2)+"\n")
 print(json.dumps(progress,sort_keys=True),flush=True)
except BaseException as e:
 progress.update(status="HOLD_ARCHIVE_READBACK",phase="failed",error=type(e).__name__+": "+str(e),traceback=traceback.format_exc(),wall_ns=time.monotonic_ns()-started)
 save();(base/"REPORT.json").write_text(json.dumps(progress,sort_keys=True,indent=2)+"\n")
 print(json.dumps({"status":progress["status"],"error":progress["error"],"report":str(base/"REPORT.json")}),flush=True)
 raise
