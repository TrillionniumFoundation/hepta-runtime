#!/usr/bin/env python3
"""Return exact pinned original reports through bounded lossless Z_FIXED transport; no execution."""
from __future__ import annotations
import argparse,base64,hashlib,json,os,re,sys,time,urllib.error,urllib.parse,urllib.request,zipfile,zlib
from pathlib import Path,PurePosixPath
SCHEMA="hepta.audit.runtime-r791-pinned-report-transport.v1"
REPO="TrillionniumFoundation/hepta-runtime"
HEAD="79153092928a94ba2c57e35cb6dd0148644e6ded"
RUN=52910849249
LIMITS={"whole_seconds":240,"download_seconds":120,"finalization_reserve_seconds":5,
 "archive_bytes":512<<20,"member_bytes":2<<30,"expanded_bytes":8<<30,"members":65536,
 "selected_file_bytes":64<<20,"selected_total_bytes":64<<20,"selected_files":32,"console_raw_bytes":8<<20,"console_file_bytes":1<<20,"console_wire_bytes":16<<20,"console_records":256}
SCOPE={"project_executions":0,"generator_executions":0,"native_executions":0,"artifacts_executed":False,
 "source_qualification_transferred":False,"macos_qualified":False,"installation_qualified":False,"final_runtime_tuple":None}
def need(value,message):
 if not value:raise RuntimeError(message)
def wire(value):return (json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode()
def pairs(items):
 result={}
 for k,v in items:
  need(k not in result,"duplicate JSON key");result[k]=v
 return result
def document(raw):return json.loads(raw.decode("utf-8"),object_pairs_hook=pairs,
 parse_constant=lambda value:(_ for _ in ()).throw(ValueError("nonfinite JSON")))
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def save(path,raw):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
 try:
  with os.fdopen(fd,"wb",closefd=False) as f:
   need(f.write(raw)==len(raw),"incomplete retained write");f.flush();os.fsync(fd)
  need(os.fstat(fd).st_nlink==1 and path.read_bytes()==raw,"retained bytes differ")
 finally:os.close(fd)
 return {"path":str(path),**pin(raw)}
def left(deadline,maximum=30):
 remaining=deadline-time.monotonic();need(remaining>0,"bounded read deadline exhausted")
 return min(maximum,remaining)
def https(url):
 parts=urllib.parse.urlsplit(url)
 need(parts.scheme=="https" and parts.hostname and not parts.username and not parts.password
      and not parts.fragment,"HTTPS transport URL required")
 return url
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,req,fp,code,msg,headers,newurl):return None
def request(url,headers,deadline):
 req=urllib.request.Request(https(url),headers=headers,method="GET")
 try:return urllib.request.build_opener(NoRedirect()).open(req,timeout=left(deadline))
 except urllib.error.HTTPError as error:return error
 except (urllib.error.URLError,TimeoutError,OSError):
  raise RuntimeError("bounded HTTPS request failed; URL and credentials omitted") from None
def api(endpoint,token,deadline,path):
 response=request("https://api.github.com/repos/"+REPO+endpoint,
  {"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json",
   "X-GitHub-Api-Version":"2022-11-28","User-Agent":"hepta-readonly-original-evidence"},deadline)
 try:
  status=response.status
  raw=response.read((1<<20)+1);need(len(raw)<=1<<20,"metadata JSON exceeds one MiB")
  left(deadline)
 finally:response.close()
 body=save(path,raw)
 save(path.with_name(path.name+".HTTP.json"),wire({"status":status,"endpoint":endpoint,"body":body}))
 need(status==200,"metadata API HTTP "+str(status)+"; complete bounded response retained at "+path.name)
 return document(raw)
def console_fits(label,raw,metadata,console):
 header="HIA_R791_ORIGINAL_BEGIN "+json.dumps({"label":label,**metadata,**pin(raw)},sort_keys=True)
 encoded=((len(raw)+2)//3)*4
 estimate=len(header.encode())+encoded+64*((encoded+4095)//4096)+64
 return (console["bytes"]+len(raw)<=LIMITS["console_raw_bytes"]
         and console["wire_bytes"]+estimate<=LIMITS["console_wire_bytes"]
         and console["records"]<LIMITS["console_records"])
def emit(label,raw,metadata,console):
 need(console_fits(label,raw,metadata,console),"complete console byte/record bound exceeded")
 encoded=base64.b64encode(raw).decode("ascii")
 lines=["HIA_R791_ORIGINAL_BEGIN "+json.dumps({"label":label,**metadata,**pin(raw)},sort_keys=True)]
 lines.extend("HIA_R791_ORIGINAL_CHUNK "+str(i)+" "+encoded[i:i+4096] for i in range(0,len(encoded),4096))
 lines.append("HIA_R791_ORIGINAL_END")
 rendered="\n".join(lines)+"\n"
 console["bytes"]+=len(raw);console["records"]+=1;console["wire_bytes"]+=len(rendered.encode())
 need(console["wire_bytes"]<=LIMITS["console_wire_bytes"],"console wire byte bound exceeded")
 print(rendered,end="",flush=True)
def download(source,token,deadline,target):
 started=time.monotonic();end=min(deadline,started+LIMITS["download_seconds"])
 response=request("https://api.github.com/repos/"+REPO+"/actions/artifacts/"+str(source["artifact"]["id"])+"/zip",
  {"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json",
   "X-GitHub-Api-Version":"2022-11-28","User-Agent":"hepta-readonly-original-evidence"},end)
 try:
  need(response.status in (301,302,303,307,308),"artifact API did not return a redirect")
  location=https(response.headers.get("Location",""))
 finally:response.close()
 response=None
 headers={"User-Agent":"hepta-readonly-original-evidence"}
 need(not any(k.lower()=="authorization" for k in headers),"redirect authorization refused")
 for _ in range(4):
  response=request(location,headers,end)
  if response.status in (301,302,303,307,308):
   location=https(urllib.parse.urljoin(location,response.headers.get("Location","")))
   response.close();response=None;continue
  break
 need(response is not None and response.status==200,"artifact content did not return HTTP 200")
 size=0;digest=hashlib.sha256()
 fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
 try:
  with os.fdopen(fd,"wb",closefd=False) as f:
   while True:
    left(end);part=response.read(1<<20)
    if not part:break
    size+=len(part);need(size<=source["artifact_bytes"]<=LIMITS["archive_bytes"],"artifact exceeds its exact API size")
    digest.update(part);need(f.write(part)==len(part),"incomplete archive write")
   f.flush();os.fsync(fd)
  need(size==source["artifact_bytes"] and digest.hexdigest()==source["artifact_sha256"],"complete outer ZIP size/SHA differs")
  need(os.fstat(fd).st_nlink==1 and os.fstat(fd).st_size==size,"retained outer ZIP physical identity differs")
 finally:os.close(fd);response.close()
 left(end)
 return {"path":str(target),"bytes":size,"sha256":digest.hexdigest(),
         "elapsed_seconds":time.monotonic()-started,"redirect_authorization_sent":False}
def compressed_original(raw,deadline):
 need(len(raw)<=LIMITS["selected_file_bytes"],"explicit original report byte bound")
 compressor=zlib.compressobj(level=9,method=zlib.DEFLATED,wbits=15,memLevel=8,strategy=zlib.Z_FIXED)
 chunks=[];size=0
 for offset in range(0,len(raw),1<<20):
  left(deadline)
  block=compressor.compress(raw[offset:offset+(1<<20)])
  size+=len(block);need(size<=LIMITS["console_raw_bytes"],"fixed compressed report bound");chunks.append(block)
 block=compressor.flush();size+=len(block)
 need(size<=LIMITS["console_raw_bytes"],"fixed compressed report flush bound");chunks.append(block)
 packed=b"".join(chunks);left(deadline)
 decoder=zlib.decompressobj(wbits=15)
 restored=decoder.decompress(packed,len(raw)+1)
 need(decoder.eof and not decoder.unconsumed_tail and not decoder.unused_data and restored==raw,
      "complete standard zlib roundtrip differs")
 left(deadline)
 return packed

def read_archive(source,token,deadline,out,report,manifest,console):
 actual=api("/actions/artifacts/"+str(source["artifact"]["id"]),token,deadline,out/"ARTIFACT_API.json")
 need(actual==source["artifact"],"complete artifact API metadata changed from the frozen plan")
 run=api("/actions/runs/"+str(RUN),token,deadline,out/"SOURCE_RUN_API.json")
 need(run["id"]==RUN and run["head_sha"]==HEAD,"source run identity differs")
 job=api("/actions/jobs/"+str(source["source_job"]["id"]),token,deadline,out/"SOURCE_JOB_API.json")
 need(all(job.get(k)==v for k,v in source["source_job"].items()),"completed source job metadata differs")
 report["outer_archive"]=download(source,token,deadline,out/"ORIGINAL_ARTIFACT.zip")
 selected={}
 with zipfile.ZipFile(out/"ORIGINAL_ARTIFACT.zip","r") as archive:
  infos=archive.infolist()
  need(0<len(infos)<=LIMITS["members"] and len({x.filename for x in infos})==len(infos),"duplicate or unbounded ZIP membership")
  need(sum(x.file_size for x in infos)<=LIMITS["expanded_bytes"],"expanded read-only observation bound exceeded")
  expected=source["original_reports"]
  need(type(expected) is list and 0<len(expected)<=LIMITS["selected_files"],"explicit fixed report list required")
  need(all(type(row) is dict and set(row)=={"original_path","bytes","sha256","crc32"}
       and type(row["original_path"]) is str and row["original_path"].endswith(".json")
       and type(row["bytes"]) is int and 0<=row["bytes"]<=LIMITS["selected_file_bytes"]
       and type(row["sha256"]) is str and re.fullmatch("[a-f0-9]{64}",row["sha256"])
       and type(row["crc32"]) is int and 0<=row["crc32"]<=0xffffffff for row in expected),
       "complete fixed original pins required")
  expected={row["original_path"]:row for row in expected}
  need(len(expected)==len(source["original_reports"]),"duplicate fixed report path")
  members={info.filename:info for info in infos}
  need(set(expected)<=set(members) and sum(row["bytes"] for row in expected.values())<=LIMITS["selected_total_bytes"],
       "fixed original membership/total bound")
  for name,row in expected.items():
   info=members[name]
   need(not info.is_dir() and info.file_size==row["bytes"] and info.CRC==row["crc32"],
        "fixed original central-directory pin differs")
  chosen=set(expected)
  directory=out/"selected";directory.mkdir(mode=0o700)
  for index,info in enumerate(infos):
   left(deadline);name=info.filename
   need(name==info.orig_filename and bool(name) and "\\" not in name and "\0" not in name
        and not name.startswith("/") and all(p not in ("",".","..") for p in name.rstrip("/").split("/")),
        "unsafe or ambiguous original ZIP member name")
   need(not info.flag_bits&1 and 0<=info.file_size<=LIMITS["member_bytes"],"encrypted or oversized original ZIP member")
   size=0;digest=hashlib.sha256();crc=0;parts=[] if name in chosen else None
   with archive.open(info,"r") as stream:
    while True:
     left(deadline);block=stream.read(1<<20)
     if not block:break
     size+=len(block);need(size<=info.file_size,"ZIP member grew beyond declared size")
     digest.update(block);crc=zlib.crc32(block,crc)
     if parts is not None:parts.append(block)
   need(size==info.file_size and (crc&0xffffffff)==info.CRC,"complete member size or CRC32 mismatch")
   row={"original_path":name,"bytes":size,"sha256":digest.hexdigest(),"crc32":crc&0xffffffff,
        "zip_crc32":info.CRC,"compressed_bytes":info.compress_size,"compression":info.compress_type,
        "directory":info.is_dir(),"external_attr":info.external_attr,"create_system":info.create_system}
   manifest["members"].append(row)
   if parts is not None:
    raw=b"".join(parts);need(pin(raw)=={"bytes":size,"sha256":digest.hexdigest()},"selected complete original differs")
    need(pin(raw)=={k:expected[name][k] for k in ("bytes","sha256")} and row["crc32"]==expected[name]["crc32"],
         "complete pinned original differs")
    document(raw)
    path=directory/(str(index).zfill(6)+"-"+hashlib.sha256(name.encode()).hexdigest()+".bin")
    ref=save(path,raw);record={"original_path":name,"retained":ref,"priority":0}
    manifest["selected"].append(record);selected[name]=(raw,record)
  manifest["all_members_complete"]=True
 left(deadline)
 raw=wire(manifest);report["manifest"]=save(out/"MANIFEST.json",raw)
 need(len(raw)<=LIMITS["console_raw_bytes"]//2,"complete manifest exceeds the declared console budget")
 emit("MANIFEST.json",raw,{"artifact":source["artifact"]["id"]},console)
 for name,(raw,record) in sorted(selected.items()):
  left(deadline)
  packed=compressed_original(raw,deadline)
  compressed_ref=save(out/"selected"/(hashlib.sha256(name.encode()).hexdigest()+".zlib"),packed)
  metadata={"artifact":source["artifact"]["id"],"original_path":name,
            "encoding":"zlib-rfc1950-fixed-huffman","original":pin(raw)}
  need(console["bytes"]+len(packed)<=LIMITS["console_raw_bytes"]-(512<<10)
       and console["records"]<LIMITS["console_records"]-1
       and console_fits("ORIGINAL_ZLIB_FIXED",packed,metadata,console),
       "complete fixed report transport exceeds console bound")
  emit("ORIGINAL_ZLIB_FIXED",packed,metadata,console)
  report["compressed_originals"].append({"original_path":name,"original":pin(raw),
   "compressed":compressed_ref,"encoding":metadata["encoding"],"roundtrip_bytes_equal":True})
 need(len(report["compressed_originals"])==len(source["original_reports"]),"fixed report transport incomplete")
 report["status"]="PASS_COMPLETE_ORIGINAL_ARCHIVE_READBACK"

def read_cancellations(plan,token,deadline,out,report,console):
 report["cancellations"]=[]
 need([j["id"] for j in plan["cancellation_jobs"]]==[163822830933],"exact original ARM retained consumer job required")
 for expected in plan["cancellation_jobs"]:
  directory=out/str(expected["id"]);directory.mkdir(mode=0o700)
  job=api("/actions/jobs/"+str(expected["id"]),token,deadline,directory/"JOB.json")
  need(all(job.get(k)==v for k,v in expected.items()) and job["run_id"]==RUN
       and job["head_sha"]==HEAD and job["status"]=="completed" and job["conclusion"]=="cancelled"
       and job["runner_id"]==0 and job["steps"]==[]
       and job["labels"]==["macos-15"],"actual original unassigned ARM cancellation identity differs")
  pattern=r"https://api\.github\.com/repos/TrillionniumFoundation/hepta-runtime/check-runs/([1-9][0-9]*)"
  match=re.fullmatch(pattern,job["check_run_url"]);need(match is not None,"same-repository check-run URL required")
  endpoint="/check-runs/"+match.group(1)
  check=api(endpoint,token,deadline,directory/"CHECK_RUN.json")
  need(check["id"]==int(match.group(1)) and check["head_sha"]==HEAD and check["status"]=="completed",
       "actual check run does not bind the selected original job")
  count=check["output"]["annotations_count"]
  need(type(count) is int and 0<=count<=2000,"bounded complete annotations count required")
  annotations=[]
  for page in range(1,22):
   values=api(endpoint+"/annotations?per_page=100&page="+str(page),token,deadline,
              directory/("ANNOTATIONS_PAGE_"+str(page)+".json"))
   need(type(values) is list and len(values)<=100,"bounded original annotations page required")
   annotations.extend(values);need(len(annotations)<=2000,"complete annotation bound exceeded")
   if len(values)<100:break
  else:raise RuntimeError("annotation pagination did not terminate")
  need(len(annotations)==count,"complete actual check annotations count differs")
  annotation_raw=wire(annotations);annotation_ref=save(directory/"ANNOTATIONS_COMPLETE.json",annotation_raw)
  refs={}
  for path in sorted(directory.iterdir()):
   need(path.is_file() and not path.is_symlink(),"ordinary cancellation evidence required")
   raw=path.read_bytes();refs[path.name]={"path":str(path),**pin(raw)}
   emit("CANCELLATION_ORIGINAL",raw,{"job":expected["id"],"original_path":path.name},console)
  report["cancellations"].append({"job":expected["id"],"check_run":check["id"],
   "runner_id":job["runner_id"],"steps":len(job["steps"]),"check_conclusion":check["conclusion"],
   "annotations":annotation_ref,"files":refs,"qualification_inherited":False})
 report["status"]="PASS_COMPLETE_CANCELLATION_READBACK"


def main():
 parser=argparse.ArgumentParser()
 parser.add_argument("--plan",type=Path,required=True)
 parser.add_argument("--key",choices=("common","complete","arm_cancellation"),required=True)
 parser.add_argument("--output",type=Path,required=True)
 args=parser.parse_args()
 os.umask(0o077);started=time.monotonic();deadline=started+LIMITS["whole_seconds"]
 processing=deadline-LIMITS["finalization_reserve_seconds"]
 plan_raw=args.plan.read_bytes();source_raw=Path(__file__).read_bytes();plan=document(plan_raw)
 need(set(plan)=={"schema","ready","repository","run","source_head","limits","sources","cancellation_jobs"}
      and plan["schema"]=="hepta.audit.runtime-r791-pinned-report-transport-input.v1"
      and plan["ready"] is True and plan["repository"]==REPO and plan["run"]==RUN
      and plan["source_head"]==HEAD and plan["limits"]==LIMITS
      and set(plan["sources"])=={"common","complete"},"complete fixed observation plan differs")
 need(os.environ.get("GITHUB_REPOSITORY")==REPO,"same-repository read-only token authorization required")
 need(args.output.is_absolute() and args.output.parent.resolve(strict=True)==args.output.parent
      and not args.output.exists() and not args.output.is_symlink(),"new independent observation directory required")
 out=args.output;out.mkdir(mode=0o700)
 selected=plan["sources"].get(args.key)
 report={"schema":SCHEMA,"status":"FAIL","key":args.key,"selected":selected,"limits":LIMITS,
         "error":None,"closure":[],"started_monotonic":started,"reader":pin(source_raw),"plan":pin(plan_raw),
         "python":sys.version,"console_originals":[],"omitted_console_originals":[],"compressed_originals":[],
         "nested_archives_opened":False,**SCOPE}
 manifest={"schema":SCHEMA+".members","artifact":None if selected is None else selected["artifact"]["id"],
           "members":[],"all_members_complete":False,"selected":[],"unselected":[]}
 console={"bytes":0,"wire_bytes":0,"records":0};token=os.environ.pop("GH_TOKEN",None)
 try:
  save(out/"PLAN.json",plan_raw);save(out/"READER.py",source_raw)
  need(type(token) is str and bool(token),"read-only Actions token missing")
  need(zlib.decompress(base64.b64decode("eAFzHAVAAAAu2UKH"))==b"A"*262,
       "fixed reference overlap fixture differs from standard zlib")
  if args.key=="arm_cancellation":read_cancellations(plan,token,processing,out,report,console)
  else:read_archive(selected,token,processing,out,report,manifest,console)
 except BaseException as error:
  report["error"]={"type":type(error).__name__,"message":str(error)[:500]}
 finally:
  token=None;os.environ.pop("GH_TOKEN",None)
  if not (out/"MANIFEST.json").exists():report["manifest"]=save(out/"MANIFEST.json",wire(manifest))
  try:
   need(args.plan.read_bytes()==plan_raw and Path(__file__).read_bytes()==source_raw,"frozen reader/plan changed")
  except BaseException as error:report["closure"].append(str(error))
  report["elapsed_seconds"]=time.monotonic()-started;report["console_raw_bytes"]=console["bytes"];report["console_wire_bytes"]=console["wire_bytes"];report["console_records"]=console["records"]
  if report["closure"] or report["elapsed_seconds"]>=LIMITS["whole_seconds"]:report["status"]="FAIL"
  raw=wire(report);ref=save(out/"REPORT.json",raw)
  if console_fits("REPORT.json",raw,{"key":args.key},console):
   emit("REPORT.json",raw,{"key":args.key},console)
  terminal={"schema":SCHEMA+".terminal","status":report["status"],"report":ref,
            "elapsed_seconds":time.monotonic()-started,**SCOPE}
  if terminal["elapsed_seconds"]>=LIMITS["whole_seconds"]:terminal["status"]="FAIL"
  save(out/"TERMINAL.json",wire(terminal))
  print("HIA_R791_READBACK_TERMINAL "+wire(terminal).decode(),end="",flush=True)
 return 0 if terminal["status"] in ("PASS_COMPLETE_ORIGINAL_ARCHIVE_READBACK","PASS_COMPLETE_CANCELLATION_READBACK") and time.monotonic()<deadline else 1
if __name__=="__main__":raise SystemExit(main())
