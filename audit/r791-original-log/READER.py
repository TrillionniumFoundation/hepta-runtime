#!/usr/bin/env python3
"""Losslessly transport one completed read-only job log through a fixed zlib profile."""
from __future__ import annotations
import argparse,base64,hashlib,json,os,re,sys,time,urllib.error,urllib.parse,urllib.request,zipfile,zlib
from pathlib import Path,PurePosixPath
SCHEMA="hepta.audit.runtime-r791-complete-job-log-transport.v1"
REPO="TrillionniumFoundation/hepta-runtime"
HEAD="ffc10ec96719f254c9dd80be118dffaae87c0fb4"
RUN=52922700102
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
def download_log(job,token,deadline,target):
 end=min(deadline,time.monotonic()+LIMITS["download_seconds"])
 response=request("https://api.github.com/repos/"+REPO+"/actions/jobs/"+str(job)+"/logs",
  {"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json",
   "X-GitHub-Api-Version":"2022-11-28","User-Agent":"hepta-readonly-original-evidence"},end)
 try:
  need(response.status in (301,302,303,307,308),"job log API did not return a redirect")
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
 need(response is not None and response.status==200,"job log content did not return HTTP 200")
 size=0;digest=hashlib.sha256();parts=[]
 try:
  while True:
   left(end);part=response.read(1<<20)
   if not part:break
   size+=len(part);need(size<=64<<20,"complete original job log exceeds 64 MiB")
   digest.update(part);parts.append(part)
 finally:response.close()
 raw=b"".join(parts);raw.decode("utf-8")
 need(size==len(raw) and digest.hexdigest()==hashlib.sha256(raw).hexdigest(),"complete job log relation")
 ref=save(target,raw);left(end)
 return raw,ref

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

def main():
 parser=argparse.ArgumentParser()
 parser.add_argument("--plan",type=Path,required=True)
 parser.add_argument("--output",type=Path,required=True)
 args=parser.parse_args()
 os.umask(0o077);started=time.monotonic();deadline=started+240;processing=deadline-5
 plan_raw=args.plan.read_bytes();source_raw=Path(__file__).read_bytes();plan=document(plan_raw)
 need(set(plan)=={"schema","ready","repository","run","head","job","source_reader","source_plan","product_source"}
      and plan["schema"]==SCHEMA+".input" and plan["ready"] is True and plan["repository"]==REPO
      and plan["run"]==RUN and plan["head"]==HEAD and plan["job"]["id"]==163846378323,
      "complete fixed original read-only job identity required")
 need(os.environ.get("GITHUB_REPOSITORY")==REPO,"same-repository read-only token required")
 need(args.output.is_absolute() and args.output.parent.resolve(strict=True)==args.output.parent
      and not args.output.exists() and not args.output.is_symlink(),"new independent output required")
 out=args.output;out.mkdir(mode=0o700);console={"bytes":0,"wire_bytes":0,"records":0}
 report={"schema":SCHEMA,"status":"FAIL","error":None,"closure":[],"reader":pin(source_raw),
         "plan":pin(plan_raw),"source":plan,"elapsed_seconds":None,**SCOPE}
 token=os.environ.pop("GH_TOKEN",None)
 try:
  save(out/"PLAN.json",plan_raw);save(out/"READER.py",source_raw)
  need(type(token) is str and bool(token),"read-only token missing")
  job=api("/actions/jobs/"+str(plan["job"]["id"]),token,processing,out/"SOURCE_JOB_API.json")
  need(all(job.get(k)==v for k,v in plan["job"].items()) and job["run_id"]==RUN
       and job["head_sha"]==HEAD and job["status"]=="completed" and job["conclusion"]=="success",
       "complete original read-only job identity differs")
  raw,ref=download_log(job["id"],token,processing,out/"COMPLETE_ORIGINAL_JOB.log")
  report["original_job_log"]=ref
  need(b"HIA_R791_READBACK_TERMINAL " in raw and b"HIA_R791_ORIGINAL_BEGIN " in raw,
       "original reader transcript is incomplete")
  packed=compressed_original(raw,processing)
  packed_ref=save(out/"COMPLETE_ORIGINAL_JOB.log.zlib",packed)
  emit("JOB_LOG_ZLIB_FIXED",packed,{"job":job["id"],"original":pin(raw),
       "encoding":"zlib-rfc1950-fixed-huffman"},console)
  report["compressed_job_log"]=packed_ref
  report["roundtrip_bytes_equal"]=True
  need((out/"COMPLETE_ORIGINAL_JOB.log").read_bytes()==raw,"complete original log changed")
  report["status"]="PASS_COMPLETE_JOB_LOG_TRANSPORT"
 except BaseException as error:
  report["error"]={"type":type(error).__name__,"message":str(error)[:500]}
 finally:
  token=None;os.environ.pop("GH_TOKEN",None)
  try:
   need(args.plan.read_bytes()==plan_raw and Path(__file__).read_bytes()==source_raw,"frozen reader/plan changed")
  except BaseException as error:report["closure"].append(str(error))
  report["elapsed_seconds"]=time.monotonic()-started
  report["console_raw_bytes"]=console["bytes"];report["console_wire_bytes"]=console["wire_bytes"]
  if report["closure"] or report["elapsed_seconds"]>=240:report["status"]="FAIL"
  raw=wire(report);ref=save(out/"REPORT.json",raw)
  emit("REPORT.json",raw,{"job":plan["job"]["id"]},console)
  terminal={"schema":SCHEMA+".terminal","status":report["status"],"report":ref,
            "elapsed_seconds":time.monotonic()-started,**SCOPE}
  if terminal["elapsed_seconds"]>=240:terminal["status"]="FAIL"
  save(out/"TERMINAL.json",wire(terminal))
  print("HIA_R791_READBACK_TERMINAL "+wire(terminal).decode(),end="",flush=True)
 return 0 if terminal["status"]=="PASS_COMPLETE_JOB_LOG_TRANSPORT" and time.monotonic()<deadline else 1
if __name__=="__main__":raise SystemExit(main())
