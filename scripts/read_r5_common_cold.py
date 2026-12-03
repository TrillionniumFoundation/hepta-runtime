"""Read every byte/member of one fixed failed common cold artifact; execute no product."""
import base64,hashlib,json,os,pathlib,re,signal,stat,time,urllib.error,urllib.parse,urllib.request,zipfile,zlib
REPO="TrillionniumFoundation/hepta-runtime"
SOURCE="24ddfd69abe1e7376a5790c1946f90f78ff4e549"
RUN=47146611255
JOB=144396242921
ARTIFACT=15746757915
ARTIFACT_BYTES=407549803
ARTIFACT_SHA256="98f475b683e645d508fa958098895e23a0aa954f0fc8e7d41d6cc8c5ebd74423"
ARTIFACT_NAME="hia-common-native-24ddfd69abe1e7376a5790c1946f90f78ff4e549-1"
BUDGET=300
START=time.monotonic()
OUT=pathlib.Path(os.environ["RUNNER_TEMP"])/"r5-common-cold-readback"
OUT.mkdir(mode=0o700)
REPORT={"schema":"hia.fixed-original-common-cold-whole-readback.v1","passed":False,"original_run":RUN,"original_job":JOB,"source_commit":SOURCE,"budget_seconds":BUDGET,"original_result_retained":"failure","product_executed":False,"artifact":{"id":ARTIFACT,"bytes":ARTIFACT_BYTES,"sha256":ARTIFACT_SHA256},"members":[],"selected":[],"omitted_selected":[]}
def need(test,message):
    if not test:raise ValueError(message)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def dump(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True)+"\n").encode()
    (OUT/path).write_bytes(raw)
    return pin(raw)
def expired(signum,frame):raise TimeoutError("fixed independent readback budget exhausted")
signal.signal(signal.SIGALRM,expired)
signal.setitimer(signal.ITIMER_REAL,BUDGET)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):return None
def api(path,redirect=False):
    token=os.environ["GITHUB_TOKEN"]
    if not token or "\r" in token or "\n" in token:raise ValueError("invalid credential")
    request=urllib.request.Request("https://api.github.com/repos/"+REPO+"/"+path,headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28","User-Agent":"hepta-fixed-source-failure-readback"})
    try:
        with urllib.request.build_opener(NoRedirect).open(request,timeout=20) as response:
            if redirect or response.status!=200:raise ValueError("unexpected API response")
            raw=response.read(1048577)
            if len(raw)>1048576:raise ValueError("metadata cap exceeded")
            return json.loads(raw)
    except urllib.error.HTTPError as error:
        if redirect and error.code in (301,302,303,307,308):
            url=error.headers["Location"];p=urllib.parse.urlsplit(url);host=p.hostname or ""
            if not(p.scheme=="https" and p.username is None and p.password is None and p.port in (None,443) and not p.fragment):raise ValueError("invalid signed URL")
            if not(host.endswith((".blob.core.windows.net",".githubusercontent.com",".s3.amazonaws.com")) or host=="objects.githubusercontent.com"):raise ValueError("unexpected official storage")
            return url
        raise RuntimeError("GitHub API status "+str(error.code)) from None

def safe_name(name):
    need(isinstance(name,str) and name and "\x00" not in name and "\\" not in name,"unsafe ZIP name")
    need(not name.startswith("/") and all(p not in ("",".","..") for p in name.rstrip("/").split("/")),"unsafe ZIP path")
    need(len(name)<=4096,"ZIP path cap")
    return name
def selected(name):
    lower=name.lower();base=lower.rsplit("/",1)[-1]
    return (("cold" in lower and (base.endswith(".json") or base.endswith((".stdout",".stderr")) or base in ("stdout","stderr","report","result"))) or base in ("stage-summary.json","summary.json","final-cold.json","cold.stdout","cold.stderr"))
def identity(st):return [st.st_dev,st.st_ino,st.st_mode,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns]
def emit(path,raw):
    encoded=base64.b64encode(raw).decode("ascii")
    meta={"path":path,**pin(raw),"base64_bytes":len(encoded)}
    for offset in range(0,len(encoded),24000):
        print("COMMON_COLD_FILE "+json.dumps({**meta,"base64_offset":offset,"data_base64":encoded[offset:offset+24000]},sort_keys=True),flush=True)
    if not encoded:print("COMMON_COLD_FILE "+json.dumps({**meta,"base64_offset":0,"data_base64":""},sort_keys=True),flush=True)
def main():
    run=api("actions/runs/"+str(RUN));job=api("actions/jobs/"+str(JOB));artifact=api("actions/artifacts/"+str(ARTIFACT))
    need(run["id"]==RUN and run["head_sha"]==SOURCE and run["status"]=="completed" and run["conclusion"]=="failure","fixed original run mismatch")
    need(job["id"]==JOB and job["run_id"]==RUN and job["conclusion"]=="failure","fixed original job mismatch")
    need(artifact["id"]==ARTIFACT and artifact["size_in_bytes"]==ARTIFACT_BYTES and artifact["name"]==ARTIFACT_NAME and artifact["expired"] is False,"fixed artifact metadata mismatch")
    need(artifact.get("digest")=="sha256:"+ARTIFACT_SHA256,"fixed official artifact digest mismatch")
    need(artifact["workflow_run"]["id"]==RUN and artifact["workflow_run"]["head_sha"]==SOURCE,"artifact source/run mismatch")
    REPORT["original_metadata"]={name:dump(name+".json",data) for name,data in (("original-run",run),("original-job",job),("original-artifact",artifact))}
    REPORT["original_steps"]=[{"number":s["number"],"name":s["name"],"status":s["status"],"conclusion":s["conclusion"],"started_at":s.get("started_at"),"completed_at":s.get("completed_at")} for s in job["steps"]]
    url=api("actions/artifacts/"+str(ARTIFACT)+"/zip",True)
    download=pathlib.Path(os.environ["RUNNER_TEMP"])/"r5-common-cold-original.zip"
    digest=hashlib.sha256();received=0
    with urllib.request.build_opener(NoRedirect).open(urllib.request.Request(url,headers={"User-Agent":"hepta-fixed-source-failure-readback"}),timeout=30) as response,download.open("xb") as target:
        need(response.status==200,"official storage status")
        content_length=response.headers.get("Content-Length")
        if content_length is not None:need(int(content_length)==ARTIFACT_BYTES,"official storage length mismatch")
        while True:
            chunk=response.read(1024*1024)
            if not chunk:break
            received+=len(chunk);need(received<=ARTIFACT_BYTES,"artifact transport exceeds exact bound")
            target.write(chunk);digest.update(chunk)
        target.flush()
    need(received==ARTIFACT_BYTES and digest.hexdigest()==ARTIFACT_SHA256,"whole original artifact bytes mismatch")
    REPORT["whole_zip_verified"]=True
    count=0;logical=0;selected_bytes=0;packeted_bytes=0;seen=set()
    with download.open("rb") as source:
        before=identity(os.fstat(source.fileno()))
        need(stat.S_ISREG(before[2]) and before[3]==1 and before[4]==ARTIFACT_BYTES,"download file identity")
        with zipfile.ZipFile(source) as archive:
            entries=archive.infolist();need(0<len(entries)<=250000,"member count cap")
            for member in entries:
                name=safe_name(member.filename);need(name not in seen,"duplicate ZIP member");seen.add(name)
                mode=member.external_attr>>16
                need(not stat.S_ISLNK(mode),"unexpected ZIP link")
                need(0<=member.file_size<=1024**3,"individual logical cap")
                logical+=member.file_size;need(logical<=16*1024**3,"total logical cap")
                capture=selected(name) and not member.is_dir()
                keep=capture and member.file_size<=16*1024**2 and selected_bytes+member.file_size<=64*1024**2
                if capture and not keep:REPORT["omitted_selected"].append({"path":name,"bytes":member.file_size,"reason":"explicit selected evidence retention cap; all member bytes still verified"})
                sha=hashlib.sha256();crc=0;n=0;parts=[] if keep else None
                with archive.open(member,"r") as handle:
                    while True:
                        chunk=handle.read(1024*1024)
                        if not chunk:break
                        n+=len(chunk);need(n<=member.file_size,"expanded member size mismatch")
                        sha.update(chunk);crc=zlib.crc32(chunk,crc)
                        if keep:parts.append(chunk)
                need(n==member.file_size and crc==member.CRC,"whole member size/CRC mismatch")
                entry={"path":name,"bytes":n,"sha256":sha.hexdigest(),"crc32":format(crc,"08x"),"compressed_bytes":member.compress_size,"mode":mode,"directory":member.is_dir()}
                REPORT["members"].append(entry);count+=1
                if keep:
                    raw=b"".join(parts);selected_bytes+=len(raw)
                    target=OUT/"selected"/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
                    packeted=len(raw)<=512*1024 and packeted_bytes+len(raw)<=2*1024**2
                    REPORT["selected"].append({**entry,"packet_emitted":packeted})
                    if packeted:emit(name,raw);packeted_bytes+=len(raw)
        need(identity(os.fstat(source.fileno()))==before and identity(download.stat())==before,"held artifact changed during full read")
    REPORT.update({"passed":True,"member_count":count,"logical_bytes":logical,"selected_bytes":selected_bytes,"packeted_bytes":packeted_bytes,"all_members_fully_decoded":True,"nested_archives_decoded":False,"diagnostic_receipts_omitted":bool(REPORT["omitted_selected"]),"claim":"Independent transport and complete ZIP-member readback only; original cold remains failed until exact original receipts establish its cause."})
try:
    main()
except BaseException as error:
    REPORT["error"]={"type":type(error).__name__,"detail":re.sub(r"https?://[^\s]+","<redacted-url>",str(error))[:1200]}
finally:
    report_pin=None
    completed_within_budget=False
    try:
        REPORT["elapsed_seconds"]=time.monotonic()-START
        REPORT["qualification_requires_successful_reader_job_and_no_terminal_hold"]=True
        if REPORT["passed"]:need(time.monotonic()-START<BUDGET,"same absolute deadline before final evidence write")
        report_pin=dump("readback-report.json",REPORT)
        print("COMMON_COLD_RESULT "+json.dumps({"pin":report_pin,"passed":REPORT["passed"],"elapsed_seconds":REPORT["elapsed_seconds"],"member_count":REPORT.get("member_count"),"logical_bytes":REPORT.get("logical_bytes"),"selected":REPORT["selected"],"omitted_selected":REPORT["omitted_selected"],"error":REPORT.get("error"),"source":SOURCE,"original_result_retained":"failure"},sort_keys=True),flush=True)
        if REPORT["passed"]:need(time.monotonic()-START<BUDGET,"same absolute deadline after final evidence flush")
        completed_within_budget=REPORT["passed"]
    except BaseException as error:
        completed_within_budget=False
        signal.setitimer(signal.ITIMER_REAL,0)
        hold={"schema":"hia.fixed-original-common-cold-whole-readback.terminal-hold.v1","passed":False,"first_report_retained_unchanged":report_pin,"elapsed_seconds":time.monotonic()-START,"budget_seconds":BUDGET,"error":{"type":type(error).__name__,"detail":re.sub(r"https?://[^\s]+","<redacted-url>",str(error))[:1200]},"product_executed":False,"original_result_retained":"failure"}
        dump("readback-terminal-hold.json",hold)
        print("COMMON_COLD_TERMINAL_HOLD "+json.dumps(hold,sort_keys=True),flush=True)
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
raise SystemExit(0 if completed_within_budget else 1)
