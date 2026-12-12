"""Transport one fixed small original Actions ZIP without opening any archive member."""
from __future__ import annotations
import time
START=time.monotonic()
DEADLINE=START+60.0
import base64,hashlib,json,os,re,stat,sys,traceback,urllib.error,urllib.parse,urllib.request
from pathlib import Path
REPOSITORY=None
API="https://api.github.com"
OUT=None
HTTP=[]
RESULT={"schema":"hepta.audit.small-original-zip-result.v1","status":"INCOMPLETE",
  "scope":"READ_ONLY_COMPRESSED_ORIGINAL_ZIP_TRANSPORT","archive_decompressed":False,
  "archive_members_opened":0,"new_tests":0,"new_native":0,"new_cold":0,"new_solver":0,
  "new_producer":0,"original_qualification_status_recomputed":False}
os.umask(0o077)
def require(ok,message):
    if not ok:raise ValueError(message)
def sha(data):return hashlib.sha256(data).hexdigest()
def blob(data):return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
def wire(value):return (json.dumps(value,indent=2,sort_keys=True,ensure_ascii=False,allow_nan=False)+"\n").encode()
def remaining(seconds=10.0):
    left=min(seconds,DEADLINE-time.monotonic())
    require(left>0,"original-byte transport60-second cooperative deadline exhausted")
    return left
def create(path,data):
    path=Path(path);path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with path.open("xb") as stream:stream.write(data)
def regular(path,limit):
    path=Path(path);s=path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.geteuid()
      and not s.st_mode&0o022 and s.st_size<=limit,"owned bounded ordinary reader input required")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),"rb") as stream:
        a=os.fstat(stream.fileno());raw=stream.read(limit+1);b=os.fstat(stream.fileno())
    f=path.lstat()
    identity=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_uid,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    require(identity(s)==identity(a)==identity(b)==identity(f) and len(raw)==s.st_size,
      "reader input changed")
    return raw
def emit(label,value):
    print(label+" "+json.dumps(value,sort_keys=True,separators=(",",":")),flush=True)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):return None
OPENER=urllib.request.build_opener(NoRedirect())
def api_get(path,label,token):
    require(path.startswith("/repos/"+REPOSITORY+"/") and "?" not in path
      and "#" not in path and ".." not in path,"fixed repository API path required")
    url=API+path;record={"operation":"GET","api_path":path,"retry_count":0}
    HTTP.append(record);chunks=[];total=0
    request=urllib.request.Request(url,headers={"Accept":"application/vnd.github+json",
      "Authorization":"Bearer "+token,"User-Agent":"Hepta-original-artifact-readback/1",
      "X-GitHub-Api-Version":"2022-11-28"})
    try:
        with OPENER.open(request,timeout=remaining()) as response:
            record["http_status"]=response.status
            require(response.status==200 and response.geturl()==url,"exact API response required")
            while True:
                remaining();part=response.read(min(65536,1048577-total))
                if not part:break
                chunks.append(part);total+=len(part)
                require(total<=1048576,"original API body exceeds1MiB")
        raw=b"".join(chunks);create(OUT/"api"/(label+".json"),raw)
        record.update(bytes=len(raw),sha256=sha(raw),complete=True)
        return json.loads(raw)
    except BaseException as error:
        raw=b"".join(chunks);create(OUT/"api"/(label+".partial"),raw)
        record.update(bytes=len(raw),sha256=sha(raw),complete=False,
          error_type=type(error).__name__,error=str(error))
        raise
def download(config,token):
    artifact_id=config["artifact_id"]
    path="/repos/"+REPOSITORY+"/actions/artifacts/"+str(artifact_id)+"/zip"
    url=API+path
    request=urllib.request.Request(url,headers={"Accept":"application/vnd.github+json",
      "Authorization":"Bearer "+token,"User-Agent":"Hepta-original-artifact-readback/1",
      "X-GitHub-Api-Version":"2022-11-28"})
    record={"operation":"GET","api_path":path,"retry_count":0}
    HTTP.append(record)
    try:
        with OPENER.open(request,timeout=remaining()) as response:
            raise ValueError("expected the original artifact API302 response")
    except urllib.error.HTTPError as response:
        require(response.code==302,"original artifact API did not return302")
        location=response.headers.get("Location");require(type(location) is str,"missing artifact redirect")
        parsed=urllib.parse.urlsplit(location)
        require(parsed.scheme=="https" and parsed.hostname and parsed.port in (None,443)
          and not parsed.username and not parsed.password and not parsed.fragment,
          "ordinary authenticated-API-issued HTTPS artifact location required")
        require(any(parsed.hostname.endswith(suffix) and parsed.hostname!=suffix[1:]
          for suffix in (".blob.core.windows.net",".amazonaws.com")),
          "unexpected artifact storage host; do not broaden or follow another redirect")
        record.update(http_status=302,storage_host=parsed.hostname,
          signed_location_retained=False,authorization_forwarded=False)
    # The signed storage request deliberately has no Authorization header.
    target=OUT/"original-artifact.zip.partial"
    h=hashlib.sha256();total=0
    storage=urllib.request.Request(location,headers={"User-Agent":"Hepta-original-artifact-readback/1"})
    with target.open("xb") as stream:
        with OPENER.open(storage,timeout=remaining()) as response:
            require(response.status==200 and response.geturl()==location,"one fixed storage response required")
            length=response.headers.get("Content-Length")
            require(length is None or int(length)==config["zip_bytes"],"original ZIP HTTP length differs")
            while True:
                remaining();data=response.read(min(1048576,config["zip_bytes"]+1-total))
                if not data:break
                total+=len(data)
                require(total<=config["zip_bytes"],"original ZIP byte bound exceeded")
                h.update(data);stream.write(data)
    require(total==config["zip_bytes"] and h.hexdigest()==config["zip_sha256"],
      "complete original artifact ZIP size/digest differs")
    final=OUT/"original-artifact.zip";require(not final.exists(),"reader archive destination already exists")
    target.rename(final)
    record.update(downloaded_bytes=total,downloaded_sha256=h.hexdigest(),complete=True)
    return final
def main():
    global OUT,REPOSITORY
    require(len(sys.argv)==3,"fixed input path and exact reviewed SHA required")
    input_raw=regular(sys.argv[1],65536)
    require(sha(input_raw)==sys.argv[2],"reviewed carrier input differs")
    config=json.loads(input_raw)
    require(config["schema"]=="hepta.audit.small-original-zip-input.v1"
      and config["binding_finalized"] is True,"fixed material identity must be finalized")
    REPOSITORY=config["repository"]
    require(REPOSITORY in ("TrillionniumFoundation/Hepta","TrillionniumFoundation/hepta-runtime")
      and os.environ.get("GITHUB_ACTIONS")=="true"
      and os.environ.get("GITHUB_REPOSITORY")==REPOSITORY
      and os.environ.get("GITHUB_EVENT_NAME")=="push"
      and os.environ.get("GITHUB_REF")==config["controller_ref"],
      "same-repository token and exact separate carrier branch required")
    require(config["controller_ref"] in ("refs/heads/audit/small-original-zip-a6095",
      "refs/heads/audit/small-original-zip-keyword-a6095"),
      "fixed independently reviewed carrier ref required")
    require(sys.version_info[:3]==(3,14,10),"official parser runtime3.14.10 required")
    require(not any(k.startswith("HEPTA_HIA_") and k.endswith("_MANIFEST") for k in os.environ),
      "no native selection is used or silently cleared")
    for key in ("run_id","run_attempt","job_id","artifact_id","zip_bytes"):
        require(type(config[key]) is int and config[key]>0,"exact positive original identity required")
    require(config["zip_bytes"]<=5242880 and re.fullmatch("[0-9a-f]{64}",config["zip_sha256"]),
      "one fixed complete original ZIP of at most5MiB required")
    require(re.fullmatch("[0-9a-f]{40}",config["head_sha"])
      and re.fullmatch("[0-9a-f]{40}",config["head_tree"]),"exact original controller commit/tree required")
    require(config["expected_run_conclusion"] in ("success","failure")
      and config["expected_job_conclusion"] in ("success","failure"),"preserve original completed outcome")
    steps=config["required_steps"]
    require(type(steps) is list and 2<=len(steps)<=8
      and len({r["name"] for r in steps})==len(steps)
      and all(type(r["name"]) is str and 0<len(r["name"])<=256
        and r["conclusion"] in ("success","failure") for r in steps),
      "fixed original step outcomes required")
    require({"name":config["upload_step"],"conclusion":"success"} in steps,
      "original artifact upload must be independently required to have succeeded")
    run=os.environ["GITHUB_RUN_ID"];attempt=os.environ["GITHUB_RUN_ATTEMPT"]
    require(run.isdecimal() and attempt.isdecimal(),"actual carrier run identity required")
    root=Path(os.environ["RUNNER_TEMP"])
    require(root.is_absolute() and root.resolve()==root,"ordinary private carrier temp required")
    OUT=root/("hepta-small-original-zip-"+run+"-"+attempt)
    require(not OUT.exists(),"new carrier output required");OUT.mkdir(mode=0o700)
    create(OUT/"input-original.json",input_raw)
    method_raw=regular(__file__,1048576)
    require(sha(method_raw)==config["method_sha256"],"frozen carrier method differs")
    create(OUT/"method-original.py",method_raw)
    token=os.environ.get("GH_READ_TOKEN")
    require(type(token) is str and token,"ordinary same-repository read token required")
    prefix="/repos/"+REPOSITORY
    original_run=api_get(prefix+"/actions/runs/"+str(config["run_id"])+"/attempts/"+
      str(config["run_attempt"]),"original-run-attempt",token)
    original_job=api_get(prefix+"/actions/jobs/"+str(config["job_id"]),"original-job",token)
    artifact=api_get(prefix+"/actions/artifacts/"+str(config["artifact_id"]),"original-artifact",token)
    commit=api_get(prefix+"/git/commits/"+config["head_sha"],"original-controller-commit",token)
    require(original_run["id"]==config["run_id"] and original_run["run_attempt"]==config["run_attempt"]
      and original_run["head_sha"]==config["head_sha"]
      and original_run["repository"]["full_name"]==REPOSITORY
      and original_run["status"]=="completed"
      and original_run["conclusion"]==config["expected_run_conclusion"],
      "original completed run identity/outcome differs")
    require(original_job["id"]==config["job_id"] and original_job["run_id"]==config["run_id"]
      and original_job["run_attempt"]==config["run_attempt"]
      and original_job["head_sha"]==config["head_sha"]
      and original_job["status"]=="completed"
      and original_job["conclusion"]==config["expected_job_conclusion"],
      "original completed job identity/outcome differs")
    actual_steps=[]
    for expected in steps:
        matches=[row for row in original_job["steps"] if row["name"]==expected["name"]]
        require(len(matches)==1 and matches[0]["status"]=="completed"
          and matches[0]["conclusion"]==expected["conclusion"],
          "original step outcome differs; do not upgrade failure")
        actual_steps.append(matches[0])
    require(artifact["id"]==config["artifact_id"] and artifact["name"]==config["artifact_name"]
      and artifact["size_in_bytes"]==config["zip_bytes"] and artifact["expired"] is False
      and artifact["workflow_run"]["id"]==config["run_id"]
      and artifact["workflow_run"]["head_sha"]==config["head_sha"]
      and artifact.get("digest")=="sha256:"+config["zip_sha256"],"exact original artifact API differs")
    require(commit["sha"]==config["head_sha"] and commit["tree"]["sha"]==config["head_tree"],
      "original controller commit/tree differs")
    RESULT.update(repository=REPOSITORY,original_run_id=config["run_id"],
      original_run_attempt=config["run_attempt"],original_job_id=config["job_id"],
      original_run_conclusion=original_run["conclusion"],original_job_conclusion=original_job["conclusion"],
      original_steps=actual_steps,original_head_sha=config["head_sha"],original_head_tree=config["head_tree"],
      original_artifact_id=config["artifact_id"],original_artifact_name=config["artifact_name"],
      original_zip_bytes=config["zip_bytes"],original_zip_sha256=config["zip_sha256"],
      carrier_run_id=run,carrier_run_attempt=attempt,carrier_commit=os.environ["GITHUB_SHA"],
      input_sha256=sha(input_raw),method_sha256=sha(method_raw))
    archive=download(config,token)
    raw=regular(archive,5242880)
    require(len(raw)==config["zip_bytes"] and sha(raw)==config["zip_sha256"],
      "complete original compressed ZIP changed before framing")
    header={"kind":"original-artifact-zip","reader_path":"original-artifact.zip",
      "bytes":len(raw),"sha256":sha(raw),"git_blob":blob(raw)}
    remaining();emit("HIA_ORIGINAL_BYTES_BEGIN",header)
    chunks=0
    for offset in range(0,len(raw),3072):
        remaining();chunk=raw[offset:offset+3072]
        emit("HIA_ORIGINAL_BYTES_CHUNK",{"reader_path":"original-artifact.zip",
          "offset":offset,"bytes":len(chunk),"base64":base64.b64encode(chunk).decode("ascii")})
        chunks+=1
    emit("HIA_ORIGINAL_BYTES_END",{**header,"complete":True})
    remaining()
    RESULT.update(status="COMPLETE",whole_original_zip_identity_verified=True,
      framing={**header,"chunks":chunks,"chunk_bytes":3072},
      original_qualification_outcome_unchanged=True,original_API_bytes_retained_locally=True,artifact_upload_not_yet_observed=True)
    return True
if __name__=="__main__":
    success=False
    try:
        success=main()
    except BaseException as error:
        RESULT.update(status="INCOMPLETE",error_type=type(error).__name__,
          error=re.sub(r"https?://\S+","<redacted-url>",str(error)),
          traceback=re.sub(r"https?://\S+","<redacted-url>",traceback.format_exc()))
    finally:
        sampled=time.monotonic()
        RESULT.update(seconds=sampled-START,cooperative_transport_seconds=60,http=HTTP,
          elapsed_includes_all_original_byte_framing=True,transport_deadline_met=sampled<DEADLINE,
          archive_decompressed=False,archive_members_opened=0,
          signed_download_location_retained=False,authorization_forwarded_to_storage=False)
        if sampled>=DEADLINE:success=False;RESULT.update(status="INCOMPLETE",deadline_exhausted=True)
        result_raw=wire(RESULT)
        try:
            if OUT is not None:create(OUT/"transport-result.json",result_raw)
            emit("HIA_SMALL_ORIGINAL_ZIP_RESULT",RESULT)
        except BaseException as error:
            success=False
            emit("HIA_SMALL_ORIGINAL_ZIP_PUBLICATION_ERROR",{"error_type":type(error).__name__})
        finished=time.monotonic()
        final_success=success and RESULT["status"]=="COMPLETE" and finished<DEADLINE
        emit("HIA_SMALL_ORIGINAL_ZIP_TERMINAL",{
          "schema":"hepta.audit.small-original-zip-terminal.v1",
          "status":"COMPLETE" if final_success else "INCOMPLETE",
          "seconds":finished-START,"cooperative_transport_seconds":60,
          "result_bytes":len(result_raw),"result_sha256":sha(result_raw),
          "original_qualification_status_recomputed":False})
        success=final_success and time.monotonic()<DEADLINE
    raise SystemExit(0 if success else 1)
