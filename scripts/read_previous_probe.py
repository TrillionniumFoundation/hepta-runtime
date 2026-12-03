"""Read every member of the fixed first probe failure before correcting its missing fixture."""
import base64,hashlib,io,json,os,pathlib,re,signal,time,urllib.error,urllib.parse,urllib.request,zipfile
REPO="TrillionniumFoundation/hepta-runtime"
START=time.monotonic()
OUT=pathlib.Path(os.environ["RUNNER_TEMP"])/"r5-protected-trace-v1-readback"
OUT.mkdir(mode=0o700)
def need(ok,why):
    if not ok:raise ValueError(why)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def check():need(time.monotonic()-START<60,"same sixty-second fixed small artifact readback")
def alarm(signum,frame):raise TimeoutError("fixed first probe artifact deadline")
signal.signal(signal.SIGALRM,alarm);signal.setitimer(signal.ITIMER_REAL,60)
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

try:
    meta=api("actions/artifacts/15754295863")
    need(meta["id"]==15754295863 and meta["size_in_bytes"]==17555 and meta["digest"]=="sha256:244b23fd81e9cfe505106afe0e92fd47dab8d3d655dd6d02f5a733874f57028b" and not meta["expired"],"fixed original small artifact")
    need(meta["workflow_run"]["id"]==47161229137 and meta["workflow_run"]["head_sha"]=="8a0188e72a18ef8af81e6776219eea80afd2f840","fixed original failed observer")
    job=api("actions/jobs/144448940635")
    need(job["run_id"]==47161229137 and job["conclusion"]=="failure" and job["status"]=="completed","actual original failure retained")
    url=api("actions/artifacts/15754295863/zip",True)
    with urllib.request.build_opener(NoRedirect).open(url,timeout=20) as response:raw=response.read(17556)
    need(pin(raw)=={"bytes":17555,"sha256":"244b23fd81e9cfe505106afe0e92fd47dab8d3d655dd6d02f5a733874f57028b"},"complete original ZIP bytes")
    members={};selected={}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        need(len(archive.namelist())==len(set(archive.namelist())),"unique original namespace")
        logical=0
        for info in archive.infolist():
            check();need(not info.is_dir() and 0<=info.file_size<=1<<20,"bounded original member")
            logical+=info.file_size;need(logical<=8<<20,"bounded whole original artifact")
            content=archive.read(info);members[info.filename]={**pin(content),"crc32":format(info.CRC,"08x")}
            if info.filename in ("report.json","original-ten-controls.stderr"):selected[info.filename]=content
    need(set(selected)=={"report.json","original-ten-controls.stderr"},"complete original failure records")
    need(pin(selected["report.json"])=={"bytes":16143,"sha256":"fd3457cda15c4a2d44ee792e8a24f019a74ab1d0a4d5cfaab72520e1326103f0"},"actual original report pin")
    need(pin(selected["original-ten-controls.stderr"])=={"bytes":3306,"sha256":"7eb82e603a2e523187debda78bf4f1913c6b34949c92a30e1b4b783040de8eb4"},"actual original complete ten-control stream")
    report=json.loads(selected["report.json"]);stderr=selected["original-ten-controls.stderr"].decode()
    need(report["passed"] is False and len(report["cases"])==4 and report["original_controls"]["run"]==10 and report["original_controls"]["failures"]==1 and report["original_controls"]["errors"]==report["original_controls"]["skipped"]==0 and report["tracer_capabilities_restored_empty"] is True,"exact original failure scope")
    need("FileNotFoundError" in stderr and "hia_native_helper_mcp_integration.py" in stderr and "test_real_audit_rejection_cannot_leak_an_open_evidence_descriptor" in stderr and "FAILED (failures=1)" in stderr,"corrected fixture must match the actual original cause")
    for name,content in selected.items():(OUT/name).write_bytes(content)
    result={"schema":"hia.protected-trace-v1-complete-failure-readback.v1","passed":True,"original_job_conclusion":"failure","whole_zip":pin(raw),"members":members,"logical_bytes":logical,"actual_cause":"Original audit refusal control's unchanged integration helper was absent from the isolated observer tree.","product_or_original_gate_rerun":False,"elapsed_seconds":time.monotonic()-START}
    body=(json.dumps(result,sort_keys=True)+"\n").encode();(OUT/"readback.json").write_bytes(body);check()
    print("PREVIOUS_PROBE_FULL_READBACK "+json.dumps({"pin":pin(body),"result":result},sort_keys=True),flush=True)
    print("PREVIOUS_PROBE_ORIGINAL_TEST_STDERR\n"+stderr,flush=True);check()
finally:signal.setitimer(signal.ITIMER_REAL,0)
