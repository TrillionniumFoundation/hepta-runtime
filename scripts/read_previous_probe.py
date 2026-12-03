"""Read the whole successful original protected-trace artifact before testing the CI helper."""
import base64,hashlib,io,json,os,pathlib,re,signal,time,urllib.error,urllib.parse,urllib.request,zipfile
REPO="TrillionniumFoundation/hepta-runtime"
START=time.monotonic()
OUT=pathlib.Path(os.environ["RUNNER_TEMP"])/"r5-protected-trace-v2-readback"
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
    meta=api("actions/artifacts/15752564486")
    need(meta["id"]==15752564486 and meta["size_in_bytes"]==24120 and meta["digest"]=="sha256:67fe0ba73fa2c94c3a8c6f152ad8dcf2552471f3c6d7cb81e63a5d0636aadb37" and not meta["expired"],"fixed original small artifact")
    need(meta["workflow_run"]["id"]==47162475891 and meta["workflow_run"]["head_sha"]=="b1dd0d824715436d2f95db2516b476b073642cf0","fixed original failed observer")
    job=api("actions/jobs/144453481617")
    need(job["run_id"]==47162475891 and job["conclusion"]=="success" and job["status"]=="completed","actual original failure retained")
    url=api("actions/artifacts/15752564486/zip",True)
    with urllib.request.build_opener(NoRedirect).open(url,timeout=20) as response:raw=response.read(24121)
    need(pin(raw)=={"bytes":24120,"sha256":"67fe0ba73fa2c94c3a8c6f152ad8dcf2552471f3c6d7cb81e63a5d0636aadb37"},"complete original ZIP bytes")
    members={};selected={}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        need(len(archive.namelist())==len(set(archive.namelist())),"unique original namespace")
        logical=0
        for info in archive.infolist():
            check();need(not info.is_dir() and 0<=info.file_size<=1<<20,"bounded original member")
            logical+=info.file_size;need(logical<=8<<20,"bounded whole original artifact")
            content=archive.read(info);members[info.filename]={**pin(content),"crc32":format(info.CRC,"08x")}
            for name in ("report.json","original-ten-controls.stderr"):
                if info.filename in (name,"r5-protected-trace-control/"+name):
                    need(name not in selected,"ambiguous original record name")
                    selected[name]=content
    need(set(selected)=={"report.json","original-ten-controls.stderr"},"complete original failure records")
    need(pin(selected["report.json"])=={"bytes":16197,"sha256":"c1bf9815ee465d9b808ec6a25aab958e53189f3c51d800abac8d8f24639afc82"},"actual original report pin")
    need(pin(selected["original-ten-controls.stderr"])=={"bytes":2061,"sha256":"35d6e902d6301139abd3f84f9c7e1afbfaff5f919eebdbb4fd5198d7bf876098"},"actual original complete ten-control stream")
    report=json.loads(selected["report.json"]);stderr=selected["original-ten-controls.stderr"].decode()
    need(report["passed"] is True and len(report["cases"])==4 and report["original_controls"]["run"]==10 and report["original_controls"]["failures"]==0 and report["original_controls"]["errors"]==report["original_controls"]["skipped"]==0 and report["tracer_capabilities_restored_empty"] is True,"exact original failure scope")
    need("Ran 10 tests" in stderr and stderr.rstrip().endswith("OK") and "test_real_audit_rejection_cannot_leak_an_open_evidence_descriptor" in stderr,"all ten unchanged actual controls must pass")
    need([case["label"] for case in report["cases"]]==["baseline-ordinary","baseline-protected","capable-ordinary","capable-protected"],"all four real control labels")
    need(report["cases"][1]["original_parser_error"]=={"type":"RuntimeError","message":"native descendants must execute through empty-path descriptors"},"exact protected baseline refusal retained")
    for name,content in selected.items():(OUT/name).write_bytes(content)
    result={"schema":"hia.protected-trace-v2-complete-success-readback.v1","passed":True,"original_job_conclusion":"success","whole_zip":pin(raw),"members":members,"logical_bytes":logical,"actual_scope":"Four real ordinary/protected observations plus ten unchanged original controls; no original common/native/install qualification.","product_or_original_gate_rerun":False,"elapsed_seconds":time.monotonic()-START}
    body=(json.dumps(result,sort_keys=True)+"\n").encode();(OUT/"readback.json").write_bytes(body);check()
    print("PREVIOUS_PROBE_FULL_READBACK "+json.dumps({"pin":pin(body),"result":result},sort_keys=True),flush=True)
    print("PREVIOUS_PROBE_ORIGINAL_TEST_STDERR\n"+stderr,flush=True);check()
    for name,content in selected.items():
        print("PREVIOUS_PROBE_COMPLETE_FILE "+json.dumps({"path":name,**pin(content),"base64":base64.b64encode(content).decode("ascii")},sort_keys=True),flush=True)
        check()
finally:signal.setitimer(signal.ITIMER_REAL,0)
