"""Read all original causal artifact bytes and verify the complete three source-identity effects."""
import base64,hashlib,io,json,os,pathlib,signal,time,urllib.error,urllib.parse,urllib.request,zipfile
REPO="TrillionniumFoundation/hepta-runtime";HEAD="f27e11446b7598c277e09f744d7b80c8e333c3e0";RUN=47095418630
ARTIFACTS=[{"id":15711838467,"name":"original-view-source-link-causal-replay","bytes":5205810,"sha256":"31ff0f63fdea99d4650d55eee4b226cb08ee3abb06089f229d4a34cc8e908eb6"}]
ORIGINAL_TESTS={
 "test_view_search_native_evidence.py":(6660,"022cf7b1525c7eb3e50c04961a52d223f4b69a681e1e53860660744741bd2118",35),
 "test_view_regex_search_native_evidence.py":(6708,"cfd476a540c2f124b7295cc8968165b835edff2dd0d1fdddd949f659b83a6cf0",35),
 "test_view_regex_search_public_evidence.py":(6445,"e177cd249271425a49f01012f7cf66a01607f3b790d78c37b5f6962a080cfc88",117)}
def unique(items):
 result={}
 for k,v in items:
  if k in result:raise ValueError("duplicate original JSON key")
  result[k]=v
 return result
def decode(raw):return json.loads(raw,object_pairs_hook=unique)
def validate_causal(archive):
 import math,re
 prefix="view-original-source-link-replay/"
 raw=archive.read(prefix+"report.json");report=decode(raw)
 if (report["status"]!="ORIGINAL_FIXTURE_CTIME_EFFECT_REPRODUCED"
     or report["source_files"]!=13387 or report["new_hia_or_rust_execution"] is not False
     or report["whole_original_view_qualified"] is not False
     or report["original_failed_view_reclassified"] is not False
     or len(report["checks"])!=3 or len(report["suites"])!=3):raise ValueError("original causal domain differs")
 checks={row["name"]:row for row in report["checks"]}
 suites={row["name"]:row for row in report["suites"]}
 if set(checks)!=set(ORIGINAL_TESTS) or set(suites)!=set(ORIGINAL_TESTS):raise ValueError("original suite identity differs")
 prior_after=None;summary=[]
 for name,(size,digest,count) in ORIGINAL_TESTS.items():
  row=suites[name];check=checks[name]
  argv=["/home/runner/work/_temp/hia-native-python/bin/python3","-I","-B",
        "/home/runner/work/_temp/hia-historical-public58/tests/hia_native/"+name]
  if (check["command"]!=argv or type(check["exit_code"]) is not int or check["exit_code"]!=0
      or check["timed_out"] is not False or type(check["timeout_seconds"]) is not int
      or check["timeout_seconds"]!=180 or not math.isfinite(check["elapsed_seconds"])
      or not 0<=check["elapsed_seconds"]<=180):raise ValueError("original actual process contract differs")
  stdout=archive.read(prefix+name+".stdout");stderr=archive.read(prefix+name+".stderr")
  for field,data in (("stdout",stdout),("stderr",stderr)):
   if check[field+"_bytes"]!=len(data) or check[field+"_sha256"]!=hashlib.sha256(data).hexdigest():
    raise ValueError("original complete stream differs")
  status=decode(stdout)
  if (status["status"]!="PASS" or status["groups"]!=2 or status["test_groups"]!=2
      or status["refusal_controls"]!=12 or status["test_sha256"]!=digest
      or any(status[k]!=0 for k in ("failures","errors","skipped","new_native_calls","new_rust_processes"))
      or re.search(rb"^Ran 2 tests in [0-9.]+s$",stderr,re.M) is None
      or re.search(rb"^OK$",stderr,re.M) is None):raise ValueError("original complete test result differs")
  if ((row["test_bytes"],row["test_sha256"],row["original_recorded_test_sha256"])!=(size,digest,digest)
      or row["complete_stdout_equals_original"] is not True
      or row["original_stdout_sha256"]!=hashlib.sha256(stdout).hexdigest()
      or row["replay_stdout_sha256"]!=hashlib.sha256(stdout).hexdigest()
      or row["complete_source_bytes_and_modes_unchanged"] is not True
      or row["whole_transport_files"]!=13395
      or row["whole_transport_bytes_modes_and_namespace_unchanged"] is not True):
   raise ValueError("original test/source byte relation differs")
  inventory_raw=archive.read(prefix+name+".source-identities.json")
  expected=row["full_identity_inventory"]
  if (expected["path"]!=name+".source-identities.json" or expected["bytes"]!=len(inventory_raw)
      or expected["sha256"]!=hashlib.sha256(inventory_raw).hexdigest()):raise ValueError("full identity inventory differs")
  identities=decode(inventory_raw);before,after=identities["before"],identities["after"]
  if set(identities)!={"before","after"} or len(before)!=13387 or set(before)!=set(after):
   raise ValueError("complete selected source identity domain differs")
  if prior_after is not None and before!=prior_after:raise ValueError("source identity changed between original suites")
  changes=[]
  for path in sorted(before):
   a,b=before[path],after[path]
   if (type(a) is not list or type(b) is not list or len(a)!=8 or len(b)!=8
       or any(type(x) is not int for x in a+b) or a[4]!=1 or b[4]!=1):
    raise ValueError("full eight-field source identity differs")
   if a!=b:
    if a[:7]!=b[:7] or a[7]==b[7]:raise ValueError("source changed beyond ctime")
    changes.append({"path":path,"before":a,"after":b,"changed_fields":["st_ctime_ns"]})
  if len(changes)!=count or changes!=row["identity_changes"]:raise ValueError("complete actual ctime effect inventory differs")
  prior_after=after
  summary.append({"name":name,"actual_elapsed_seconds":check["elapsed_seconds"],"original_timeout_seconds":180,
    "test_sha256":digest,"groups":2,"refusal_controls":12,"full_stdout_equals_original":True,
    "full_selected_source_identities":13387,"ctime_only_changed_files":count,
    "complete_identity_inventory":expected})
 return {"status":"INDEPENDENT_COMPLETE_ORIGINAL_CTIME_EFFECT_VERIFIED","suites":summary,
         "whole_transport_files":13395,"original_report":{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()},
         "original_failed_view_reclassified":False,"whole_original_view_qualified":False}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,request,fp,code,message,headers,new_url):return None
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
started=time.monotonic();signal.alarm(300);out=pathlib.Path(os.environ["RUNNER_TEMP"])/"original-view-causal-independent-readback";out.mkdir(mode=0o700)
report={"schema":"hepta.original-source-failure-artifact-readback.v1","head":HEAD,"run":RUN,"status":"HOLD","packets":[],"product_execution":False,"original_failures_reclassified":False,"diagnostic_budget_seconds":300}
try:
    for expected in ARTIFACTS:
        meta=api("actions/artifacts/"+str(expected["id"]))
        if (meta["id"],meta["name"],meta["size_in_bytes"],meta["digest"],meta["expired"])!=(expected["id"],expected["name"],expected["bytes"],"sha256:"+expected["sha256"],False):raise ValueError("immutable original artifact metadata differs")
        if (meta["workflow_run"]["id"],meta["workflow_run"]["head_sha"])!=(RUN,HEAD):raise ValueError("original source/run differs")
        url=api("actions/artifacts/"+str(expected["id"])+"/zip",True)
        with urllib.request.urlopen(url,timeout=20) as response:raw=response.read(expected["bytes"]+1)
        if (len(raw),hashlib.sha256(raw).hexdigest())!=(expected["bytes"],expected["sha256"]):raise ValueError("complete original ZIP differs")
        packet={"official":meta,"complete_zip_bytes":len(raw),"complete_zip_sha256":expected["sha256"],"members":[]}
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names=set()
            for item in archive.infolist():
                if item.filename in names:raise ValueError("duplicate member")
                names.add(item.filename)
                content=archive.read(item)
                if len(content)!=item.file_size:raise ValueError("original member size differs")
                row={"path":item.filename,"bytes":len(content),"sha256":hashlib.sha256(content).hexdigest(),"crc32":f"{item.CRC:08x}"}
                if (item.filename.startswith("view-original-source-link-replay/")
                    and not item.filename.endswith(".source-identities.json")):
                    row["text"]=content.decode("utf-8",errors="strict")
                packet["members"].append(row)
            packet["causal_verification"]=validate_causal(archive)
        report["packets"].append(packet)
        print("ORIGINAL_SOURCE_EVIDENCE_PACKET "+json.dumps(packet,sort_keys=True),flush=True)
    report["status"]="ALL_FIXED_ORIGINAL_ARTIFACTS_FULLY_READ"
finally:
    signal.alarm(0);report["elapsed_seconds"]=time.monotonic()-started
    raw=(json.dumps(report,sort_keys=True)+"\n").encode()
    (out/"report.json").write_bytes(raw)
    print("ORIGINAL_SOURCE_EVIDENCE_FINAL "+json.dumps({"status":report["status"],"packets":len(report["packets"]),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"elapsed_seconds":report["elapsed_seconds"]}),flush=True)
