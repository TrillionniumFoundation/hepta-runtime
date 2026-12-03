"""Read fixed original view source and replay artifacts without rerunning any product gate."""
import base64,gzip,hashlib,io,json,os,pathlib,signal,time,urllib.error,urllib.parse,urllib.request,zipfile
REPO="TrillionniumFoundation/hepta-runtime";HEAD="dbec2cdb29d25e61d5fb461a364e652f899357bf";RUN=47089350304
ARTIFACTS=[{"kind":"replay","id":15710077714,"name":"original-view-source-link-causal-replay","bytes":5200476,"sha256":"eff987c07400b3327d418bb69fa4260c4a22e2eb8af9eef35f071a9ae7220c59","head":"dbec2cdb29d25e61d5fb461a364e652f899357bf","run":47089350304},{"kind":"source","id":15704386973,"name":"hia-native-prepared-source-0f72a0a8c777c1c0545f83ee7d23b51299517ed7-47071892358-1","bytes":136838203,"sha256":"fdf6f2dfb20387b8e55c0a4e97f1a8e970530a353480d1243da3ca88adcf3cb8","head":"0f72a0a8c777c1c0545f83ee7d23b51299517ed7","run":47071892358}]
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
started=time.monotonic();signal.alarm(300);out=pathlib.Path(os.environ["RUNNER_TEMP"])/"view-original-source-and-replay-readback";out.mkdir(mode=0o700)
report={"schema":"hepta.original-source-failure-artifact-readback.v1","head":HEAD,"run":RUN,"status":"HOLD","packets":[],"product_execution":False,"original_failures_reclassified":False,"diagnostic_budget_seconds":300}
try:
    for expected in ARTIFACTS:
        meta=api("actions/artifacts/"+str(expected["id"]))
        if (meta["id"],meta["name"],meta["size_in_bytes"],meta["digest"],meta["expired"])!=(expected["id"],expected["name"],expected["bytes"],"sha256:"+expected["sha256"],False):raise ValueError("immutable original artifact metadata differs")
        if (meta["workflow_run"]["id"],meta["workflow_run"]["head_sha"])!=(expected["run"],expected["head"]):raise ValueError("original source/run differs")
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
                selected=(expected["kind"]=="replay" and (item.filename.endswith(".stderr") or item.filename.endswith("/report.json") or item.filename.endswith("/checks.json")) and len(content)<=1048576)
                if selected:
                    try:row["text"]=content.decode("utf8")
                    except UnicodeError:row["data_base64"]=base64.b64encode(content).decode()
                packet["members"].append(row)
        if expected["kind"]=="source":
            source_paths=("scripts/qualify_hia_runtime_native.py","tests/hia_native/test_view_search_native_evidence.py","tests/hia_native/test_view_regex_search_native_evidence.py","tests/hia_native/test_view_regex_search_public_evidence.py")
            with zipfile.ZipFile(io.BytesIO(raw)) as outer:
                packed=json.loads(gzip.decompress(outer.read("source-pack.json.gz")))
                if len(packed["qualification"]["files"])!=13395:raise ValueError("original complete source map differs")
                with zipfile.ZipFile(io.BytesIO(outer.read("source-objects.zip"))) as objects:
                    for path in source_paths:
                        pin=packed["qualification"]["files"][path];body=objects.read("objects/"+pin["sha256"])
                        actual={"bytes":len(body),"sha256":hashlib.sha256(body).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(body)).encode()+b"\0"+body).hexdigest()}
                        if any(actual[key]!=pin[key] for key in actual):raise ValueError("complete actual original source differs")
                        if path=="scripts/qualify_hia_runtime_native.py" and actual["sha256"]!="12c0841eff3743cb8b3a5527e1d5a7a3815fe894bbb21a587a5a36cb6cb3220f":raise ValueError("original qualifier fixed SHA differs")
                        source={"path":path,**pin,"text":body.decode("utf8"),"source_archive":expected["id"]}
                        report.setdefault("actual_original_sources",[]).append(source)
                        print("ACTUAL_ORIGINAL_SOURCE "+json.dumps(source,sort_keys=True),flush=True)
        report["packets"].append(packet)
        print("ORIGINAL_SOURCE_EVIDENCE_PACKET "+json.dumps(packet,sort_keys=True),flush=True)
    report["status"]="ALL_FIXED_ORIGINAL_ARTIFACTS_FULLY_READ"
finally:
    signal.alarm(0);report["elapsed_seconds"]=time.monotonic()-started
    raw=(json.dumps(report,sort_keys=True)+"\n").encode()
    (out/"report.json").write_bytes(raw)
    print("ORIGINAL_SOURCE_EVIDENCE_FINAL "+json.dumps({"status":report["status"],"packets":len(report["packets"]),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"elapsed_seconds":report["elapsed_seconds"]}),flush=True)
