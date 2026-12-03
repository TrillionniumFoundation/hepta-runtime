"""Read fixed original D93 failed source artifacts without rerunning any product gate."""
import base64,hashlib,io,json,os,pathlib,signal,time,urllib.error,urllib.parse,urllib.request,zipfile
REPO="TrillionniumFoundation/hepta-runtime";HEAD="3c3ec9c2b7e84bbf8fcc331704395ef9fb691186";RUN=47102259810
ARTIFACTS=[{"id":15718785704,"run":47102259810,"name":"hia-native-build-3c3ec9c2b7e84bbf8fcc331704395ef9fb691186-47102259810-1","bytes":283788662,"sha256":"87fd0dc667684a0763a5bc2995af4cb8e27a5cd2c1aad3bc2e896807bb06eb78"},{"id":15717273048,"run":47102259790,"name":"hia-common-native-3c3ec9c2b7e84bbf8fcc331704395ef9fb691186-1","bytes":229650179,"sha256":"e04cca6e8df51c4d470159a08082bbd587ca307279e7c8a3c049dbfc0bd08437"},{"id":15718525901,"run":47102259810,"name":"hia-native-preparation-3c3ec9c2b7e84bbf8fcc331704395ef9fb691186-47102259810-1","bytes":3142611,"sha256":"50615c61d886d61110d802f85b13e43f00c7d327f2dcfc611b2dde7dff1fffa0"}]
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

def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def scalar_fields(value):
    return {k:v for k,v in value.items() if type(v) in (str,int,float,bool,type(None))} if type(value) is dict else {}
started=time.monotonic();signal.alarm(300)
out=pathlib.Path(os.environ["RUNNER_TEMP"])/"r3-original-build-readback";out.mkdir(mode=0o700)
report={"schema":"hepta.R3.original-build-readback.v1","head":HEAD,"status":"HOLD","packets":[],"product_execution":False,"original_failures_reclassified":False,"diagnostic_budget_seconds":300}
try:
    for expected in ARTIFACTS:
        meta=api("actions/artifacts/"+str(expected["id"]))
        if (meta["id"],meta["name"],meta["size_in_bytes"],meta["digest"],meta["expired"])!=(expected["id"],expected["name"],expected["bytes"],"sha256:"+expected["sha256"],False):raise ValueError("immutable original artifact metadata differs")
        if (meta["workflow_run"]["id"],meta["workflow_run"]["head_sha"])!=(expected["run"],HEAD):raise ValueError("original source/run differs")
        path=out/(str(expected["id"])+".zip");url=api("actions/artifacts/"+str(expected["id"])+"/zip",True)
        digest=hashlib.sha256();count=0
        with urllib.request.urlopen(url,timeout=20) as response,path.open("xb") as target:
            while True:
                chunk=response.read(1048576)
                if not chunk:break
                count+=len(chunk)
                if count>expected["bytes"]:raise ValueError("original ZIP length exceeds exact pin")
                digest.update(chunk);target.write(chunk)
        if (count,digest.hexdigest())!=(expected["bytes"],expected["sha256"]):raise ValueError("complete original ZIP differs")
        packet={"official":meta,"complete_zip":pin(path.read_bytes()),"members":[],"selected_reports":[],"logical_bytes":0}
        with zipfile.ZipFile(path) as archive:
            infos=archive.infolist()
            if len(infos)>200000:raise ValueError("diagnostic member limit")
            names=set()
            for item in infos:
                if item.filename in names:raise ValueError("duplicate member")
                names.add(item.filename);packet["logical_bytes"]+=item.file_size
                if packet["logical_bytes"]>8*1024**3:raise ValueError("diagnostic logical-byte limit")
                sha=hashlib.sha256();size=0;content=bytearray() if item.file_size<=32*1024**2 else None
                with archive.open(item) as stream:
                    while True:
                        chunk=stream.read(1048576)
                        if not chunk:break
                        size+=len(chunk);sha.update(chunk)
                        if content is not None:content.extend(chunk)
                if size!=item.file_size:raise ValueError("original member size differs")
                row={"path":item.filename,"bytes":size,"sha256":sha.hexdigest(),"crc32":f"{item.CRC:08x}","zip_time":list(item.date_time),"mode":item.external_attr>>16}
                packet["members"].append(row)
                name=pathlib.PurePosixPath(item.filename).name
                selected=(name in {"result.json","report.json","stage-outcomes.json","preparation-result.json","historical-reader-result.json"} or (name.endswith(".json") and any(k in name.lower() for k in ("cold","build-result","progress","receipt","command","failure"))))
                if expected["id"]==15718525901 and name=="source-files.json":
                    if content is None:raise ValueError("source inventory not completely captured")
                    inventory=json.loads(content);targets={}
                    for domain,rows in inventory.items():
                        if type(rows) is dict:
                            targets[domain]={k:v for k,v in rows.items() if k.startswith("tests/hia_native/historical_public58/") and k.endswith(".py")}
                    packet["selected_reports"].append({"path":item.filename,"complete_member_pin":row,"scope":"EXACT_COMPLETE_PYTHON_IDENTITY_ROWS_ONLY","source_reader_identities":targets})
                if not selected or content is None:continue
                record={"path":item.filename,"complete_member_pin":row}
                try:
                    value=json.loads(content);record["root_keys"]=list(value) if type(value) is dict else None;record["scalar_fields"]=scalar_fields(value)
                    if size<=1048576:record["full_json"]=value
                    else:
                        record["scope"]="COMPLETE_JSON_PARSED_EXACT_SELECTED_FIELDS_ONLY"
                        record["selected_fields"]={k:v for k,v in value.items() if k in {"commands","cold","phases","timings","bootstrap","error","failures","original_stage_outcomes","owned_cleanup","release","native_build"}} if type(value) is dict else {}
                    packet["selected_reports"].append(record)
                except (UnicodeError,ValueError):record["json_parse_failed"]=True;packet["selected_reports"].append(record)
        report["packets"].append(packet)
        print("ORIGINAL_BUILD_PACKET "+json.dumps(packet,sort_keys=True),flush=True)
    report["status"]="ALL_FIXED_ORIGINAL_ZIPS_AND_MEMBERS_FULLY_READ"
finally:
    signal.alarm(0);report["elapsed_seconds"]=time.monotonic()-started
    raw=(json.dumps(report,sort_keys=True)+"\n").encode()
    (out/"report.json").write_bytes(raw)
    print("ORIGINAL_BUILD_FINAL "+json.dumps({"status":report["status"],"packets":len(report["packets"]),**pin(raw),"elapsed_seconds":report["elapsed_seconds"]}),flush=True)
