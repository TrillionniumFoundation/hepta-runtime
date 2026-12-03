"""Read-only complete official artifact custody. No native execution."""
import base64,hashlib,io,json,os,pathlib,signal,stat,sys,time,urllib.request,urllib.parse,urllib.error,zipfile
START=time.monotonic()
LIMIT=300
DEADLINE=START+LIMIT
def check():
    if time.monotonic()>=DEADLINE: raise TimeoutError("independent artifact observation 300 seconds")
def timeout(signum,frame): raise TimeoutError("independent artifact observation 300 seconds")
def pin(b): return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def stamp(s): return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def directory(s): return (s.st_dev,s.st_ino,s.st_mode,s.st_uid)
def owned_open(path,maximum):
    path=pathlib.Path(path)
    if not path.is_absolute() or any(p in (".","..") for p in path.parts):raise ValueError("absolute ordinary input required")
    fds=[];parents=[]
    try:
        fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC);fds.append(fd)
        for name in path.parts[1:-1]:
            fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fds[-1])
            parents.append((fds[-1],name,fd,directory(os.fstat(fd))));fds.append(fd)
        parent=fds[-1]
        fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent);fds.append(fd)
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_uid!=os.getuid() or not 0<=st.st_size<=maximum:raise ValueError("owned bounded regular input required")
        if stamp(os.stat(path.name,dir_fd=parent,follow_symlinks=False))!=stamp(st):raise ValueError("named input differs")
        return (path,fds,parents,st)
    except BaseException:
        for fd in reversed(fds):os.close(fd)
        raise
def validate(opened):
    path,fds,parents,st=opened
    if stamp(os.fstat(fds[-1]))!=stamp(st) or stamp(os.stat(path.name,dir_fd=fds[-2],follow_symlinks=False))!=stamp(st):raise ValueError("input changed")
    for parent,name,fd,identity in reversed(parents):
        if directory(os.fstat(fd))!=identity or directory(os.stat(name,dir_fd=parent,follow_symlinks=False))!=identity:raise ValueError("parent changed")
def close(opened):
    for fd in reversed(opened[1]):os.close(fd)
def read(path,maximum):
    o=owned_open(path,maximum)
    try:
        parts=[];total=0
        while True:
            check();b=os.read(o[1][-1],min(1<<20,maximum+1-total))
            if not b:break
            parts.append(b);total+=len(b)
            if total>maximum:raise ValueError("full read bound")
        raw=b"".join(parts);validate(o)
        if len(raw)!=o[3].st_size:raise ValueError("full read extent")
        return raw
    finally:close(o)
def save(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        view=memoryview(raw)
        while view:
            check();n=os.write(fd,view)
            if n<=0:raise OSError("short durable output")
            view=view[n:]
        os.fsync(fd)
    finally:os.close(fd)
    if read(path,len(raw))!=raw:raise ValueError("durable full readback differs")
    return pin(raw)
def exact_json(raw):
    def pairs(v):
        r={}
        for k,x in v:
            if k in r:raise ValueError("duplicate JSON field")
            r[k]=x
        return r
    return json.loads(raw,object_pairs_hook=pairs)
def allowed(url):
    p=urllib.parse.urlsplit(url)
    host=p.hostname or ""
    return (p.scheme=="https" and p.username is None and p.password is None
            and p.port in (None,443) and not p.fragment
            and (host.endswith((".blob.core.windows.net",".githubusercontent.com",".s3.amazonaws.com"))
                 or host=="objects.githubusercontent.com"))
class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        if not allowed(newurl):raise ValueError("unexpected download redirect")
        return super().redirect_request(req,fp,code,msg,headers,newurl)
def hash_fd(fd):
    h=hashlib.sha256();total=0;os.lseek(fd,0,os.SEEK_SET)
    while True:
        check();b=os.read(fd,1<<20)
        if not b:break
        h.update(b);total+=len(b)
    return {"bytes":total,"sha256":h.hexdigest()}

REPO="TrillionniumFoundation/hepta-runtime"
REPO_ID=1400900949
HEAD="3c3ec9c2b7e84bbf8fcc331704395ef9fb691186"
TREE="ded40a3fbe5edc83a0b9ae56b5b1927fe65b2b53"
PARENT="0f72a0a8c777c1c0545f83ee7d23b51299517ed7"
PARENTS=["0f72a0a8c777c1c0545f83ee7d23b51299517ed7","4cb9f5beb73fe82394f38f5568a225419fc8ad80"]
COLD_ROOT="hia-common-cold"
CASES={"r3_common": (47102259790,144238776497,"hia-common-native-integration.yml",15717273048,
 "hia-common-native-3c3ec9c2b7e84bbf8fcc331704395ef9fb691186-1",229650179,"e04cca6e8df51c4d470159a08082bbd587ca307279e7c8a3c049dbfc0bd08437")}
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,request,fp,code,message,headers,new_url):return None
def api(path,redirect=False):
    check()
    token=os.environ["GITHUB_TOKEN"]
    if not token or "\n" in token or "\r" in token:raise ValueError("one API credential required")
    request=urllib.request.Request("https://api.github.com/repos/"+REPO+"/"+path,headers={
        "Authorization":"Bearer "+token,"Accept":"application/vnd.github+json",
        "X-GitHub-Api-Version":"2022-11-28","User-Agent":"hepta-fixed-D9d-artifact-observer"})
    try:
        with urllib.request.build_opener(NoRedirect()).open(request,timeout=min(30,max(.001,DEADLINE-time.monotonic()))) as response:
            if redirect or response.status!=200:raise ValueError("unexpected fixed API response")
            raw=response.read((4<<20)+1);check()
            if len(raw)>4<<20:raise ValueError("fixed API metadata extent")
            return exact_json(raw)
    except urllib.error.HTTPError as error:
        if redirect and error.code in (301,302,303,307,308):
            location=error.headers["Location"]
            if not allowed(location):raise ValueError("unapproved official artifact redirect")
            return location
        raise RuntimeError("fixed GitHub API status "+str(error.code)) from None
def official_spec(case):
    if case not in CASES:raise ValueError("unknown fixed original artifact")
    run_id,job_id,workflow,number,name,size,digest=CASES[case]
    commit=api("git/commits/"+HEAD)
    if commit["sha"]!=HEAD or commit["tree"]["sha"]!=TREE or [p["sha"] for p in commit["parents"]]!=PARENTS:
        raise ValueError("original D sole-parent Git identity differs")
    run=api("actions/runs/"+str(run_id))
    if (run["id"]!=run_id or run["head_sha"]!=HEAD or run["run_attempt"]!=1
        or run["repository"]["id"]!=REPO_ID or run["repository"]["full_name"]!=REPO
        or run["path"]!=".github/workflows/"+workflow):
        raise ValueError("original workflow identity differs")
    job=api("actions/jobs/"+str(job_id))
    if (job["id"]!=job_id or job["run_id"]!=run_id or job["head_sha"]!=HEAD
        or job["status"]!="completed" or job["conclusion"]!="failure"):
        raise ValueError("original failed native job differs")
    meta=api("actions/artifacts/"+str(number))
    if (meta["id"]!=number or meta["name"]!=name or meta["size_in_bytes"]!=size
        or meta["digest"]!="sha256:"+digest or meta["expired"] is not False
        or meta["workflow_run"]["id"]!=run_id or meta["workflow_run"]["head_sha"]!=HEAD
        or meta["workflow_run"]["repository_id"]!=REPO_ID):
        raise ValueError("official original artifact metadata differs")
    url=api("actions/artifacts/"+str(number)+"/zip",redirect=True)
    return {"head":HEAD,"tree":TREE,"parents":PARENTS,"case":case,
            "original_run":run,"original_failed_job":job,"original_artifact":meta,
            "artifact_urls_exported":False,
            "artifacts":[{**meta,"run_id":run_id,"sha256":digest,"download_url":url}]}
def physical_phase_member(info):
    path=pathlib.PurePosixPath(info.filename)
    name=info.filename
    fixed={COLD_ROOT+"/process-owner.receipt",
           COLD_ROOT+"/source/docs/HIA_COLD_PLAN_CATALOG.json",
           COLD_ROOT+"/qualification/base/native-observer.elf",
           COLD_ROOT+"/qualification/reference-observers/reference-native-observer.bin"}
    return (not info.is_dir() and (
        ("qualification" in path.parts and (path.name=="evidence.hiaqj" or path.suffix==".hiastd"))
        or (name.startswith(COLD_ROOT+"/source/examples/hia_bootstrap/cold_plans/") and path.suffix==".hiacases")
        or name in fixed))

result={"schema":"hepta.complete-original-cold-artifact-ci-custody.v1","status":"HOLD","compiler_executed":False,"native_executed":False,"original_gate_retried":False,"whole_cold_qualified":False,"observation_limit_seconds":300,"artifacts":[]}
out=None;created=False;physical_archive=None
try:
    if len(sys.argv)!=4 or not sys.flags.isolated or not sys.dont_write_bytecode or sys.flags.optimize:raise ValueError("isolated exact case/self-pin/output arguments required")
    own=read(pathlib.Path(__file__).absolute(),65536)
    if pin(own)["sha256"]!=sys.argv[3]:raise ValueError("observer source pin differs")
    out=pathlib.Path(sys.argv[2])
    if not out.is_absolute() or ".." in out.parts:raise ValueError("absolute private output required")
    out.mkdir(mode=0o700);created=True
    signal.signal(signal.SIGALRM,timeout);signal.signal(signal.SIGTERM,timeout)
    signal.setitimer(signal.ITIMER_REAL,max(.001,DEADLINE-time.monotonic()))
    spec=official_spec(sys.argv[1])
    result.update(head=spec["head"],reader=pin(own),source_input_public={k:v for k,v in spec.items() if k!="artifacts"})
    save(out/"official-original-metadata.json",(json.dumps(result["source_input_public"],indent=2)+"\n").encode())
    opener=urllib.request.build_opener(Redirect())
    selected={};rows=[];small_receipts=[];all_decoded=0;physical_rows=[]
    physical_path=out/"physical-phase-journals.zip"
    physical_archive=zipfile.ZipFile(physical_path,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=3)
    for item in spec["artifacts"]:
        check()
        if not allowed(item["download_url"]):raise ValueError("approved private download URL required")
        expected={"bytes":item["size_in_bytes"],"sha256":item["sha256"]}
        if not 0<expected["bytes"]<=512*(1<<20):raise ValueError("artifact bound")
        if item["workflow_run"]["head_sha"]!=spec["head"] or item["workflow_run"]["id"]!=item["run_id"]:raise ValueError("official original run mismatch")
        path=out/(str(item["id"])+".zip");n=0;h=hashlib.sha256()
        print(json.dumps({"stage":"download","artifact_id":item["id"],"official_bytes":expected["bytes"]}),flush=True)
        with opener.open(item["download_url"],timeout=min(30,max(.001,DEADLINE-time.monotonic()))) as response:
            with path.open("xb") as stream:
                while True:
                    check();b=response.read(min(1<<20,expected["bytes"]+1-n))
                    if not b:break
                    n+=len(b);h.update(b);stream.write(b)
                    if n>expected["bytes"]:raise ValueError("official artifact size exceeded")
                stream.flush();os.fsync(stream.fileno())
        if {"bytes":n,"sha256":h.hexdigest()}!=expected:raise ValueError("official artifact complete digest differs")
        opened=owned_open(path,expected["bytes"])
        try:
            if hash_fd(opened[1][-1])!=expected:raise ValueError("artifact complete disk readback differs")
            f=os.fdopen(os.dup(opened[1][-1]),"rb")
            member_rows=[];decoded=0
            with f,zipfile.ZipFile(f) as archive:
                infos=archive.infolist()
                if len(infos)>20000 or len({x.filename for x in infos})!=len(infos):raise ValueError("ZIP member domain invalid")
                for index,info in enumerate(infos):
                    check()
                    rel=pathlib.PurePosixPath(info.filename)
                    if rel.is_absolute() or "\\" in info.filename or any(x in (".","..") for x in rel.parts) or info.flag_bits&1:raise ValueError("ZIP path or encryption")
                    mode=(info.external_attr>>16)&0xffff
                    if mode and stat.S_IFMT(mode) not in (0,stat.S_IFREG,stat.S_IFDIR):raise ValueError("nonordinary ZIP member")
                    if not 0<=info.file_size<=2*(1<<30):raise ValueError("single ZIP member extent")
                    collect=(info.file_size<=2*(1<<20) and (rel.name.endswith((".receipt",".json",".exec.trace",".log",".stdout",".stderr")) or rel.name in ("stdout","stderr","command.json","invocation.json")))
                    hh=hashlib.sha256();amount=0;buf=[];head=b"";tail=b""
                    retained=physical_phase_member(info)
                    exported=None
                    if retained:
                        zi=zipfile.ZipInfo(str(item["id"])+"/"+info.filename,(2026,12,3,0,0,0));zi.create_system=3
                        zi.external_attr=(stat.S_IFREG|0o600)<<16;zi.compress_type=zipfile.ZIP_DEFLATED
                        exported=physical_archive.open(zi,"w",force_zip64=True)
                    with archive.open(info) as entry:
                        while True:
                            check();b=entry.read(1<<20)
                            if not b:break
                            amount+=len(b);decoded+=len(b);all_decoded+=len(b);hh.update(b)
                            if amount>info.file_size or all_decoded>12*(1<<30):raise ValueError("decoded artifact bound")
                            head=(head+b)[:128];tail=(tail+b)[-128:]
                            if collect:buf.append(b)
                            if exported is not None:exported.write(b)
                    if exported is not None:exported.close()
                    if amount!=info.file_size:raise ValueError("incomplete ZIP member")
                    row={"path":info.filename,"bytes":amount,"sha256":hh.hexdigest(),"crc32":info.CRC,"mode":mode,"compressed_bytes":info.compress_size}
                    member_rows.append(row)
                    if retained:physical_rows.append({"artifact_id":item["id"],**row,"exported_path":str(item["id"])+"/"+info.filename})
                    if head[:8] in (b"HIACOR01",b"HIASBR01",b"HIAQOK01",b"HIAQAR01",b"HIAOAR01"):
                        row["header_hex"]=head.hex();row["tail_hex"]=tail.hex()
                    if collect:
                        raw=b"".join(buf);key=str(item["id"])+"/"+info.filename
                        selected[key]=raw
                        if len(raw)<=65536 and (rel.name.endswith(".receipt") or raw[:8] in (b"HIACOR01",b"HIASBR01")):
                            small_receipts.append({"artifact_id":item["id"],**row,"raw_base64":base64.b64encode(raw).decode()})
            validate(opened)
            if hash_fd(opened[1][-1])!=expected:raise ValueError("artifact after-read complete digest differs")
            validate(opened)
        finally:close(opened)
        public={k:v for k,v in item.items() if k!="download_url"}
        row={"official":public,"zip":expected,"path":str(path),"members":len(member_rows),"decoded_bytes":decoded,"full_entry_CRC_and_SHA256":True}
        rows.append(row);result["artifacts"]=rows
        save(out/(str(item["id"])+".members.json"),(json.dumps(member_rows,indent=2)+"\n").encode())
    physical_archive.close();physical_archive=None
    with physical_path.open("rb") as sync:os.fsync(sync.fileno())
    physical_open=owned_open(physical_path,512<<20)
    try:
        physical_pin=hash_fd(physical_open[1][-1])
        with os.fdopen(os.dup(physical_open[1][-1]),"rb") as stream,zipfile.ZipFile(stream) as exported:
            if exported.namelist()!=[r["exported_path"] for r in physical_rows]:raise ValueError("complete physical phase export inventory differs")
            for info,row in zip(exported.infolist(),physical_rows):
                check();digest=hashlib.sha256();length=0
                with exported.open(info) as entry:
                    while True:
                        check();part=entry.read(1<<20)
                        if not part:break
                        length+=len(part);digest.update(part)
                if length!=row["bytes"] or digest.hexdigest()!=row["sha256"] or info.CRC!=row["crc32"]:raise ValueError("complete physical phase export bytes/CRC differ")
        validate(physical_open)
        if hash_fd(physical_open[1][-1])!=physical_pin:raise ValueError("physical phase ZIP changed")
        validate(physical_open)
    finally:close(physical_open)
    physical_index=save(out/"physical-phase-index.json",(json.dumps(physical_rows,indent=2)+"\n").encode())
    result["physical_phase_export"]={"zip":physical_pin,"members":len(physical_rows),"index":physical_index,
                                     "scope":"complete original physical journals and plans; no replay or semantic qualification"}
    selected_path=out/"selected-complete-reports.zip"
    with zipfile.ZipFile(selected_path,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=3) as archive:
        for name,raw in sorted(selected.items()):
            check();info=zipfile.ZipInfo(name,(2026,12,3,0,0,0));info.create_system=3;info.external_attr=(stat.S_IFREG|0o600)<<16;info.compress_type=zipfile.ZIP_DEFLATED;archive.writestr(info,raw)
    sel=read(selected_path,64<<20)
    with zipfile.ZipFile(io.BytesIO(sel)) as archive:
        if archive.namelist()!=sorted(selected) or len(archive.infolist())!=len(selected):raise ValueError("selected report domain")
        for info in archive.infolist():
            check()
            if archive.read(info)!=selected[info.filename]:raise ValueError("selected complete report bytes/CRC")
    receipts_raw=(json.dumps(small_receipts,indent=2)+"\n").encode()
    receipt_pin=save(out/"original-small-receipts.json",receipts_raw)
    if read(pathlib.Path(__file__).absolute(),65536)!=own:raise ValueError("observer source changed")
    result.update(status="COMPLETE_TRANSPORT_READBACK",artifacts=rows,selected_reports={"path":str(selected_path),**pin(sel),"members":len(selected)},small_receipts={"path":str(out/"original-small-receipts.json"),**receipt_pin,"members":len(small_receipts)},decoded_bytes=all_decoded,elapsed_seconds=time.monotonic()-START)
    raw=(json.dumps(result,indent=2)+"\n").encode();save(out/"report.json",raw);check()
    print(json.dumps({"status":result["status"],"report":str(out/"report.json"),**pin(raw),"elapsed_seconds":time.monotonic()-START,"artifacts":len(rows),"small_receipts":len(small_receipts)}),flush=True);check()
except BaseException as error:
    message=("download request failed with status "+str(error.code)) if isinstance(error,urllib.error.HTTPError) else str(error)
    if "https://" in message or "http://" in message:message="network or input failure; private URL not exported"
    result.update(status="HOLD",error={"type":type(error).__name__,"message":message},elapsed_seconds=time.monotonic()-START)
    signal.setitimer(signal.ITIMER_REAL,0)
    if created:
        raw=(json.dumps(result,indent=2)+"\n").encode()
        fd=os.open(out/"failure.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            with os.fdopen(fd,"wb",closefd=False) as stream:stream.write(raw);stream.flush();os.fsync(fd)
        finally:os.close(fd)
    print(json.dumps({"status":"HOLD","error":result["error"],"output":str(out),"elapsed_seconds":time.monotonic()-START}),flush=True)
    raise RuntimeError(result["error"]["type"]+": "+message) from None
finally:
    signal.setitimer(signal.ITIMER_REAL,0)
    if physical_archive is not None:
        try:physical_archive.close()
        except BaseException:pass
