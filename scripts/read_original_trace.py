"""Read one complete fixed original trace through bounded official ZIP byte ranges."""
import hashlib,importlib.util,io,json,os,pathlib,re,signal,stat,time,urllib.error,urllib.parse,urllib.request,zipfile,zlib
REPO="TrillionniumFoundation/hepta-runtime"
RUN=47146611255
ART=15746757915
ZIP_BYTES=407549803
ZIP_SHA="98f475b683e645d508fa958098895e23a0aa954f0fc8e7d41d6cc8c5ebd74423"
TRACE="hia-common-stage/cold-execution/execution.trace"
TRACE_BYTES=12424823
TRACE_SHA="f96373e77ced5a9adbb229b64aa249786c1388447e46aec8358fb34c7e6e5e9f"
ENTRY="/home/runner/work/_temp/hia-common-toolchain/hia-cold"
PID=22878
START=time.monotonic()
DEADLINE=START+300
OUT=pathlib.Path(os.environ["RUNNER_TEMP"])/"r5-common-full-trace"
OUT.mkdir(mode=0o700)
report={"schema":"hia.fixed-original-cold-trace-complete-range-read.v1","passed":False,"original_run":RUN,"original_failure_retained":True,"original_product_executed":False,"budget_seconds":300,"whole_zip_redownloaded":False,"prior_whole_zip_readback_run":47155261350,"prior_whole_zip_readback_report":{"bytes":732815,"sha256":"9c61db57cd86a2cd86801ec0914b1d9edddcbb474ed5bba87cc7d5aba7d3b0a5"}}
def need(ok,why):
    if not ok:raise ValueError(why)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def check():need(time.monotonic()<DEADLINE,"same independent 300 second absolute deadline")
def alarm(signum,frame):raise TimeoutError("complete trace readback deadline")
signal.signal(signal.SIGALRM,alarm);signal.setitimer(signal.ITIMER_REAL,300)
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

class RangedZip(io.RawIOBase):
    def __init__(self,url):self.url=url;self.position=0;self.received=0;self.ranges=[];self.etag=None
    def readable(self):return True
    def seekable(self):return True
    def tell(self):return self.position
    def seek(self,offset,whence=0):
        need(whence in (0,1,2),"ZIP seek origin")
        point=offset if whence==0 else self.position+offset if whence==1 else ZIP_BYTES+offset
        need(0<=point<=ZIP_BYTES,"ZIP seek range");self.position=point;return point
    def read(self,size=-1):
        check()
        need(type(size) is int and size>=-1,"ZIP read extent")
        size=ZIP_BYTES-self.position if size==-1 else min(size,ZIP_BYTES-self.position)
        if size==0:return b""
        need(size<=16*1024**2 and self.received+size<=32*1024**2 and len(self.ranges)<64,"fixed byte range budget")
        start=self.position;end=start+size-1
        headers={"Range":"bytes="+str(start)+"-"+str(end),"Accept-Encoding":"identity","User-Agent":"hia-fixed-original-trace-readback"}
        if self.etag is not None:headers["If-Match"]=self.etag
        request=urllib.request.Request(self.url,headers=headers)
        with urllib.request.build_opener(NoRedirect).open(request,timeout=min(20,max(.001,DEADLINE-time.monotonic()))) as response:
            need(response.status==206,"official storage must return exact range")
            need(response.headers.get("Content-Range")=="bytes "+str(start)+"-"+str(end)+"/"+str(ZIP_BYTES),"exact original ZIP range response")
            need(response.headers.get("Content-Encoding") in (None,"identity"),"range transfer encoding")
            need(int(response.headers.get("Content-Length","-1"))==size,"range declared extent")
            etag=response.headers.get("ETag");need(isinstance(etag,str) and etag and "\r" not in etag and "\n" not in etag,"immutable range ETag")
            if self.etag is None:self.etag=etag
            need(etag==self.etag,"range object changed")
            raw=response.read(size+1)
        need(len(raw)==size,"complete original range extent")
        self.position+=size;self.received+=size;self.ranges.append({"offset":start,**pin(raw)})
        return raw
def diagnostic(raw):
    pending={};roots=[];calls=0;bad=[];terminals={};records=0;signals=0;executed=set();split=0
    for number,line in enumerate(raw.decode("ascii").splitlines(keepends=True),1):
        need(line.endswith("\n"),"complete raw trace line");line=line[:-1]
        match=re.fullmatch(r"(?:\[pid\s+)?([0-9]+)(?:\])?\s+(.+)",line);need(match is not None,"raw original trace grammar")
        pid,body=int(match[1]),match[2]
        resumed=re.fullmatch(r"<\.\.\. (execve|execveat) resumed>(.*)",body)
        if resumed:
            need(pid in pending and pending[pid][0]==resumed[1],"actual paired raw syscall")
            _,prefix,first_line=pending.pop(pid);body=prefix+resumed[2];split+=1
        else:first_line=number
        if body.startswith(("execve(","execveat(")):
            need(pid not in pending and pid not in terminals,"actual syscall process order")
            kind=body.split("(",1)[0]
            if body.endswith("<unfinished ...>"):
                pending[pid]=(kind,body[:-len("<unfinished ...>")],number);continue
            need(re.search(r"\)\s+=\s+(?:0|-1 [A-Z0-9_]+ \([^\n]*\))$",body),"actual complete syscall result")
            records+=1;executed.add(pid)
            if kind=="execve":roots.append({"pid":pid,"first_line":first_line,"last_line":number,"body":body})
            else:
                calls+=1
                if not(re.match(r'^execveat\([0-9]+, "", ',body) and re.search(r", AT_EMPTY_PATH\s*\)\s+=",body)):
                    bad.append({"pid":pid,"first_line":first_line,"last_line":number,"body":body,"body_pin":pin(body.encode("ascii"))})
        elif body.startswith("+++"):
            terminal=re.fullmatch(r"\+\+\+ (exited with ([0-9]+)|killed by [A-Z0-9]+(?: \(core dumped\))?) \+\+\+",body)
            need(terminal is not None and pid not in pending and pid not in terminals,"actual complete terminal")
            terminals[pid]=int(terminal[2]) if terminal[2] is not None else None
        else:need(body.startswith("--- SIG") and body.endswith(" ---"),"actual signal record");signals+=1
    need(not pending,"all actual split syscalls paired")
    return {"line_count":number,"complete_syscall_records":records,"execveat_count":calls,"split_calls":split,"root_calls":roots,"executed_processes":len(executed),"terminal_processes":len(terminals),"all_executed_processes_terminal":executed<=terminals.keys(),"expected_entry_terminal":terminals.get(PID),"signal_records":signals,"original_descriptor_predicate_failures":bad}
def main():
    meta=api("actions/artifacts/"+str(ART))
    need(meta["id"]==ART and meta["size_in_bytes"]==ZIP_BYTES and meta["digest"]=="sha256:"+ZIP_SHA and not meta["expired"],"fixed complete original artifact metadata")
    need(meta["workflow_run"]["id"]==RUN and meta["workflow_run"]["head_sha"]=="24ddfd69abe1e7376a5790c1946f90f78ff4e549","fixed original source run")
    stream=RangedZip(api("actions/artifacts/"+str(ART)+"/zip",True))
    with zipfile.ZipFile(stream) as archive:
        need(len(archive.infolist())==2226 and len(archive.namelist())==len(set(archive.namelist())),"same original complete central directory")
        member=archive.getinfo(TRACE);need(member.file_size==TRACE_BYTES and not member.is_dir() and not stat.S_ISLNK(member.external_attr>>16),"fixed ordinary original trace member")
        raw=archive.read(member)
        need(pin(raw)=={"bytes":TRACE_BYTES,"sha256":TRACE_SHA} and zlib.crc32(raw)==member.CRC,"complete original trace SHA/CRC/extent")
    (OUT/"execution.trace").write_bytes(raw)
    need(pin((OUT/"execution.trace").read_bytes())=={"bytes":TRACE_BYTES,"sha256":TRACE_SHA},"full retained original trace")
    report["range_readback"]={"zip_declared_bytes":ZIP_BYTES,"zip_declared_sha256":ZIP_SHA,"complete_trace":pin(raw),"crc32":format(member.CRC,"08x"),"transport_bytes":stream.received,"ranges":stream.ranges,"immutable_ETag":stream.etag,"official_artifact":meta}
    observer=pathlib.Path(__file__).with_name("original_trace_observer.py")
    need(pin(observer.read_bytes())=={"bytes":16024,"sha256":"f44cb510253ba5c7491ece4fcc8efee0649cfa235435de723866177e9f99fd90"},"complete exact original observer")
    spec=importlib.util.spec_from_file_location("original_trace_observer",observer);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    try:
        original=module.trace_summary(OUT/"execution.trace",ENTRY,expected_pid=PID)
        report["actual_original_parser"]={"returned":original,"error":None}
    except BaseException as error:
        report["actual_original_parser"]={"returned":None,"error":{"type":type(error).__name__,"message":str(error)}}
    report["full_stream_diagnostic"]=diagnostic(raw)
    report["passed"]=True
try:
    main();check()
    report["elapsed_seconds"]=time.monotonic()-START
    result=(json.dumps(report,sort_keys=True,ensure_ascii=True)+"\n").encode()
    with (OUT/"readback.json").open("xb") as f:f.write(result);f.flush();os.fsync(f.fileno())
    check();need((OUT/"readback.json").read_bytes()==result,"complete diagnostic report")
    summary={"passed":True,"report":pin(result),"elapsed_seconds":report["elapsed_seconds"],"complete_trace":report["range_readback"]["complete_trace"],"transport_bytes":report["range_readback"]["transport_bytes"],"range_count":len(report["range_readback"]["ranges"]),"actual_original_parser":report["actual_original_parser"],"diagnostic":{k:v for k,v in report["full_stream_diagnostic"].items() if k!="original_descriptor_predicate_failures"},"descriptor_failure_count":len(report["full_stream_diagnostic"]["original_descriptor_predicate_failures"]),"descriptor_failure_examples":report["full_stream_diagnostic"]["original_descriptor_predicate_failures"][:32]}
    print("ORIGINAL_FULL_TRACE_READBACK "+json.dumps(summary,sort_keys=True),flush=True);check()
except BaseException as error:
    report.update(passed=False,error={"type":type(error).__name__,"detail":re.sub(r"https?://[^\s]+","<redacted-url>",str(error))[:1200]},elapsed_seconds=time.monotonic()-START)
    signal.setitimer(signal.ITIMER_REAL,0)
    (OUT/"terminal-hold.json").write_text(json.dumps(report,sort_keys=True)+"\n")
    print("ORIGINAL_FULL_TRACE_HOLD "+json.dumps({"error":report["error"],"elapsed_seconds":report["elapsed_seconds"]},sort_keys=True),flush=True)
    raise SystemExit(1)
finally:
    signal.setitimer(signal.ITIMER_REAL,0)
