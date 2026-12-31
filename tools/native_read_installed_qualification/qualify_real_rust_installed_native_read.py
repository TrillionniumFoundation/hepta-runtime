#!/usr/bin/env python3
"""Bounded real Rust stdio MCP qualification for a pinned NativeRead source pair."""
import base64, hashlib, json, os, pathlib, queue, re, signal, stat, subprocess, sys, threading, time, traceback

SCHEMA="hepta.audit.real-rust-installed-native-read-mcp.v1"
AUTHORITY_SCHEMA_KEYS={"host","ssh_target","remote_state_dir","execution_mode","controller_state_dir","worker_state_root"}
NATIVE_LIMITS={"native_process_seconds":3,"wall_seconds":20,"cleanup_seconds":3,"CPU_seconds":10,"address_bytes":2147483648,"stack_bytes":8388608,"core_bytes":0,"file_bytes":67112960,"output_bytes":8388608,"stderr_bytes":65536,"request_bytes":524288,"nofile":"inherit-and-check"}
MAX_FRAME=16<<20
def require(x,m):
    if not x: raise RuntimeError(m)
def sha(x): return hashlib.sha256(x).hexdigest()
def wire(x): return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def canonical(x): return wire(x)+b"\n"
def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,"duplicate JSON key")
        d[k]=v
    return d
def decode(raw): return json.loads(raw,object_pairs_hook=unique)
def identity(s):
    return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def read_file(path,cap=4<<20):
    p=pathlib.Path(path)
    require(p.is_absolute() and str(p)==os.path.normpath(str(p)),"noncanonical local file")
    for q in [p.parent,*p.parent.parents]:
        require(not q.is_symlink(),"symlink file parent")
    fd=os.open(p,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size<=cap,"file type/link/size")
        chunks=[];count=0
        while True:
            v=os.read(fd,min(65536,cap+1-count))
            if not v: break
            chunks.append(v);count+=len(v);require(count<=cap,"file read cap")
        raw=b"".join(chunks)
        require(identity(before)==identity(os.fstat(fd))==identity(os.lstat(p)),"file changed during read")
        return raw,identity(before)
    finally: os.close(fd)
def pinned(row,cap=4<<20):
    raw,ident=read_file(row["path"],cap)
    require(len(raw)==row["bytes"] and sha(raw)==row["sha256"],"pinned input differs: "+row["path"])
    return raw,ident
def save(path,raw,mode=0o600):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC|os.O_NOFOLLOW,mode);primary=None
    try:
        view=memoryview(raw)
        while view:
            count=os.write(fd,view);require(count>0,"private output write made no progress");view=view[count:]
        os.fchmod(fd,mode);os.fsync(fd)
    except BaseException as error:
        primary=error;raise
    finally:
        try:os.close(fd)
        except BaseException as error:
            if primary is None:
                error.add_note("output close");raise
            primary.add_note("output close: "+repr(error))
    got,ident=read_file(str(path),max(len(raw),1))
    require(got==raw,"published bytes differ")
    return {"path":str(path),"bytes":len(raw),"sha256":sha(raw),"mode":stat.S_IMODE(ident[2])}
def run_git(root,args):
    v=subprocess.run(["/usr/bin/git","--no-optional-locks","-C",root,*args],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False,env={**os.environ,"GIT_OPTIONAL_LOCKS":"0"})
    require(v.returncode==0,"git read failed: "+str(args)+": "+v.stderr[-2048:].decode(errors="replace"))
    return v.stdout
def require_closed_source_tree(root,tracked):
    root=pathlib.Path(root);expected_files=set(tracked);expected_dirs={""}
    for name in expected_files:
        parent=pathlib.PurePosixPath(name).parent
        while str(parent)!=".":
            expected_dirs.add(str(parent));parent=parent.parent
    actual=set()
    def walk_error(error): raise error
    for directory,dirs,files in os.walk(root,topdown=True,followlinks=False,onerror=walk_error):
        relative=pathlib.Path(directory).relative_to(root).as_posix()
        if relative==".": relative=""
        require(relative in expected_dirs,"untracked source directory: "+relative)
        for name in list(dirs):
            path=pathlib.Path(directory)/name
            require(not path.is_symlink(),"source directory symlink: "+str(path))
            if relative=="" and name==".git":
                require(path.is_dir(),"original Git metadata is not a directory");dirs.remove(name);continue
            rel=(pathlib.PurePosixPath(relative)/name).as_posix()
            require(rel in expected_dirs,"untracked or ignored source directory: "+rel)
        for name in files:
            path=pathlib.Path(directory)/name
            rel=(pathlib.PurePosixPath(relative)/name).as_posix()
            require(rel in expected_files,"untracked or ignored source file: "+rel)
            require(not path.is_symlink(),"source file symlink: "+rel)
            actual.add(rel)
    require(actual==expected_files,"complete source pathname set differs")

def source_snapshot(row):
    root=pathlib.Path(row["path"])
    require(root.is_dir() and not root.is_symlink(),"source root type")
    head=run_git(str(root),["rev-parse","HEAD"]).decode().strip()
    tree=run_git(str(root),["rev-parse","HEAD^{tree}"]).decode().strip()
    require(head==row["commit"] and tree==row["tree"],"source Git head/tree differs")
    status_raw=run_git(str(root),["status","--porcelain=v1","-z","--untracked-files=all"])
    require(status_raw==b"","source has uncommitted content")
    raw=run_git(str(root),["ls-tree","-rz","--full-tree","HEAD"])
    records=[];total=0
    for record in raw.split(b"\0"):
        if not record: continue
        meta,name=record.split(b"\t",1);mode,kind,blob=meta.split(b" ")
        require(kind==b"blob" and mode in (b"100644",b"100755"),"source includes unsupported entry")
        rel=name.decode("utf-8")
        p=pathlib.PurePosixPath(rel)
        require(not p.is_absolute() and ".." not in p.parts,"source traversal")
        data,physical=read_file(str(root/p),1<<30)
        actual=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
        require(actual==blob.decode(),"source blob differs: "+rel)
        require(bool(physical[2]&0o111)==(mode==b"100755"),"source executable mode differs: "+rel)
        records.append({"path":rel,"mode":mode.decode(),"blob":actual,"bytes":len(data),"sha256":sha(data),"physical":physical})
        total+=len(data)
    require(len(records)==row["file_count"],"source file count differs")
    require_closed_source_tree(root,[record["path"] for record in records])
    return {"commit":head,"tree":tree,"file_count":len(records),"file_bytes":total,"manifest":records,"manifest_sha256":sha(canonical(records))}
def pin_binary(row,path):
    raw,physical=pinned(row,1<<30)
    require(raw[:4]==b"\x7fELF","Rust runtime is not ELF")
    published=save(path,raw,0o500)
    return published,physical
class RpcError(RuntimeError):
    def __init__(self,value):
        self.value=value
        super().__init__("JSON-RPC error: "+json.dumps(value,ensure_ascii=False))
class Mcp:
    def __init__(self,binary,cfg,out,session):
        self.out=out;self.session=session;self.sequence=0;self.pending=None;self.closed=False
        self.stderr_path=out/(session+".stderr")
        self.stderr=open(self.stderr_path,"xb",buffering=0)
        self.transcript=open(out/(session+".jsonl"),"xb",buffering=0)
        self.lines=queue.Queue(maxsize=64)
        self.p=subprocess.Popen([binary,"mcp","--runtime-config",cfg,"--runtime-private-config-receipt","--path",str(out)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.stderr,bufsize=0,start_new_session=True,env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"})
        self.pid=self.p.pid
        self.reader_error=None
        def reader():
            try:
                while True:
                    raw=self.p.stdout.readline(MAX_FRAME+1)
                    if not raw: self.lines.put(None);break
                    require(raw.endswith(b"\n") and len(raw)<=MAX_FRAME,"MCP response frame exceeded fixed bound")
                    self.lines.put(raw)
            except BaseException as exc:
                self.reader_error=repr(exc);self.lines.put(None)
        self.thread=threading.Thread(target=reader,daemon=True);self.thread.start()
        try:
            value=self.request("initialize",{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"hepta-native-read-real-rust-a79e","version":"1"}})
            require(isinstance(value,dict) and isinstance(value.get("protocolVersion"),str),"MCP initialization incomplete")
            self.negotiated=value["protocolVersion"]
            self.send({"jsonrpc":"2.0","method":"notifications/initialized","params":{}})
        except BaseException:
            self.close();raise
    @staticmethod
    def write_all(stream,raw):
        view=memoryview(raw)
        while view:
            count=stream.write(view)
            require(count is not None and count>0,"MCP stream write made no progress")
            view=view[count:]
    def record(self,direction,value):
        self.write_all(self.transcript,canonical({"at_ns":time.monotonic_ns(),"direction":direction,"message":value}))
    def send(self,value):
        self.record("send",value);self.write_all(self.p.stdin,wire(value)+b"\n");self.p.stdin.flush()
    def request(self,method,params):
        require(self.pending is None,"overlapping MCP request")
        self.sequence+=1;seq=self.sequence;self.pending=seq
        self.send({"jsonrpc":"2.0","id":seq,"method":method,"params":params})
        end=time.monotonic()+120
        try:
            for _ in range(64):
                remaining=end-time.monotonic()
                require(remaining>0,"MCP original request observation deadline exceeded; outcome unknown")
                try: raw=self.lines.get(timeout=remaining)
                except queue.Empty: raise RuntimeError("MCP request timed out; original outcome remains unknown")
                require(raw is not None,"MCP EOF: "+str(self.reader_error))
                response=decode(raw);self.record("receive",response)
                if response.get("id")!=seq:
                    require("id" not in response and "method" in response,"MCP response belongs to another request")
                    continue
                if "error" in response: raise RpcError(response["error"])
                require("result" in response,"MCP response lacks result")
                return response["result"]
            raise RuntimeError("MCP notification count exceeded original bound")
        finally: self.pending=None
    def call(self,name,args):
        result=self.request("tools/call",{"name":name,"arguments":args})
        require(result.get("isError") is not True,"MCP tool error: "+json.dumps(result,ensure_ascii=False)[:2048])
        value=result.get("structuredContent")
        if value is None:
            texts=[b["text"] for b in result.get("content",[]) if b.get("type")=="text"]
            require(len(texts)==1,"MCP tool did not provide one structured response")
            value=decode(texts[0])
        require(isinstance(value,dict),"MCP tool response type")
        return value
    def close(self):
        if self.closed: return None
        self.closed=True;actions=[];ended=False
        try:
            if self.p.stdin: self.p.stdin.close()
            try: self.p.wait(timeout=10);ended=True;actions.append("stdin_eof")
            except subprocess.TimeoutExpired:
                actions.append("SIGTERM");self.p.terminate()
                try: self.p.wait(timeout=10);ended=True
                except subprocess.TimeoutExpired:
                    actions.append("SIGKILL");self.p.kill();self.p.wait(timeout=10);ended=True
            self.thread.join(timeout=3)
            require(ended and not self.thread.is_alive(),"MCP process/output owner did not close")
        finally:
            for stream in (self.stderr,self.transcript):
                try: stream.flush();os.fsync(stream.fileno())
                finally: stream.close()
        logs={}
        for name,path in (("stderr",self.stderr_path),("transcript",self.out/(self.session+".jsonl"))):
            raw,physical=read_file(str(path),64<<20)
            logs[name]={"path":str(path),"bytes":len(raw),"sha256":sha(raw),"physical":physical}
        return {"pid":self.pid,"returncode":self.p.returncode,"actions":actions,"reader_closed":not self.thread.is_alive(),"logs":logs}
INSTALLED_SUCCESS_PROFILE="same-boot-native-read-system-manager-installed-gateway-success-development-v1"
INSTALLED_SUCCESS_SCOPE="system-manager-installed-gateway-success-v1"
SUCCESS_COMPILER="b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"
SUCCESS_SOURCE="794c8001fc6c26d8f3c0184d61ecac36ab4ac5bbeefcc986713a727c1bb2e632"
SUCCESS_IMAGE="1be709704664768c64d5ae4e5b27e24b8020bc05be95cba7399ec6a6a5c2d872"

def installed_terminal_selection(value):
    require(type(value) is dict and set(value)=={"profile","manifest","manifest_sha256"} and
            value["profile"]==INSTALLED_SUCCESS_PROFILE,"explicit installed native Read success profile required")
    path=value["manifest"]
    require(type(path) is str and path.startswith("/") and path!="/" and
            all(p not in ("",".","..") for p in path.split("/")[1:]),"canonical installed terminal locator required")
    require(type(value["manifest_sha256"]) is str and re.fullmatch("[0-9a-f]{64}",value["manifest_sha256"]) is not None and
            value["manifest_sha256"]!="0"*64,"complete installed terminal pin required")
    return value

def installed_terminal_capture(owner,config):
    required={"schema","owner_key","job_id","authority","tool","transport_arguments","prepared","capture",
              "lease_subject","ledger","terminal","manager_scope"}
    require(type(owner) is dict and set(owner)==required and owner["manager_scope"]==INSTALLED_SUCCESS_SCOPE,
            "closed installed native Read owner required")
    selection=installed_terminal_selection(config["hia_worker_terminal"])
    capture=owner["terminal"]
    require(type(capture) is dict and set(capture)=={"selection","manifest_json"} and capture["selection"]==selection,
            "original installed terminal selection differs")
    raw=capture["manifest_json"]
    require(type(raw) is str and 0<len(raw.encode())<=65536 and sha(raw.encode())==selection["manifest_sha256"],
            "complete installed terminal manifest capture differs")
    manifest=decode(raw)
    required={"schema","profile","compiler_sha256","policy_source","policy_image","compiler_input",
              "compiler_output","compiler_receipt","manager_installation","cold_qualified","whole_stack_closure"}
    require(type(manifest) is dict and set(manifest)==required and canonical(manifest)==raw.encode() and
            manifest["schema"]=="hepta.hia.worker-terminal-success-native-manifest.v1" and
            manifest["profile"]==INSTALLED_SUCCESS_PROFILE and manifest["compiler_sha256"]==SUCCESS_COMPILER and
            manifest["cold_qualified"] is False and manifest["whole_stack_closure"] is False,
            "installed success manifest domain differs")
    paths={selection["manifest"]}
    for name in ("policy_source","policy_image","compiler_input","compiler_output","compiler_receipt","manager_installation"):
        row=manifest[name]
        require(type(row) is dict and set(row)=={"path","sha256"},"closed installed success member pin required")
        path=row["path"]
        require(type(path) is str and path.startswith("/") and path!="/" and
                all(p not in ("",".","..") for p in path.split("/")[1:]) and path not in paths,
                "installed success member locators overlap or differ")
        paths.add(path)
        require(type(row["sha256"]) is str and re.fullmatch("[0-9a-f]{64}",row["sha256"]) is not None and
                row["sha256"]!="0"*64,"installed success member identity differs")
    require(manifest["policy_source"]["sha256"]==manifest["compiler_input"]["sha256"]==SUCCESS_SOURCE and
            manifest["policy_image"]["sha256"]==SUCCESS_IMAGE,"fixed native success source or image differs")
    return manifest

def owner_key(tool,args):
    d=sha(wire({"tool":tool,"arguments":args}))
    return "hia-agent-"+sha(wire({"tool":tool,"readonly_request_sha256":d}))
def read_owner(config,tool,args,authority,output,label,required=True):
    key=owner_key(tool,args)
    path=pathlib.Path(config["state_dir"])/"hia-worker-release-owners"/(key+".json")
    if not path.exists():
        require(not required,"Rust did not retain the original owner")
        return {"owner_key":key,"present":False}
    raw,physical=read_file(str(path))
    owner=decode(raw)
    require(raw==wire(owner),"Rust original owner is not canonical")
    require(owner["schema"]=="hepta.hia.worker-release-request-owner.v2","wrong Rust owner schema")
    require(owner["owner_key"]==key and owner["tool"]==tool and owner["transport_arguments"]==args,"Rust owner request changed")
    require(owner["authority"]==authority,"actual Rust Authority differs from expected binding")
    profile=config["hia_native_read"]
    prepared=owner["prepared"];worker=prepared["worker"]
    require(prepared["profile"]==profile,"Rust captured another profile")
    require(set(worker)=={"schema","tool","arguments","request_sha256","profile_sha256","catalog_sha256"},"Rust worker body is not closed")
    require(worker["tool"]==tool and worker["arguments"]==args,"Rust worker body differs")
    body={"schema":"hia-agent-worker-request-v1","tool":tool,"arguments":args,"catalog_sha256":profile["identity"]["catalog_sha256"],"profile_sha256":sha(wire(profile))}
    require({k:worker[k] for k in body}==body and worker["request_sha256"]==sha(wire(body)),"Rust worker request digest differs")
    lease=owner["lease_subject"]
    require(lease["authority_sha256"]==sha(wire(authority)) and lease["subject_sha256"]==profile["selection"]["subject"]["sha256"],"Rust lease authority/subject differs")
    installed_terminal_capture(owner,config)
    params=prepared["params"];capture=owner["capture"]
    require(capture["subject_sha256"]==profile["selection"]["subject"]["sha256"] and capture["profile_json"].encode()==wire(profile),"Rust captured subject/profile differs")
    entry=decode(capture["entry_json"])
    require(capture["entry_json"].encode()==wire(entry),"Rust captured entry is not canonical")
    require(params["stdin"].encode()==canonical(worker),"Rust process stdin differs from complete original worker body")
    require(params["executable"]==entry["argv"][0] and params["args"]==entry["argv"][1:],"Rust process argv differs from retained native entry")
    require(params["host"]==authority["host"] and params["cwd"]==authority["worker_state_root"] and params["idempotency_key"]==key and params["timeout_seconds"]==20,"Rust process namespace/original time budget differs")
    require(params["cpu_quota_percent"]==100 and params["memory_max_bytes"]==2147483648 and params["nice"]==0,"Rust original process limits differ")
    require(params["env"]=={"PATH":"","LANG":"C","LC_ALL":"C","TZ":"UTC"},"Rust native entry environment differs")
    copy=save(output/(label+".owner.json"),raw)
    leasepath=path.with_name(key+".lease.json")
    boundraw,boundphysical=read_file(str(leasepath))
    bound=decode(boundraw)
    require(bound["schema"]=="hepta.hia.worker-release-bound-owner.v2" and bound["owner_key"]==key and bound["job_id"]==owner["job_id"] and bound["authority_sha256"]==lease["authority_sha256"] and bound["subject_sha256"]==lease["subject_sha256"],"Rust retained lease differs")
    leasecopy=save(output/(label+".lease.json"),boundraw)
    return {"owner_key":key,"present":True,"job_id":owner["job_id"],"request_sha256":worker["request_sha256"],"owner":copy,"owner_physical":physical,"lease":leasecopy,"lease_physical":boundphysical,"authority_sha256":lease["authority_sha256"]}
def content(result,reference):
    require(set(result)=={"artifact","encoding","content","next_cursor"} and result["artifact"]==reference,"native content result identity/schema")
    require(isinstance(result["content"],str),"native content type")
    require(result["next_cursor"] is None or isinstance(result["next_cursor"],str) and 0<len(result["next_cursor"])<=512,"native cursor type/bound")
    if result["encoding"]=="utf8": raw=result["content"].encode()
    else:
        require(result["encoding"]=="base64","native content encoding")
        raw=base64.b64decode(result["content"],validate=True)
    return raw,result["next_cursor"],result["encoding"]
def observe_tool(mcp,args,case,config,authority,output,report,expected="completed"):
    start=time.monotonic();observations=[]
    for _ in range(32):
        value=mcp.call("hia_read",args);observations.append(value)
        require(value.get("contract_version")=="hepta.hia.agent-native.v1","native contract version differs")
        state=value.get("status")
        if state in ("completed","rejected"): break
        require(state in ("accepted","unknown"),"unexpected native status")
        require(state!="unknown","original native request uncertain; preserved without relaunch")
        require(time.monotonic()-start<120,"original native request remains pending")
        time.sleep(0.1)
    else: raise RuntimeError("original native request observation count exceeded")
    save(output/(case+".observations.json"),canonical(observations))
    require(value["status"]==expected,"actual native request did not reach expected terminal: "+json.dumps(value,ensure_ascii=False)[:2048])
    owner=read_owner(config,"hia_read",args,authority,output,case)
    require(value["request_id"]=="hia_"+owner["request_sha256"],"Rust response did not bind the original worker request")
    row={"name":case,"status":value["status"],"elapsed_seconds":time.monotonic()-start,"observation_count":len(observations),"request_id":value["request_id"],"rust_owner":owner}
    report["cases"].append(row)
    return value,owner
def artifact_input(row):
    require(set(row)>= {"reference","payload"},"artifact input missing")
    raw,_=pinned(row["payload"],4<<20);ref=row["reference"]
    require(set(ref)=={"id","sha256","uri"} and ref["sha256"]==sha(raw),"artifact content pin differs")
    return ref,raw

def main():
    input_path=os.environ["HEPTA_REAL_RUST_NATIVE_READ_INPUT"]
    input_raw,_=read_file(input_path,1<<20);cfg=decode(input_raw)
    require(cfg["schema"]==SCHEMA+".input","input schema")
    out=pathlib.Path(cfg["output"]);out.mkdir(mode=0o700,parents=False,exist_ok=False)
    report={"schema":SCHEMA,"passed":False,"started_ns":time.monotonic_ns(),"cases":[],"sessions":[],"qualification_scope":"real Rust stdio installed NativeRead content/original-owner/reopen; installed success custody and released lease require separate original observation","full_product_qualified":False}
    active=None;before=None;binaryrow=None;binaryphysical=None;input_pins=[]
    try:
        save(out/"INPUT.json",input_raw)
        runtime_raw,runtime_physical=pinned(cfg["runtime_config"])
        runtime=decode(runtime_raw);authority_raw,auth_physical=pinned(cfg["expected_authority"])
        authority=decode(authority_raw)
        require(set(authority)==AUTHORITY_SCHEMA_KEYS and authority_raw==wire(authority),"authority input is not exact canonical six-field binding")
        require(runtime["state_dir"]==authority["controller_state_dir"],"controller state root differs")
        profile=runtime["hia_native_read"];host=runtime["hosts"][profile["host"]]
        actual_binding={"host":profile["host"],"ssh_target":host["ssh_target"],"remote_state_dir":host["remote_state_dir"],"execution_mode":host["execution_mode"],"controller_state_dir":runtime["state_dir"],"worker_state_root":profile["state_root"]}
        require(actual_binding==authority,"runtime config authority differs")
        require(profile["schema"]=="hepta.hia.native-read-operator-profile.v2" and profile["implementation"]=="native-hia-read" and profile["artifact_roots"]==[] and profile["limits"]==NATIVE_LIMITS,"native profile original limits/schema differ")
        require(profile["selection"]["profile"]=="linux-x86_64-native-read-word-declared-operator-snapshot-v2" and "evidence_domain" in profile["selection"],"declared native selection required")
        require(runtime.get("hia_worker") is None,"legacy worker conflicts with actual NativeRead")
        installed_terminal_selection(runtime.get("hia_worker_terminal"))
        require(cfg["binary"]["source_commit"]==cfg["runtime_source"]["commit"] and cfg["binary"]["source_tree"]==cfg["runtime_source"]["tree"],"binary source-pair association differs")
        receipt_raw,receipt_physical=pinned(cfg["build_receipt"],4<<20)
        save(out/"BUILD_RECEIPT.json",receipt_raw)
        source_receipt=decode(receipt_raw)
        require(source_receipt.get("passed") is True,"original build receipt did not pass")
        binaryrow,binaryphysical=pin_binary(cfg["binary"],out/"hepta-runtime-executed")
        binary_pinned_physical=read_file(binaryrow["path"],1<<30)[1]
        input_pins=[(cfg["runtime_config"],runtime_physical),(cfg["expected_authority"],auth_physical),(cfg["build_receipt"],receipt_physical)]
        before={name:source_snapshot(cfg[name+"_source"]) for name in ("core","runtime")}
        for name,value in before.items(): save(out/(name+"-source-before.json"),canonical(value))
        refs={};payloads={}
        for name in ("text","binary"): refs[name],payloads[name]=artifact_input(cfg["artifacts"][name])
        require(len(payloads["text"])>512 and b"\x00" in payloads["binary"],"original pagination/binary controls absent")
        cat=profile["identity"]["catalog_sha256"]
        def args(name,cursor=None):
            x={"catalog_sha256":cat,"artifact":refs[name],"max_bytes":512}
            if cursor is not None: x["cursor"]=cursor
            return x
        active=Mcp(binaryrow["path"],cfg["runtime_config"]["path"],out,"first")
        tools=active.request("tools/list",{})
        names=[x["name"] for x in tools["tools"]]
        require(len(names)==len(set(names)) and "hia_read" in names and "hia_resource_read" not in names,"public native tool routing differs")
        save(out/"tools-list.json",canonical(tools))
        value,first_owner=observe_tool(active,args("text"),"text-first",runtime,authority,out,report)
        part,cursor,encoding=content(value["result"],refs["text"])
        require(encoding=="utf8" and cursor is not None and payloads["text"].startswith(part),"first native page differs")
        chunks=[part];seen={cursor};first_result=value["result"]
        report["sessions"].append(active.close());active=None
        active=Mcp(binaryrow["path"],cfg["runtime_config"]["path"],out,"reopened")
        value,reopened_owner=observe_tool(active,args("text"),"text-same-request-after-rust-restart",runtime,authority,out,report)
        require(value["result"]==first_result and first_owner["job_id"]==reopened_owner["job_id"] and first_owner["owner"]["sha256"]==reopened_owner["owner"]["sha256"] and first_owner["owner_physical"]==reopened_owner["owner_physical"],"Rust restart replaced original request owner or output")
        page=1
        while cursor is not None:
            require(page<=16,"original native finite pagination bound")
            value,_=observe_tool(active,args("text",cursor),"text-page-"+str(page),runtime,authority,out,report)
            chunk,next_cursor,encoding=content(value["result"],refs["text"])
            require(chunk and encoding=="utf8" and (next_cursor is None or next_cursor not in seen),"native cursor did not advance")
            chunks.append(chunk)
            if next_cursor is not None: seen.add(next_cursor)
            cursor=next_cursor;page+=1
        require(b"".join(chunks)==payloads["text"],"recovered native text differs from actual stored payload")
        value,_=observe_tool(active,args("binary"),"binary",runtime,authority,out,report)
        raw,cursor,encoding=content(value["result"],refs["binary"])
        require(raw==payloads["binary"] and cursor is None and encoding=="base64","native binary content differs")
        resource_args={"uri":refs["binary"]["uri"],"max_bytes":65536}
        resource_start=time.monotonic();resources=[]
        for _ in range(32):
            try:
                value=active.request("resources/read",{"uri":refs["binary"]["uri"]});resources.append(value);break
            except RpcError as exc:
                resources.append({"error":exc.value})
                data=exc.value.get("data")
                require(isinstance(data,dict) and data.get("status")=="accepted" and time.monotonic()-resource_start<120,"actual native resource read failed; original retained")
                time.sleep(0.1)
        else: raise RuntimeError("original resource remains pending")
        require(len(value["contents"])==1 and value["contents"][0]["uri"]==refs["binary"]["uri"],"MCP resource selected another URI")
        resource=decode(value["contents"][0]["text"]);data,cursor,encoding=content(resource,refs["binary"])
        require(data==payloads["binary"] and cursor is None and encoding=="base64","MCP native resource bytes differ")
        resource_owner=read_owner(runtime,"hia_resource_read",resource_args,authority,out,"resource")
        save(out/"resource.observations.json",canonical(resources))
        report["cases"].append({"name":"resource","status":"completed","elapsed_seconds":time.monotonic()-resource_start,"observation_count":len(resources),"rust_owner":resource_owner})
        absent={"id":"native-read-missing","sha256":"0"*64,"uri":"hia://artifacts/native-read-missing"}
        missing={"catalog_sha256":cat,"artifact":absent,"max_bytes":512}
        missing_value,_=observe_tool(active,missing,"missing-artifact",runtime,authority,out,report,expected="rejected")
        require(isinstance(missing_value.get("error",{}).get("code"),str) and missing_value["error"]["code"],"missing artifact rejection lacks code")
        report["sessions"].append(active.close());active=None
        require(all(r["returncode"]==0 and r["actions"]==["stdin_eof"] and r["reader_closed"] for r in report["sessions"]),"Rust MCP required forced shutdown")
        report["text_content"]={"bytes":len(payloads["text"]),"sha256":sha(payloads["text"]),"pages":page}
        report["binary_content"]={"bytes":len(payloads["binary"]),"sha256":sha(payloads["binary"])}
        report["actual_rust_owner_capture_observed"]=True
        report["same_request_same_owner_after_rust_restart"]=True
        report["passed"]=True
    except BaseException as exc:
        report["failure"]={"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc()}
    finally:
        if active is not None:
            try: report["sessions"].append(active.close())
            except BaseException as exc: report["cleanup_failure"]=repr(exc);report["passed"]=False
        try:
            if before is not None:
                after={name:source_snapshot(cfg[name+"_source"]) for name in ("core","runtime")}
                for name,value in after.items(): save(out/(name+"-source-after.json"),canonical(value))
                require(before==after,"complete source contents or physical identity changed")
                report["complete_source_pair_unchanged"]=True
            for row,physical in input_pins:
                _,after=pinned(row);require(after==physical,"original pinned input physical identity changed")
            if binaryrow is not None:
                _,after=pinned(binaryrow,1<<30)
                require(after==binary_pinned_physical,"executed binary physical identity changed")
                _,source_after=pinned(cfg["binary"],1<<30);require(source_after==binaryphysical,"original built binary changed")
        except BaseException as exc: report["final_closure_failure"]=repr(exc);report["passed"]=False
        report["binary"]=binaryrow
        report["elapsed_seconds"]=(time.monotonic_ns()-report["started_ns"])/1e9
        report["finished_ns"]=time.monotonic_ns()
        result=save(out/"REPORT.json",canonical(report))
        print(json.dumps({"report":result,"passed":report["passed"],"cases":len(report["cases"]),"elapsed_seconds":report["elapsed_seconds"]},sort_keys=True),flush=True)
    return 0 if report["passed"] else 1
if __name__=="__main__": raise SystemExit(main())
