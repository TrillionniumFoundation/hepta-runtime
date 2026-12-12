"""Bind an independent Runtime six-owner metadata run; no tests, build, native or SSH."""
from __future__ import annotations
import ast,base64,hashlib,json,os,platform,re,shutil,stat,subprocess,sys,time,traceback,urllib.request
from pathlib import Path,PurePosixPath
BASE="93269cf7e158d4dd51125c3cee5929af6e3d32d7"
TREE="8f8f47c9442139993cadd224dd5cd00bb90cecc7"
CONTROLLER_PARENT="b498d8a55d6606508460f396bf56348674404731"
PRODUCER="04874475c36ef4548f99bbb9c6948d3bc3e7c0a5"
PRODUCER_TREE="146b81935adce50218282855464ccdf1cb8f92ec"
PAYLOAD_BLOB="b09ff3183b24a8302dcfe206053bc037d9482ec9"
PAYLOAD_SHA="a249c23a86c0236117e031f336ed11fe91340221b2ca2ef0ff0c57cb08111041"
PAYLOAD_SIZE=199488
BASE_MAP_SHA="65dc0f89da37dba0e40e571aa7edea1cee451713915b9cab4205652fe301d557"
BASE_MAP_SIZE=1490337
START=time.monotonic();DEADLINE=START+60.0;OUT=None;COMMANDS=[]
os.umask(0o022)
def require(ok,message):
    if not ok:raise ValueError(message)
def sha(data):return hashlib.sha256(data).hexdigest()
def blob(data):return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
def wire(value):return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def remaining(cap=10):
    value=min(cap,DEADLINE-time.monotonic())
    require(value>0,"preparation 60-second deadline exhausted")
    return value
def create(path,data):
    path=Path(path);path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with path.open("xb") as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
def regular(path,limit=16*1024*1024):
    remaining();path=Path(path);before=path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid==os.geteuid() and before.st_nlink==1
        and not before.st_mode&0o022 and before.st_size<=limit,"owned bounded ordinary input required: "+str(path))
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),"rb") as stream:
        opened=os.fstat(stream.fileno());data=stream.read(limit+1);after=os.fstat(stream.fileno())
    final=path.lstat()
    state=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mode,s.st_uid,s.st_nlink,s.st_mtime_ns,s.st_ctime_ns)
    require(state(before)==state(opened)==state(after)==state(final) and len(data)==before.st_size,
        "input changed during original read: "+str(path))
    return data,before
def identity(path):
    invocation=Path(path).absolute();resolved=invocation.resolve(strict=True)
    require(stat.S_ISREG(resolved.stat().st_mode),"tool must be regular")
    raw=resolved.read_bytes()
    return {"invocation":str(invocation),"resolved":str(resolved),"bytes":len(raw),"sha256":sha(raw)}
def artifact(path):
    data=Path(path).read_bytes()
    return {"path":str(path),"bytes":len(data),"sha256":sha(data)}
def safe(value):
    path=PurePosixPath(value)
    require(type(value) is str and value and "\0" not in value and "\\" not in value
        and not path.is_absolute() and path.as_posix()==value
        and all(p not in ("",".","..",".git") for p in path.parts),"invalid source member")
    return value
def command(argv,cwd,env):
    remaining();number=len(COMMANDS);limit=remaining(10);started=time.monotonic()
    try:
        result=subprocess.run([str(x) for x in argv],cwd=cwd,env=env,stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=limit)
    except subprocess.TimeoutExpired as error:
        create(OUT/("command-%02d.stdout.partial"%number),error.output if error.output is not None else b"")
        create(OUT/("command-%02d.stderr.partial"%number),error.stderr if error.stderr is not None else b"")
        COMMANDS.append({"argv":[str(x) for x in argv],"cap_seconds":limit,"timed_out":True,
            "stdout_available":error.output is not None,"stderr_available":error.stderr is not None})
        raise
    stdout=OUT/("command-%02d.stdout"%number);stderr=OUT/("command-%02d.stderr"%number)
    create(stdout,result.stdout);create(stderr,result.stderr)
    COMMANDS.append({"argv":[str(x) for x in argv],"cap_seconds":limit,"seconds":time.monotonic()-started,
        "returncode":result.returncode,"timed_out":False,"stdout":artifact(stdout),"stderr":artifact(stderr)})
    require(result.returncode==0 and not result.stderr,"preparation command did not exit cleanly")
    return result.stdout
def main():
    global OUT
    require(sys.flags.isolated==1 and sys.dont_write_bytecode and sys.flags.optimize==0,
        "original isolated non-optimized Python required")
    require(os.environ.get("GITHUB_ACTIONS")=="true"
        and os.environ.get("GITHUB_REPOSITORY")=="TrillionniumFoundation/hepta-runtime"
        and os.environ.get("GITHUB_EVENT_NAME")=="push"
        and os.environ.get("GITHUB_REF")=="refs/heads/audit/runtime-six-owner-metadata-only-a6095",
        "explicit independent metadata controller branch push required")
    require(sys.version_info[:3]==(3,14,10) and platform.system()=="Linux"
        and platform.machine()=="x86_64" and os.geteuid()!=0
        and os.environ.get("RUNNER_OS")=="Linux" and os.environ.get("RUNNER_ARCH")=="X64",
        "actual declared Python 3.14.10 Linux x64 non-root runner required")
    for key in ("GIT_DIR","GIT_COMMON_DIR","GIT_OBJECT_DIRECTORY","GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_INDEX_FILE","LD_PRELOAD","PYTHONPATH","PYTHONHOME"):
        require(not os.environ.get(key),"ambient source/import override refused: "+key)
    require(not any(k.startswith(("HEPTA_HIA_","HIA_TRANSPORT_")) for k in os.environ),
        "ambient HIA selection refused, not cleared")
    run_id=os.environ["GITHUB_RUN_ID"];attempt=os.environ["GITHUB_RUN_ATTEMPT"]
    require(run_id.isdecimal() and attempt.isdecimal()
        and re.fullmatch("[0-9a-f]{40}",os.environ["GITHUB_SHA"]),"real original runner identity required")
    runner_temp=Path(os.environ["RUNNER_TEMP"]);workspace=Path(os.environ["GITHUB_WORKSPACE"])
    require(runner_temp.is_absolute() and runner_temp.resolve()==runner_temp
        and workspace.is_absolute(),"ordinary absolute hosted paths required")
    task=runner_temp/("hepta-runtime-six-owner-metadata-"+run_id+"-"+attempt)
    require(not task.exists() and not task.is_symlink(),"fresh independent hosted task required")
    task.mkdir(mode=0o700);OUT=task/"evidence/preparation";OUT.mkdir(mode=0o700,parents=True)
    frozen=task/"frozen-inputs";frozen.mkdir(mode=0o700);methods=task/"methods";methods.mkdir(mode=0o700)
    controller=Path(__file__).resolve().parent;controller_repo=controller.parent
    require(controller_repo==workspace/"controller","fixed separate controller checkout required")
    manifest_raw,_=regular(controller/"method-manifest.json",65536);manifest=json.loads(manifest_raw)
    require(manifest["schema"]=="hepta.audit.runtime-six-owner.github-controller-methods.v1"
        and manifest["published_parent"]==BASE and manifest["published_parent_tree"]==TREE
        and manifest["producer_commit"]==PRODUCER and manifest["producer_tree"]==PRODUCER_TREE
        and manifest["payload"]=={"blob":PAYLOAD_BLOB,"bytes":PAYLOAD_SIZE,"sha256":PAYLOAD_SHA}
        and manifest["controller_commit_parent"]==CONTROLLER_PARENT
        and manifest["controller_complete_tree_built_without_base_tree"] is True,
        "frozen controller declaration differs")
    names={"runtime_six_owner_prepare_v1.py","runtime_six_owner_metadata_v1.py",
        "runtime_six_owner_metadata_launcher_v1.py","runtime_six_owner_collect_v1.py"}
    require(set(manifest["methods"])==names,"exact four controller methods required")
    for name,row in manifest["methods"].items():
        data,_=regular(controller/name)
        require(len(data)==row["bytes"] and sha(data)==row["sha256"] and blob(data)==row["git_blob"],
            "controller method differs: "+name)
        ast.parse(data,filename=name);create(methods/name,data)
    create(frozen/"controller-method-manifest.json",manifest_raw)
    git=shutil.which("git");rustup=shutil.which("rustup")
    require(git is not None and rustup is not None,"existing workflow-selected Git/rustup required")
    git=str(Path(git).resolve());rustup=str(Path(rustup).resolve())
    env={**os.environ,"GIT_OPTIONAL_LOCKS":"0","GIT_NO_LAZY_FETCH":"1","GIT_TERMINAL_PROMPT":"0"}
    controller_head=command([git,"-C",controller_repo,"rev-parse","HEAD"],controller_repo,env).decode().strip()
    require(controller_head==os.environ["GITHUB_SHA"],"original controller checkout differs")
    controller_commit=command([git,"-C",controller_repo,"cat-file","commit","HEAD"],controller_repo,env)
    parents=[line[7:].decode() for line in controller_commit.split(b"\n\n",1)[0].splitlines() if line.startswith(b"parent ")]
    require(parents==[CONTROLLER_PARENT],"controller requires the fixed parent and no other parent")
    controller_rows=command([git,"-C",controller_repo,"ls-tree","-rz","--full-tree","HEAD"],controller_repo,env)
    controller_paths={}
    for entry in controller_rows.split(b"\0"):
        if not entry:continue
        left,name=entry.split(b"\t",1);mode,kind,digest=left.decode().split();rel=safe(name.decode())
        require(kind=="blob" and mode=="100644","ordinary six-file controller tree required")
        data,_=regular(controller_repo/rel)
        require(blob(data)==digest,"controller worktree differs from its Git object")
        controller_paths[rel]={"bytes":len(data),"sha256":sha(data),"git_blob":digest,"mode":mode}
    require(set(controller_paths)=={".github/workflows/hia-runtime-six-owner-metadata-a6095.yml",
        "audit-controller/method-manifest.json"}|{"audit-controller/"+name for name in names},
        "controller complete tree must contain only the six reviewed paths")
    create(OUT/"controller-source.json",wire(controller_paths))
    rustfmt=command([rustup,"which","--toolchain","1.95.0","rustfmt"],controller_repo,env).decode().strip()
    rustc=command([rustup,"which","--toolchain","1.95.0","rustc"],controller_repo,env).decode().strip()
    require(Path(rustfmt).is_absolute() and Path(rustc).is_absolute(),"actual selected toolchain paths required")
    compiler_version=command([rustc,"--version"],controller_repo,env).decode().strip()
    require(compiler_version.startswith("rustc 1.95.0 "),"original Runtime formatter toolchain pin differs")
    formatter_version=command([rustfmt,"--version"],controller_repo,env).decode().strip()
    git_version=command([git,"--version"],controller_repo,env).decode().strip()
    owner_timeout=identity("/usr/bin/timeout")
    timeout_version=command(["/usr/bin/timeout","--version"],controller_repo,env).decode().splitlines()[0]
    require(timeout_version.startswith("timeout (GNU coreutils) "),"bounded GNU timeout owner required")
    tools={"git":identity(git),"python":identity(sys.executable),"rustfmt":identity(rustfmt)}
    create(OUT/"tools.json",wire({"tools":tools,"rustc_observed_only":identity(rustc),
        "rustc_version":compiler_version,"rustfmt_version":formatter_version,
        "git_version":git_version,"python_version":sys.version,"owner_timeout":owner_timeout,
        "owner_timeout_version":timeout_version,"rust_compilation":False}))
    url="https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/git/blobs/"+PAYLOAD_BLOB
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,req,fp,code,msg,headers,newurl):raise ValueError("fixed payload redirects refused")
    request=urllib.request.Request(url,headers={"Accept":"application/vnd.github+json",
        "User-Agent":"Hepta-Runtime-six-owner-metadata/1"},method="GET")
    with urllib.request.build_opener(NoRedirect()).open(request,timeout=remaining(10)) as response:
        require(response.status==200 and response.geturl()==url,"fixed original payload endpoint differs")
        length=response.headers.get("Content-Length")
        require(length is None or int(length)<=1048576,"bounded original payload envelope exceeded")
        chunks=[];size=0
        while True:
            remaining();part=response.read(min(65536,1048577-size))
            if not part:break
            chunks.append(part);size+=len(part);require(size<=1048576,"payload envelope exceeds one MiB")
    envelope_raw=b"".join(chunks);create(frozen/"payload-original-envelope.json",envelope_raw)
    envelope=json.loads(envelope_raw)
    require(envelope.get("sha")==PAYLOAD_BLOB and envelope.get("size")==PAYLOAD_SIZE
        and envelope.get("encoding")=="base64" and type(envelope.get("content")) is str,"exact payload blob envelope required")
    payload_raw=base64.b64decode(b"".join(envelope["content"].encode("ascii").split()),validate=True)
    require(len(payload_raw)==PAYLOAD_SIZE and sha(payload_raw)==PAYLOAD_SHA and blob(payload_raw)==PAYLOAD_BLOB,
        "reviewed original eleven-path input changed")
    payload=json.loads(payload_raw)
    require(payload["schema"]=="hepta.audit.runtime-six-owner-on-ssh-authored-input.v1"
        and payload["base_commit"]==BASE and payload["base_tree"]==TREE and payload["base_map_sha256"]==BASE_MAP_SHA
        and len(payload["files"])==11 and len(payload["inherited_ssh_files"])==6,"original source payload identity differs")
    create(frozen/"authoring-payload.json",payload_raw)
    donor=workspace/"source-93269"
    require(donor.resolve()==donor and donor.is_dir() and not donor.is_symlink(),"ordinary exact source checkout required")
    git_dir=Path(command([git,"-C",donor,"rev-parse","--absolute-git-dir"],donor,env).decode().strip())
    require(git_dir==donor/".git","ordinary local source Git directory required")
    head=command([git,"-C",donor,"rev-parse","HEAD"],donor,env).decode().strip()
    tree=command([git,"-C",donor,"rev-parse","HEAD^{tree}"],donor,env).decode().strip()
    require(head==BASE and tree==TREE,"actual product parent checkout differs")
    raw_commit=command([git,"-C",donor,"cat-file","commit",BASE],donor,env)
    require(raw_commit==payload["raw_commit"]["raw"].encode("utf-8")
        and hashlib.sha1(b"commit "+str(len(raw_commit)).encode()+b"\0"+raw_commit).hexdigest()==BASE,
        "actual published raw commit differs")
    head_before,_=regular(git_dir/"HEAD");index_before,_=regular(git_dir/"index")
    create(OUT/"donor-HEAD.before",head_before);create(OUT/"donor-index.before",index_before)
    source={}
    for row in command([git,"-C",donor,"ls-tree","-rz","--full-tree",TREE],donor,env).split(b"\0"):
        if not row:continue
        left,name=row.split(b"\t",1);mode,kind,digest=left.decode().split();rel=safe(name.decode())
        require(kind=="blob" and mode in ("100644","100755"),"regular published source member required")
        data,info=regular(donor/rel,163602238)
        require(blob(data)==digest and bool(info.st_mode&0o111)==(mode=="100755"),"published source bytes/mode differ: "+rel)
        require(rel not in source,"duplicate published source member")
        source[rel]={"mode":mode,"bytes":len(data),"sha256":sha(data),"git_blob":digest}
    source_raw=wire(source)
    require(len(source)==5365 and sum(row["bytes"] for row in source.values())==163602238
        and len(source_raw)==BASE_MAP_SIZE and sha(source_raw)==BASE_MAP_SHA,
        "entire actual source map differs from the frozen 93269 map")
    create(frozen/"base-source-manifest.json",source_raw)
    require(regular(git_dir/"HEAD")[0]==head_before and regular(git_dir/"index")[0]==index_before,
        "source live HEAD/index changed during preparation")
    fs=os.statvfs(task);device=task.stat().st_dev
    require(not fs.f_flag&getattr(os,"ST_NOEXEC",8),"declared metadata filesystem is noexec")
    probe=task/"capacity-probe.bin";fd=None;probe_state=None;removed=False
    try:
        fd=os.open(probe,os.O_CREAT|os.O_EXCL|os.O_RDWR|os.O_NOFOLLOW,0o600)
        probe_state=os.fstat(fd);os.posix_fallocate(fd,0,268435456)
        start_marker=b"RUNTIME-METADATA-CAPACITY-START";end_marker=b"RUNTIME-METADATA-CAPACITY-END"
        os.pwrite(fd,start_marker,0);os.pwrite(fd,end_marker,268435456-len(end_marker));os.fsync(fd)
        require(os.pread(fd,len(start_marker),0)==start_marker
            and os.pread(fd,len(end_marker),268435456-len(end_marker))==end_marker,
            "actual metadata allocation markers differ")
        require(os.fstat(fd).st_size==268435456 and os.fstat(fd).st_dev==device,
            "actual metadata allocation differs")
    finally:
        if fd is not None:os.close(fd)
        if probe_state is not None:
            final=probe.lstat()
            require((final.st_dev,final.st_ino)==(probe_state.st_dev,probe_state.st_ino),"owned allocation inode changed")
            probe.unlink();removed=True
    capacity={"schema":"hepta.audit.runtime-six-owner.hosted-capacity.v1","status":"PASS",
        "allocation_bytes":268435456,"device":device,"uid":os.geteuid(),"probe_removed":removed,
        "noexec":False,"available_bytes_not_quota_guarantee":fs.f_bavail*fs.f_frsize,
        "basis":"163602238 source bytes plus bounded metadata and headroom",
        "future_quota_guaranteed":False}
    create(OUT/"capacity.json",wire(capacity))
    execution_environment={"kind":"GITHUB_HOSTED_METADATA_ONLY","controller_commit":os.environ["GITHUB_SHA"],
        "controller_parent":BASE,"repository":os.environ["GITHUB_REPOSITORY"],"ref":os.environ["GITHUB_REF"],
        "event":os.environ["GITHUB_EVENT_NAME"],"run_id":run_id,"run_attempt":attempt,
        "runner_name":os.environ.get("RUNNER_NAME"),"runner_os":os.environ["RUNNER_OS"],
        "runner_arch":os.environ["RUNNER_ARCH"],"image_os":os.environ.get("ImageOS"),
        "image_version":os.environ.get("ImageVersion"),"kernel":platform.release(),
        "uid":os.geteuid(),"platform":platform.platform(),"python_version":sys.version}
    binding={"schema":"hepta.audit.runtime-six-owner.github-metadata-input.v1",
        "base_commit":BASE,"base_tree":TREE,"producer_commit":PRODUCER,"producer_tree":PRODUCER_TREE,
        "metadata_task":str(task/"metadata-attempt01"),"donor":str(donor),
        "donor_metadata":{"head":head,"head_tree":tree,"index_sha256":sha(index_before)},
        "base_source_manifest":str(frozen/"base-source-manifest.json"),
        "base_source_manifest_bytes":len(source_raw),"base_source_manifest_sha256":sha(source_raw),
        "payload":{"path":str(frozen/"authoring-payload.json"),"bytes":PAYLOAD_SIZE,"sha256":PAYLOAD_SHA,"git_blob":PAYLOAD_BLOB},
        "capacity":artifact(OUT/"capacity.json"),"tools":tools,"owner_timeout":owner_timeout,
        "execution_environment":execution_environment,
        "limits":{"total_seconds":180,"per_command_max":60,"cleanup_seconds":3},
        "authoring_paths":sorted(row["path"] for row in payload["files"]),
        "derived_paths":manifest["official_generated_paths"],
        "method_names":sorted(names),"qualification_executed":False,
        "original_private_attempt_executed_here":False,"source_ref_mutation_allowed":False,
        "detached_descendant_containment":False}
    binding_raw=wire(binding);create(frozen/"metadata-input.json",binding_raw)
    remaining()
    result={"schema":"hepta.audit.runtime-six-owner.github-preparation.v1","status":"PASS",
        "seconds":time.monotonic()-START,"commands":COMMANDS,"controller":execution_environment,
        "input":artifact(frozen/"metadata-input.json"),"source_files":5365,"source_bytes":163602238,
        "source_map":artifact(frozen/"base-source-manifest.json"),"capacity":capacity,"tools":tools,
        "qualification_executed":False,"metadata_workload_started":False}
    create(OUT/"summary.json",wire(result))
    with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf-8") as stream:
        stream.write("input_sha256="+sha(binding_raw)+"\n")
    print(json.dumps({"status":"PASS","summary":artifact(OUT/"summary.json"),"input_sha256":sha(binding_raw),
        "qualification_executed":False},sort_keys=True))
if __name__=="__main__":
    try:main()
    except BaseException as error:
        result={"schema":"hepta.audit.runtime-six-owner.github-preparation.v1","status":"FAIL",
            "seconds":time.monotonic()-START,"type":type(error).__name__,"message":str(error),
            "traceback":traceback.format_exc(),"commands":COMMANDS,"qualification_executed":False}
        if OUT is not None:
            try:create(OUT/"failure.json",wire(result))
            except BaseException as preservation:result["preservation_error"]=str(preservation)
        print(json.dumps(result,sort_keys=True),file=sys.stderr)
        raise SystemExit(1)
