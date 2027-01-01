"""Create-only source materialization; no target import or scientific data."""
import ast,base64,hashlib,json,os,resource,signal,stat,sys,time,traceback
from pathlib import Path,PurePosixPath

START=time.monotonic()
DEADLINE=START+20.0
ROOT=Path("/home/qian-qi/HeptaRuntimeTasks/wsp-target-word-owner587-bd719729-v3")
PAYLOAD_BYTES=715433
PAYLOAD_SHA="1267c6b164e8c03b3a3894964376747ee39ef71d090ad8cd165b6977e96a6500"
FREEZE_BYTES=11014
FREEZE_SHA="c74b5ed639c05f31d97697f5d58b5b8f3f7efaffb78f30c17253a8c9a4462740"
MAX=1048576
created=False

def need(value,message):
    if not value:raise RuntimeError(message)
def due():
    need(time.monotonic()<DEADLINE,"SOURCE_STAGE_20S")
def alarm(signum,frame):
    raise TimeoutError("SOURCE_STAGE_SIGNAL_"+str(signum))
signal.signal(signal.SIGALRM,alarm)
signal.signal(signal.SIGXCPU,alarm)
resource.setrlimit(resource.RLIMIT_CPU,(15,16))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
signal.setitimer(signal.ITIMER_REAL,max(0.001,DEADLINE-time.monotonic()))

def digest(data):
    return hashlib.sha256(data).hexdigest()
def desc(data):
    return {"bytes":len(data),"sha256":digest(data)}
def wire(value):
    return (json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2)+"\n").encode()
def canonical_relative(value):
    need(type(value) is str and value and "\\" not in value and "\x00" not in value,"RELATIVE_NAME")
    p=PurePosixPath(value)
    need(not p.is_absolute() and p.as_posix()==value and all(x not in ("",".","..") for x in value.split("/")),"CANONICAL_RELATIVE")
    return p
def syncdir(p):
    f=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(f)
    finally:os.close(f)
def create(path,data):
    due()
    f=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        view=memoryview(data)
        while view:
            due();n=os.write(f,view);need(n>0,"SHORT_WRITE");view=view[n:]
        os.fsync(f)
    finally:os.close(f)
def readback(p):
    need(p.resolve()==p,"READBACK_SYMLINK")
    st=p.stat(follow_symlinks=False)
    need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=MAX,"REGULAR_SINGLE_LINK")
    f=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        raw=b""
        while len(raw)<=MAX:
            chunk=os.read(f,min(65536,MAX+1-len(raw)))
            if not chunk:break
            raw+=chunk;due()
    finally:os.close(f)
    need(len(raw)==st.st_size,"READBACK_SIZE")
    return raw

def main():
    global created
    due()
    raw=sys.stdin.buffer.read(MAX+1)
    need(len(raw)==PAYLOAD_BYTES and digest(raw)==PAYLOAD_SHA,"EXACT_SOURCE_PAYLOAD")
    payload=json.loads(raw)
    need(payload["schema"]=="hepta.target-word.original-owner587.source-payload.v3"
      and payload["destination_source_root"]==str(ROOT)
      and payload["metadata_materialization_only"] is True
      and payload["scientific_execution_admitted"] is False,"ONLY_NEW_SOURCE_SCOPE")
    rows=payload["files"]
    need(type(rows) is list and len(rows)==65 and payload["file_count"]==65,"EXACT_65_MEMBERS")
    files={}
    for row in rows:
        due();p=canonical_relative(row["path"])
        need(row["path"] not in files and row["encoding"]=="base64","UNIQUE_BASE64_MEMBERS")
        need(type(row["bytes"]) is int and 0<=row["bytes"]<=MAX,"MEMBER_BYTE_LIMIT")
        data=base64.b64decode(row["content"],validate=True)
        need(desc(data)=={"bytes":row["bytes"],"sha256":row["sha256"]},"MEMBER_IDENTITY")
        files[row["path"]]=data
    need(sum(map(len,files.values()))==payload["total_bytes"]==525563,"EXACT_SOURCE_TOTAL")
    for name in files:
        need(not any(parent.as_posix() in files for parent in PurePosixPath(name).parents if parent.as_posix()!="."),"NO_FILE_DIRECTORY_COLLISION")
    fr=files["SOURCE_FREEZE.json"]
    need(len(fr)==FREEZE_BYTES and digest(fr)==FREEZE_SHA,"EXACT_FREEZE")
    freeze=json.loads(fr)
    need(freeze["schema"]=="hepta.target-word.original-owner587.source-freeze.v1"
      and freeze["revision"]==3 and freeze["patch_revision"]==1
      and freeze["file_count"]==len(freeze["files"])==58
      and freeze["scientific_execution_admitted"] is False,"NEW_FREEZE_SCHEMA")
    seen=set()
    for row in freeze["files"]:
        due();canonical_relative(row["path"]);need(row["path"] not in seen,"UNIQUE_FREEZE")
        seen.add(row["path"]);need(row["path"] in files and desc(files[row["path"]])=={"bytes":row["bytes"],"sha256":row["sha256"]},"FROZEN_MEMBER")
    need(sum(len(files[n]) for n in seen)==freeze["total_bytes"],"BOUND_BYTE_TOTAL")
    dm=json.loads(files["SOURCE_DELIVERY_MANIFEST.json"])
    need(dm["file_count_excluding_manifest"]==len(dm["files"])==64,"DELIVERY_COUNT")
    listed=set()
    for row in dm["files"]:
        due();canonical_relative(row["path"]);need(row["path"] not in listed,"UNIQUE_DELIVERY")
        listed.add(row["path"]);need(row["path"] in files and desc(files[row["path"]])=={"bytes":row["bytes"],"sha256":row["sha256"]},"DELIVERY_MEMBER")
    need(listed==set(files)-{"SOURCE_DELIVERY_MANIFEST.json"},"COMPLETE_DELIVERY")
    need(sum(len(files[n]) for n in listed)==dm["bytes_excluding_manifest"],"DELIVERY_TOTAL")
    ast_rows=[]
    for name,data in sorted(files.items()):
        if name.endswith(".py"):
            due();ast.parse(data.decode("utf-8"),filename=name)
            ast_rows.append({"path":name,**desc(data)})
    need(len(ast_rows)==33,"ALL_33_PYTHON_AST")
    derivation=json.loads(files["V3_AUDIT_DERIVATION.json"])
    original=files["upstream_fullnorm/source/bound_open_guard.py"].decode()
    derived=files["source/owner587_guards.py"].decode()
    marker="    def audit(self, event, args):\n"
    need(original.count(marker)==derived.count(marker)==1,"ONE_AUDIT_METHOD")
    a=original[original.index(marker):original.index("\ndef install_bound_open_guard(")].rstrip("\n")+"\n"
    b=derived[derived.index(marker):derived.index("\ndef install(")].rstrip("\n")+"\n"
    insertion=derivation["sole_inserted_text"]
    need(b.count(insertion)==1 and b.replace(insertion,"")==a,"EXACT_AUDIT_DERIVATION")
    need(desc(a.encode())=={k:derivation["original_method"][k] for k in ("bytes","sha256")}
      and desc(b.encode())=={k:derivation["new_method"][k] for k in ("bytes","sha256")},"METHOD_DIGESTS")
    need('from bound_open_guard import require, directory_identity\n' in derived
      and 'sys.addaudithook(guard.audit)\n' in derived
      and 'super().audit(' not in derived,"DIRECT_HOOK_AND_EXPLICIT_GLOBALS")
    need(ROOT.parent.is_dir() and ROOT.parent.resolve()==ROOT.parent and not os.path.lexists(ROOT),"CREATE_ONLY_FRESH_ROOT")
    due();ROOT.mkdir(mode=0o700);created=True
    dirs={ROOT}
    for name,data in sorted(files.items()):
        due();p=ROOT.joinpath(*PurePosixPath(name).parts)
        for parent in reversed(p.parents):
            if parent==ROOT or parent.is_relative_to(ROOT):
                if parent not in dirs:
                    parent.mkdir(mode=0o700,exist_ok=False);dirs.add(parent)
        create(p,data)
    for p in sorted(dirs,key=lambda x:len(x.parts),reverse=True):syncdir(p)
    actual=[]
    for name,data in sorted(files.items()):
        got=readback(ROOT/name);need(got==data,"POSTWRITE_EXACT_BYTES")
        actual.append({"path":name,**desc(got)})
    due()
    receipt={"schema":"hepta.target-word.original-owner587.source-stage.v3",
      "status":"completed_source_materialization","source_root":str(ROOT),
      "payload":desc(raw),"source_freeze":desc(fr),"files":actual,
      "source_files":65,"source_bytes":525563,"bound_files":58,
      "Python_AST_files":33,"audit_derivation_exact":True,
      "target_imports":0,"SDK_constructors":0,"SQL_or_tensor_reads":0,
      "VM_calls":0,"native_calls":0,"scientific_execution_admitted":False,
      "source_readback_pass":True,"elapsed_prefix_seconds":time.monotonic()-START}
    create(ROOT/"SOURCE_STAGE_RECEIPT.json",wire(receipt));syncdir(ROOT);due()
    print(json.dumps({"status":receipt["status"],"files":65,"AST":33,
      "source_root":str(ROOT),"source_freeze_sha256":FREEZE_SHA,
      "elapsed_including_receipt_fsync_seconds":time.monotonic()-START},sort_keys=True),flush=True)
    due()
    return 0

try:
    code=main()
except BaseException as exc:
    failure={"schema":"hepta.target-word.original-owner587.source-stage-failure.v3",
      "status":"failed","exception":type(exc).__name__,"message":str(exc),
      "fresh_root_created":created,"elapsed_prefix_seconds":time.monotonic()-START,
      "old_request_replayed":False,"target_execution_performed":False}
    if created and time.monotonic()<DEADLINE:
        try:create(ROOT/"SOURCE_STAGE_FAILURE.json",wire(failure));syncdir(ROOT)
        except BaseException:pass
    print(json.dumps(failure,sort_keys=True),file=sys.stderr,flush=True)
    traceback.print_exc();code=1
raise SystemExit(code)
