"""One separately approved metadata activation; never native admission."""
import hashlib,json,os,resource,signal,stat,sys
from pathlib import Path
BASE=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/txn_local_adapter_20261214_5177_v2")
CONTEXT=BASE/"profile_context_after_application_fence_v1"
ADAPTER=BASE/"source_v2"
PROPOSAL=CONTEXT/"proposal"
CLAIM=CONTEXT/"activation_v1"
PYTHON=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12")
PYTHON_SHA="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
ADAPTER_SHA="6e409bcbcb8cbf1588c512e2b1b35bea5bbe1859556ad0cc5463fb5557d5a7c4"
PENDING_SHA="96b51510058891bced01a3aaa0fbacb5d9f834dad037ff49084341294305b225"
REQUIRED_SHA="6b8d586d2e2519d51f6c7b3fbea4f024927cf7906a3ec589c3db7b7b5efb8f8f"
PROPOSAL_RECEIPT_SHA="62f71877dd5dbb43d4ac962068e780b758cd022e8f8d91f7ff33bf71d03e22eb"
ROOT_REVIEW_SHA="26d635742a0ecb255a060c509765e4ac713e98ba09ad7e0b3adb7f8667373a7b"
REVIEW_SHA="e3e031d5dd097632e27f8ba17c868b09ee3d7c30bafc2e5929e9db3400a80224"
EXPECTED_READY_SHA="3c99069ab896c393a5069621b7cbffdfdd3b1e39889eb1da8ced6446a82cd5d6"
COMPONENTS=["weights","encoder","tokenizer","preprocessor","projection","features","input_world_law","numeric_profile","generation"]
def need(ok,message):
    if not ok:raise ValueError(message)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def digest(x,n=64):return isinstance(x,str) and len(x)==n and all(c in "0123456789abcdef" for c in x)
def unique(pairs):
    d={}
    for k,v in pairs:
        need(k not in d,"duplicate JSON key");d[k]=v
    return d
def parse(raw):
    return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda v:(_ for _ in ()).throw(ValueError("nonfinite JSON")))
def identity(s):return {"device":s.st_dev,"inode":s.st_ino,"mode":stat.S_IMODE(s.st_mode),"uid":s.st_uid}
def open_directory(path,private=False):
    p=Path(path);need(p.is_absolute() and ".." not in p.parts,"absolute nontraversing directory")
    f=os.open("/",os.O_RDONLY|os.O_DIRECTORY)
    try:
        for part in p.parts[1:]:
            n=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=f);os.close(f);f=n
        s=os.fstat(f)
        if private:need(s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700,"private same-uid directory")
        return f
    except BaseException:
        os.close(f);raise
def read_file(path,spec=None,cap=262144,owned=True):
    p=Path(path);d=open_directory(p.parent)
    try:f=os.open(p.name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
    finally:os.close(d)
    with os.fdopen(f,"rb") as stream:
        a=os.fstat(stream.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<=a.st_size<=cap,"bounded regular single-link file")
        if owned:need(a.st_uid==os.getuid() and not(a.st_mode&0o022),"owned non-writable-by-others file")
        raw=stream.read(cap+1);b=os.fstat(stream.fileno())
    need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==
         (b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns) and len(raw)==a.st_size,"stable complete file read")
    if spec is not None:need({"bytes":len(raw),"sha256":sha(raw)}==spec,"exact bound file: "+p.name)
    return raw
def write_new(d,name,raw):
    need(Path(name).name==name and len(raw)<=262144,"bounded flat create-only record")
    f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)
    with os.fdopen(f,"wb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    os.fsync(d)
def fence():
    parent_expected={"device":66306,"inode":29301118,"mode":448,"uid":1000}
    gate_expected={"device":66306,"inode":29273960,"mode":448,"uid":1000}
    p=open_directory(BASE,True)
    try:
        need(identity(os.fstat(p))==parent_expected,"reviewed stable fence parent")
        g=os.open("profile_context_v1",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=p)
        try:need(identity(os.fstat(g))==gate_expected,"reviewed original application gate")
        finally:os.close(g)
        for name,n,h in (
          ("APPLICATION_OUTPUT_FENCE.json",1521,"90a50ed649703de810885cbf22cdc41282ee36ea1dd4004b73499e376c062d6a"),
          ("FENCE_COMMIT.json",676,"b94dfc6473346aa8a6bcd2e0802ed8afecd5af5c56fda9607f304fff331d52f2")):
            read_file(BASE/"profile_context_v1"/name,{"bytes":n,"sha256":h})
        need(identity(os.stat("profile_context_v1",dir_fd=p,follow_symlinks=False))==gate_expected,"gate still identical")
    finally:os.close(p)
    return {"parent_identity":parent_expected,"gate_identity":gate_expected,
            "original_operator_status":"UNKNOWN","operator_retirement_claim":False}

def main():
    signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.setitimer(signal.ITIMER_REAL,60)
    resource.setrlimit(resource.RLIMIT_CPU,(30,30));resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
    allowed=os.sched_getaffinity(0);need(bool(allowed),"nonempty affinity")
    cpu=min(allowed);os.sched_setaffinity(0,{cpu})
    need(len(sys.argv)==4 and digest(sys.argv[1]) and digest(sys.argv[2]) and digest(sys.argv[3],40),
         "root-approved source, compact packet and activation GO commit")
    source=sys.orig_argv[sys.orig_argv.index("-c")+1].encode();need(sha(source)==sys.argv[1],"actual activation source")
    need(Path(sys.executable).resolve()==PYTHON.resolve() and not PYTHON.is_symlink(),"fixed Python path")
    pd=open_directory(PYTHON.parent)
    try:fd=os.open(PYTHON.name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=pd)
    finally:os.close(pd)
    with os.fdopen(fd,"rb") as f:
        before=os.fstat(f.fileno());need(stat.S_ISREG(before.st_mode) and before.st_size<=67108864,"bounded interpreter")
        h=hashlib.sha256();count=0
        while True:
            b=f.read(1048576)
            if not b:break
            count+=len(b);h.update(b)
        after=os.fstat(f.fileno())
        need(count==before.st_size and h.hexdigest()==PYTHON_SHA and
             (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
             (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"fixed complete Python")
    first_fence=fence()
    packet_raw=sys.stdin.buffer.read(8193)
    need(len(packet_raw)<=8192 and sha(packet_raw)==sys.argv[2],"exact compact approval packet")
    packet=parse(packet_raw);need(set(packet)=={"schema","root_semantic_review","operator_review"} and
          packet["schema"]=="wsp-exact-metadata-activation-approval-packet-v1","closed metadata-only packet")
    root_raw=packet["root_semantic_review"].encode();review_raw=packet["operator_review"].encode()
    need(len(root_raw)==1513 and sha(root_raw)==ROOT_REVIEW_SHA and
         len(review_raw)==604 and sha(review_raw)==REVIEW_SHA,"exact published root review and proposed implementation")
    root=parse(root_raw)
    need(root["status"]=="SEMANTICS_REVIEWED_ACTIVATION_NOT_EXECUTED" and root["profile_sha256"]==PENDING_SHA
         and root["reviewed_components"]==COMPONENTS and root["typed_not_applicable"]==["tokenizer"]
         and root["production_eligible"] is False and root["native_effect_admission"] is False,"frozen root semantic boundary")
    pending_raw=read_file(PROPOSAL/"PROFILE_NOT_READY.json",{"bytes":8997,"sha256":PENDING_SHA})
    required_raw=read_file(PROPOSAL/"REVIEW_REQUIRED.json",{"bytes":475,"sha256":REQUIRED_SHA})
    receipt=parse(read_file(PROPOSAL/"PROPOSAL_RECEIPT.json",{"bytes":660,"sha256":PROPOSAL_RECEIPT_SHA}))
    need(receipt["status"]=="NOT_READY" and receipt["profile_sha256"]==PENDING_SHA and
         receipt["proof_file_count"]==27 and receipt["automatically_claimed_operator_review"] is False,"original actual proposal")
    expected_review=dict(parse(required_raw),claims_reviewed=True,reviewed_components=COMPONENTS,typed_na_claims=["tokenizer"])
    need(parse(review_raw)==expected_review,"only original three review differences")
    expected=parse(pending_raw);need(expected["status"]=="NOT_READY","original pending status")
    expected["files"]["review"]={"path":str(PROPOSAL/"OPERATOR_REVIEW_APPROVED.json"),"bytes":604,"sha256":REVIEW_SHA}
    expected.update(status="READY",unresolved=[])
    need(sha(canonical(expected))==EXPECTED_READY_SHA,"predetermined only allowed activation delta")
    adapter=parse(read_file(ADAPTER/"SOURCE_PROTOCOL.json",{"bytes":2761,"sha256":ADAPTER_SHA}))
    for name,spec in adapter["files"].items():
        need(Path(name).name==name,"flat unchanged source");read_file(ADAPTER/name,spec,1048576,False)
    final_fence=fence()

    parent=open_directory(CONTEXT,True)
    try:os.mkdir(CLAIM.name,0o700,dir_fd=parent);os.fsync(parent)
    finally:os.close(parent)
    d=open_directory(CLAIM,True)
    try:
        write_new(d,"REMOTE_ACTIVATE.py",source);write_new(d,"ROOT_SEMANTIC_REVIEW.json",root_raw)
        out=open_directory(PROPOSAL,True)
        try:
            for name in ("OPERATOR_REVIEW_APPROVED.json","PROFILE_READY.json","PROFILE_READY.json.activation_candidate.json"):
                try:os.stat(name,dir_fd=out,follow_symlinks=False)
                except FileNotFoundError:continue
                raise FileExistsError("activation output already exists: "+name)
            write_new(out,"OPERATOR_REVIEW_APPROVED.json",review_raw)
        finally:os.close(out)
        argv=[str(PYTHON),"-B","-E","-s",str(ADAPTER/"prepare_profile.py"),"activate",
             "--proposal",str(PROPOSAL/"PROFILE_NOT_READY.json"),"--proposal-sha256",PENDING_SHA,
             "--review",str(PROPOSAL/"OPERATOR_REVIEW_APPROVED.json"),"--review-sha256",REVIEW_SHA,
             "--output",str(PROPOSAL/"PROFILE_READY.json")]
        write_new(d,"ACTIVATION_EXEC_INTENT.json",canonical({
          "schema":"wsp-exact-profile-activation-intent-v1","root_semantic_review_and_activation_GO_commit":sys.argv[3],
          "root_semantic_review_original_commit":"dc1314bbe6e9edb1f2612c991030da7ee4b786b0",
          "root_semantic_review_sha256":ROOT_REVIEW_SHA,"preflight_source_sha256":sys.argv[1],
          "compact_approval_packet_sha256":sys.argv[2],"adapter_protocol_sha256":ADAPTER_SHA,
          "original_proposal_sha256":PENDING_SHA,"explicit_review_sha256":REVIEW_SHA,
          "expected_READY_sha256":EXPECTED_READY_SHA,"argv":argv,"same_pid_exec":True,
          "CPU_affinity":[cpu],"RLIMIT_CPU":30,"RLIMIT_AS":268435456,"kernel_wall_timer_seconds_total":60,
          "first_fence":first_fence,"last_preclaim_fence":final_fence,
          "native_effect_admission_created":False,"native_model_solver_DP_build_calls":0,
          "retry":False,"production_adoption":False,"expected_output_is_not_actual_completion":True}))
    finally:os.close(d)
    env={k:v for k,v in os.environ.items() if k not in ("PYTHONPATH","PYTHONHOME")}
    env.update(PYTHONNOUSERSITE="1",PYTHONDONTWRITEBYTECODE="1",OMP_NUM_THREADS="1",OPENBLAS_NUM_THREADS="1")
    os.chdir(ADAPTER);os.execve(PYTHON,argv,env)
if __name__=="__main__":
    try:main()
    except BaseException as e:
        sys.stdout.write(canonical({"schema":"wsp-profile-activation-preflight-failure-v1",
          "type":type(e).__name__,"message":str(e)[:1024],"retry":False,"native_calls":0,
          "production_adoption":False}).decode()+"\n");sys.stdout.flush();raise SystemExit(2)
