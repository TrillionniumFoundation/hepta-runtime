"""Only the separately approved Q26 pre-COMPLETE window; no profile activation."""
import hashlib,json,os,resource,signal,stat,sys,time
from pathlib import Path
BASE=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/txn_local_adapter_20261214_5177_v2")
CONTEXT=BASE/"profile_context_after_application_fence_v1"
ADAPTER=BASE/"source_v2"
OUT=BASE/"precomplete_real_window_v1"
PYTHON=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12")
PYTHON_SHA="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
ADAPTER_SHA="6e409bcbcb8cbf1588c512e2b1b35bea5bbe1859556ad0cc5463fb5557d5a7c4"
GOAL="2245dee79d88530803e255c651f8e645a25eba5e2c0d06f22a31153f51131941"
SESSION="ws_12a5ac0e805788dfe56b39f3"
SCOPE="abf2cc2c47ca0c03b177fc0f5ca43dde5db7129c31eb032403b26d8c0d4aa717"
KEY="wsp-local-hia-real-precomplete-window-5177-v1"
COMPONENTS=["weights","encoder","tokenizer","preprocessor","projection","features","input_world_law","numeric_profile","generation"]
EXPECTED_PATHS={
 "restoration_receipt":CONTEXT/"TRANSPORT_COMPLETE.json",
 "proposal_receipt":CONTEXT/"proposal/PROPOSAL_RECEIPT.json",
 "not_ready_profile":CONTEXT/"proposal/PROFILE_NOT_READY.json",
 "review_required":CONTEXT/"proposal/REVIEW_REQUIRED.json",
 "pipeline":CONTEXT/"proposal/FEATURE_PIPELINE.json",
 "registry":CONTEXT/"proposal/OWNER_REGISTRY.json",
 "operator_review":CONTEXT/"proposal/OPERATOR_REVIEW_APPROVED.json",
 "ready_profile":CONTEXT/"proposal/PROFILE_READY.json",
}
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
def validate_binding(b):
    need(set(b)=={"schema","status","metadata_authority","activation_authority","files","transaction_request","effect_admission"},"closed actual binding")
    need(b["schema"]=="wsp-local-hia-precomplete-actual-binding-v1" and
         b["status"]=="ROOT_REVIEWED_READY_AND_EFFECT_APPROVED","actual root approval still required")
    for role in ("metadata_authority","activation_authority"):
        r=b[role]
        need(set(r)=={"publication_commit","request_sha256","receipt_sha256","status"} and
             digest(r["publication_commit"],40) and digest(r["request_sha256"]) and digest(r["receipt_sha256"]) and
             r["status"]=="ROOT_REVIEWED_COMPLETE","complete independently reviewed provenance")
    need(set(b["files"])==set(EXPECTED_PATHS),"exact eight metadata roles")
    for role,p in EXPECTED_PATHS.items():
        q=b["files"][role]
        need(set(q)=={"path","bytes","sha256"} and q["path"]==str(p) and
             type(q["bytes"]) is int and 0<q["bytes"]<=262144 and digest(q["sha256"]),"actual metadata pin: "+role)
    for role in ("transaction_request","effect_admission"):
        q=b[role];need(set(q)=={"bytes","sha256"} and type(q["bytes"]) is int and 0<q["bytes"]<=65536 and digest(q["sha256"]),"exact effect bytes")
def main():
    # The independent ROG wall timer survives the same-PID exec; its default
    # SIGALRM action ends the process even if SSH is lost. No descendant is spawned.
    signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.setitimer(signal.ITIMER_REAL,60.0)
    resource.setrlimit(resource.RLIMIT_CPU,(30,30));resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
    allowed=os.sched_getaffinity(0);need(bool(allowed),"nonempty CPU affinity");cpu=min(allowed);os.sched_setaffinity(0,{cpu})
    need(sys.byteorder=="little" and os.uname().sysname=="Linux" and os.uname().machine=="x86_64","qualified native host ABI")
    need(len(sys.argv)==4 and digest(sys.argv[1]) and digest(sys.argv[2]) and digest(sys.argv[3],40),"frozen source/packet/commit")
    need(Path(sys.executable).resolve()==PYTHON.resolve() and not PYTHON.is_symlink(),"fixed interpreter path")
    fd=open_directory(PYTHON.parent)
    try:pf=os.open(PYTHON.name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=fd)
    finally:os.close(fd)
    with os.fdopen(pf,"rb") as stream:
        ps=os.fstat(stream.fileno());need(stat.S_ISREG(ps.st_mode) and ps.st_size<=67108864,"bounded interpreter")
        h=hashlib.sha256();total=0
        while True:
            chunk=stream.read(1048576)
            if not chunk:break
            total+=len(chunk);h.update(chunk)
        pe=os.fstat(stream.fileno())
        need(total==ps.st_size and (ps.st_dev,ps.st_ino,ps.st_size,ps.st_mtime_ns,ps.st_ctime_ns)==
             (pe.st_dev,pe.st_ino,pe.st_size,pe.st_mtime_ns,pe.st_ctime_ns) and h.hexdigest()==PYTHON_SHA,"fixed complete interpreter identity")
    raw=sys.stdin.buffer.read(196609);need(len(raw)<=196608 and sha(raw)==sys.argv[2],"exact approved native packet")
    p=parse(raw)
    need(set(p)=={"schema","remote_source","protocol","actual_binding","transaction_request","effect_admission"} and
         p["schema"]=="wsp-local-hia-precomplete-execution-packet-v1","closed native packet")
    source=p["remote_source"].encode();protocol_raw=p["protocol"].encode()
    need(len(source)<=32768 and sha(source)==sys.argv[1] and
         sys.orig_argv[sys.orig_argv.index("-c")+1].encode()==source,"actual remote source")
    protocol=parse(protocol_raw)
    need(protocol["schema"]=="wsp-local-hia-precomplete-execution-protocol-v1" and
         protocol["source_files"]["remote_native.py"]=={"bytes":len(source),"sha256":sha(source)} and
         protocol["adapter_protocol_sha256"]==ADAPTER_SHA and
         protocol["native_hard_cap"]=={"controller":11,"patch":2},"frozen native scope")
    binding_raw=p["actual_binding"].encode();b=parse(binding_raw);validate_binding(b)
    first_fence=fence()
    metadata={}
    for role,spec in b["files"].items():
        metadata[role]=parse(read_file(spec["path"],{k:spec[k] for k in ("bytes","sha256")}))
    need(metadata["restoration_receipt"]["status"]=="retained_bytes_restored_in_new_context" and
         metadata["restoration_receipt"]["original_operator_history"]=="UNKNOWN" and
         metadata["restoration_receipt"]["profile_activated"] is False,"retained new-context restoration")
    pending,ready=metadata["not_ready_profile"],metadata["ready_profile"]
    pr=metadata["proposal_receipt"]
    need(pr["status"]=="NOT_READY" and pr["profile_sha256"]==b["files"]["not_ready_profile"]["sha256"] and
         pr["pipeline_sha256"]==b["files"]["pipeline"]["sha256"] and
         pr["registry_sha256"]==b["files"]["registry"]["sha256"] and
         pr["source_protocol_sha256"]==ADAPTER_SHA and pr["native_model_solver_DP_calls"]==0 and
         pr["automatically_claimed_operator_review"] is False,"actual proposal receipt")
    expected_review=dict(metadata["review_required"],claims_reviewed=True,
                          reviewed_components=COMPONENTS,typed_na_claims=["tokenizer"])
    need(metadata["operator_review"]==expected_review,"unchanged original explicit semantic review contract")
    expected_ready=parse(canonical(pending))
    need(pending["status"]=="NOT_READY","original pending profile required")
    expected_ready["files"]["review"]=b["files"]["operator_review"]
    expected_ready.update(status="READY",unresolved=[])
    need(ready==expected_ready and ready["session_id"]==SESSION and ready["scope"]["scope_id"]==SCOPE and
         ready["scope"]["principal_uid"]==os.getuid(),"only the original checked activation delta")
    expected_directories={"core_root":CONTEXT/"dependencies/core/wsp_native_candidate_transaction",
       "wiring_root":CONTEXT/"dependencies/wiring","controller_target":CONTEXT/"dependencies/controller_target",
       "patch_target":CONTEXT/"dependencies/patch_target","prepared_root":CONTEXT/"prepared",
       "journal_root":CONTEXT/"journal"}
    need(ready["paths"]=={k:str(v) for k,v in expected_directories.items()},"one isolated restored context")
    adapter_raw=read_file(ADAPTER/"SOURCE_PROTOCOL.json",{"bytes":2761,"sha256":ADAPTER_SHA})
    adapter_protocol=parse(adapter_raw)
    for name,spec in adapter_protocol["files"].items():
        need(Path(name).name==name,"flat unchanged adapter source");read_file(ADAPTER/name,spec,1048576,False)
    txraw=p["transaction_request"].encode();araw=p["effect_admission"].encode()
    need({"bytes":len(txraw),"sha256":sha(txraw)}==b["transaction_request"] and
         {"bytes":len(araw),"sha256":sha(araw)}==b["effect_admission"],"exact root-approved effect")
    tx,ad=parse(txraw),parse(araw)
    recipe=metadata["registry"]["recipes"]["q26_wsp32_current_profile"]
    identity_seed={"purpose":KEY,"profile_sha256":b["files"]["ready_profile"]["sha256"],"adapter_protocol_sha256":ADAPTER_SHA}
    expected_tx={"session_id":SESSION,"request_id":sha(canonical(identity_seed)),"op":"patch","params":{
       "schema":"hepta.weight.local-hia-retained-request.v1","profile_id":"fit53-retained-f64-local-v1",
       "registry_sha256":b["files"]["registry"]["sha256"],"recipe_id":"q26_wsp32_current_profile",
       "input_binding_sha256":"8b543328a1aba47c4be2b470014fd5d1dc2bff687fc9d53630f09d64518aa881",
       "parent_artifact_sha256":recipe["parent_triplet"][0],"expected_goal_sha256":GOAL,
       "identity":recipe["identity"],"feature_pipeline_manifest_sha256":b["files"]["pipeline"]["sha256"],
       "training":{"policy":"inference_only"}}}
    expected_ad={"schema":"wsp-local-hia-effect-admission-v1","request_sha256":sha(txraw),
       "profile_sha256":b["files"]["ready_profile"]["sha256"],"adapter_protocol_sha256":ADAPTER_SHA,
       "effect":"one_isolated_retained_transaction","native_hard_cap":{"controller":11,"patch":2},
       "retry":0,"production_eligible":False}
    need(tx==expected_tx and ad==expected_ad,"single original Q26 window and exact admission")
    final_fence=fence()
    basefd=open_directory(BASE,True)
    try:os.mkdir(OUT.name,mode=0o700,dir_fd=basefd);os.fsync(basefd)
    finally:os.close(basefd)
    d=open_directory(OUT,True)
    try:
        for name,value in (("EXECUTION_PACKET.json",raw),("ACTUAL_BINDING.json",binding_raw),
                           ("TRANSACTION_REQUEST.json",txraw),("EFFECT_ADMISSION.json",araw),
                           ("remote_native.py",source),("PROTOCOL_FROZEN.json",protocol_raw)):
            write_new(d,name,value)
        argv=[str(PYTHON),"-B","-E","-s",str(ADAPTER/"qualify_precomplete_real.py"),
          "--request",str(OUT/"TRANSACTION_REQUEST.json"),"--request-sha256",sha(txraw),
          "--profile",str(EXPECTED_PATHS["ready_profile"]),"--profile-sha256",b["files"]["ready_profile"]["sha256"],
          "--admission",str(OUT/"EFFECT_ADMISSION.json"),"--admission-sha256",sha(araw),
          "--output",str(OUT/"evidence")]
        intent={"schema":"wsp-local-hia-real-precomplete-exec-intent-v1","publication_commit":sys.argv[3],
          "source_sha256":sha(source),"packet_sha256":sha(raw),"protocol_sha256":sha(protocol_raw),
          "actual_binding_sha256":sha(binding_raw),"argv":argv,"same_pid_exec":True,"cpu_affinity":[cpu],
          "RLIMIT_CPU":30,"RLIMIT_AS":268435456,"kernel_wall_timer_seconds_total":60,
          "first_fence":first_fence,"last_preclaim_fence":final_fence,
          "native_hard_cap":{"controller":11,"patch":2},"new_model_solver_DP_training_build_calls":0,
          "profile_activation_performed_here":False,"production_adoption":False,"retry":False}
        write_new(d,"EXEC_INTENT.json",canonical(intent))
    finally:os.close(d)
    env={k:v for k,v in os.environ.items() if k not in ("PYTHONPATH","PYTHONHOME")}
    env.update(PYTHONNOUSERSITE="1",PYTHONDONTWRITEBYTECODE="1",OMP_NUM_THREADS="1",OPENBLAS_NUM_THREADS="1")
    os.chdir(ADAPTER)
    os.execve(PYTHON,argv,env)

if __name__=="__main__":
    try:main()
    except BaseException as e:
        # Before the claim, a durable failure file is not promised. After the
        # qualifier exec, its existing evidence/ledger is the authority.
        record={"schema":"wsp-local-hia-precomplete-preflight-failure-v1",
                "type":type(e).__name__,"message":str(e)[:1024],"native_calls_by_this_launcher":0,
                "retry":False,"production_adoption":False}
        sys.stdout.write(canonical(record).decode()+"\n");sys.stdout.flush()
        raise SystemExit(2)
