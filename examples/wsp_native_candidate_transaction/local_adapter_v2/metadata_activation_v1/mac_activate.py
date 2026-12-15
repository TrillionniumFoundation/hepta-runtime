"""Single Mac -> rog-ts metadata activation; no native or model effects."""
import base64,hashlib,json,os,selectors,shlex,signal,subprocess,sys,time
ROG_PY="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
REMOTE_SOURCE="\"\"\"One separately approved metadata activation; never native admission.\"\"\"\nimport hashlib,json,os,resource,signal,stat,sys\nfrom pathlib import Path\nBASE=Path(\"/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/txn_local_adapter_20261214_5177_v2\")\nCONTEXT=BASE/\"profile_context_after_application_fence_v1\"\nADAPTER=BASE/\"source_v2\"\nPROPOSAL=CONTEXT/\"proposal\"\nCLAIM=CONTEXT/\"activation_v1\"\nPYTHON=Path(\"/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12\")\nPYTHON_SHA=\"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff\"\nADAPTER_SHA=\"6e409bcbcb8cbf1588c512e2b1b35bea5bbe1859556ad0cc5463fb5557d5a7c4\"\nPENDING_SHA=\"96b51510058891bced01a3aaa0fbacb5d9f834dad037ff49084341294305b225\"\nREQUIRED_SHA=\"6b8d586d2e2519d51f6c7b3fbea4f024927cf7906a3ec589c3db7b7b5efb8f8f\"\nPROPOSAL_RECEIPT_SHA=\"62f71877dd5dbb43d4ac962068e780b758cd022e8f8d91f7ff33bf71d03e22eb\"\nROOT_REVIEW_SHA=\"26d635742a0ecb255a060c509765e4ac713e98ba09ad7e0b3adb7f8667373a7b\"\nREVIEW_SHA=\"e3e031d5dd097632e27f8ba17c868b09ee3d7c30bafc2e5929e9db3400a80224\"\nEXPECTED_READY_SHA=\"3c99069ab896c393a5069621b7cbffdfdd3b1e39889eb1da8ced6446a82cd5d6\"\nCOMPONENTS=[\"weights\",\"encoder\",\"tokenizer\",\"preprocessor\",\"projection\",\"features\",\"input_world_law\",\"numeric_profile\",\"generation\"]\ndef need(ok,message):\n    if not ok:raise ValueError(message)\ndef sha(b):return hashlib.sha256(b).hexdigest()\ndef canonical(v):return json.dumps(v,sort_keys=True,separators=(\",\",\":\"),allow_nan=False).encode()\ndef digest(x,n=64):return isinstance(x,str) and len(x)==n and all(c in \"0123456789abcdef\" for c in x)\ndef unique(pairs):\n    d={}\n    for k,v in pairs:\n        need(k not in d,\"duplicate JSON key\");d[k]=v\n    return d\ndef parse(raw):\n    return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda v:(_ for _ in ()).throw(ValueError(\"nonfinite JSON\")))\ndef identity(s):return {\"device\":s.st_dev,\"inode\":s.st_ino,\"mode\":stat.S_IMODE(s.st_mode),\"uid\":s.st_uid}\ndef open_directory(path,private=False):\n    p=Path(path);need(p.is_absolute() and \"..\" not in p.parts,\"absolute nontraversing directory\")\n    f=os.open(\"/\",os.O_RDONLY|os.O_DIRECTORY)\n    try:\n        for part in p.parts[1:]:\n            n=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=f);os.close(f);f=n\n        s=os.fstat(f)\n        if private:need(s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700,\"private same-uid directory\")\n        return f\n    except BaseException:\n        os.close(f);raise\ndef read_file(path,spec=None,cap=262144,owned=True):\n    p=Path(path);d=open_directory(p.parent)\n    try:f=os.open(p.name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)\n    finally:os.close(d)\n    with os.fdopen(f,\"rb\") as stream:\n        a=os.fstat(stream.fileno())\n        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<=a.st_size<=cap,\"bounded regular single-link file\")\n        if owned:need(a.st_uid==os.getuid() and not(a.st_mode&0o022),\"owned non-writable-by-others file\")\n        raw=stream.read(cap+1);b=os.fstat(stream.fileno())\n    need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==\n         (b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns) and len(raw)==a.st_size,\"stable complete file read\")\n    if spec is not None:need({\"bytes\":len(raw),\"sha256\":sha(raw)}==spec,\"exact bound file: \"+p.name)\n    return raw\ndef write_new(d,name,raw):\n    need(Path(name).name==name and len(raw)<=262144,\"bounded flat create-only record\")\n    f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)\n    with os.fdopen(f,\"wb\") as stream:\n        stream.write(raw);stream.flush();os.fsync(stream.fileno())\n    os.fsync(d)\ndef fence():\n    parent_expected={\"device\":66306,\"inode\":29301118,\"mode\":448,\"uid\":1000}\n    gate_expected={\"device\":66306,\"inode\":29273960,\"mode\":448,\"uid\":1000}\n    p=open_directory(BASE,True)\n    try:\n        need(identity(os.fstat(p))==parent_expected,\"reviewed stable fence parent\")\n        g=os.open(\"profile_context_v1\",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=p)\n        try:need(identity(os.fstat(g))==gate_expected,\"reviewed original application gate\")\n        finally:os.close(g)\n        for name,n,h in (\n          (\"APPLICATION_OUTPUT_FENCE.json\",1521,\"90a50ed649703de810885cbf22cdc41282ee36ea1dd4004b73499e376c062d6a\"),\n          (\"FENCE_COMMIT.json\",676,\"b94dfc6473346aa8a6bcd2e0802ed8afecd5af5c56fda9607f304fff331d52f2\")):\n            read_file(BASE/\"profile_context_v1\"/name,{\"bytes\":n,\"sha256\":h})\n        need(identity(os.stat(\"profile_context_v1\",dir_fd=p,follow_symlinks=False))==gate_expected,\"gate still identical\")\n    finally:os.close(p)\n    return {\"parent_identity\":parent_expected,\"gate_identity\":gate_expected,\n            \"original_operator_status\":\"UNKNOWN\",\"operator_retirement_claim\":False}\n\ndef main():\n    signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.setitimer(signal.ITIMER_REAL,60)\n    resource.setrlimit(resource.RLIMIT_CPU,(30,30));resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))\n    resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)\n    allowed=os.sched_getaffinity(0);need(bool(allowed),\"nonempty affinity\")\n    cpu=min(allowed);os.sched_setaffinity(0,{cpu})\n    need(len(sys.argv)==4 and digest(sys.argv[1]) and digest(sys.argv[2]) and digest(sys.argv[3],40),\n         \"root-approved source, compact packet and activation GO commit\")\n    source=sys.orig_argv[sys.orig_argv.index(\"-c\")+1].encode();need(sha(source)==sys.argv[1],\"actual activation source\")\n    need(Path(sys.executable).resolve()==PYTHON.resolve() and not PYTHON.is_symlink(),\"fixed Python path\")\n    pd=open_directory(PYTHON.parent)\n    try:fd=os.open(PYTHON.name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=pd)\n    finally:os.close(pd)\n    with os.fdopen(fd,\"rb\") as f:\n        before=os.fstat(f.fileno());need(stat.S_ISREG(before.st_mode) and before.st_size<=67108864,\"bounded interpreter\")\n        h=hashlib.sha256();count=0\n        while True:\n            b=f.read(1048576)\n            if not b:break\n            count+=len(b);h.update(b)\n        after=os.fstat(f.fileno())\n        need(count==before.st_size and h.hexdigest()==PYTHON_SHA and\n             (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==\n             (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),\"fixed complete Python\")\n    first_fence=fence()\n    packet_raw=sys.stdin.buffer.read(8193)\n    need(len(packet_raw)<=8192 and sha(packet_raw)==sys.argv[2],\"exact compact approval packet\")\n    packet=parse(packet_raw);need(set(packet)=={\"schema\",\"root_semantic_review\",\"operator_review\"} and\n          packet[\"schema\"]==\"wsp-exact-metadata-activation-approval-packet-v1\",\"closed metadata-only packet\")\n    root_raw=packet[\"root_semantic_review\"].encode();review_raw=packet[\"operator_review\"].encode()\n    need(len(root_raw)==1513 and sha(root_raw)==ROOT_REVIEW_SHA and\n         len(review_raw)==604 and sha(review_raw)==REVIEW_SHA,\"exact published root review and proposed implementation\")\n    root=parse(root_raw)\n    need(root[\"status\"]==\"SEMANTICS_REVIEWED_ACTIVATION_NOT_EXECUTED\" and root[\"profile_sha256\"]==PENDING_SHA\n         and root[\"reviewed_components\"]==COMPONENTS and root[\"typed_not_applicable\"]==[\"tokenizer\"]\n         and root[\"production_eligible\"] is False and root[\"native_effect_admission\"] is False,\"frozen root semantic boundary\")\n    pending_raw=read_file(PROPOSAL/\"PROFILE_NOT_READY.json\",{\"bytes\":8997,\"sha256\":PENDING_SHA})\n    required_raw=read_file(PROPOSAL/\"REVIEW_REQUIRED.json\",{\"bytes\":475,\"sha256\":REQUIRED_SHA})\n    receipt=parse(read_file(PROPOSAL/\"PROPOSAL_RECEIPT.json\",{\"bytes\":660,\"sha256\":PROPOSAL_RECEIPT_SHA}))\n    need(receipt[\"status\"]==\"NOT_READY\" and receipt[\"profile_sha256\"]==PENDING_SHA and\n         receipt[\"proof_file_count\"]==27 and receipt[\"automatically_claimed_operator_review\"] is False,\"original actual proposal\")\n    expected_review=dict(parse(required_raw),claims_reviewed=True,reviewed_components=COMPONENTS,typed_na_claims=[\"tokenizer\"])\n    need(parse(review_raw)==expected_review,\"only original three review differences\")\n    expected=parse(pending_raw);need(expected[\"status\"]==\"NOT_READY\",\"original pending status\")\n    expected[\"files\"][\"review\"]={\"path\":str(PROPOSAL/\"OPERATOR_REVIEW_APPROVED.json\"),\"bytes\":604,\"sha256\":REVIEW_SHA}\n    expected.update(status=\"READY\",unresolved=[])\n    need(sha(canonical(expected))==EXPECTED_READY_SHA,\"predetermined only allowed activation delta\")\n    adapter=parse(read_file(ADAPTER/\"SOURCE_PROTOCOL.json\",{\"bytes\":2761,\"sha256\":ADAPTER_SHA}))\n    for name,spec in adapter[\"files\"].items():\n        need(Path(name).name==name,\"flat unchanged source\");read_file(ADAPTER/name,spec,1048576,False)\n    final_fence=fence()\n\n    parent=open_directory(CONTEXT,True)\n    try:os.mkdir(CLAIM.name,0o700,dir_fd=parent);os.fsync(parent)\n    finally:os.close(parent)\n    d=open_directory(CLAIM,True)\n    try:\n        write_new(d,\"REMOTE_ACTIVATE.py\",source);write_new(d,\"ROOT_SEMANTIC_REVIEW.json\",root_raw)\n        out=open_directory(PROPOSAL,True)\n        try:\n            for name in (\"OPERATOR_REVIEW_APPROVED.json\",\"PROFILE_READY.json\",\"PROFILE_READY.json.activation_candidate.json\"):\n                try:os.stat(name,dir_fd=out,follow_symlinks=False)\n                except FileNotFoundError:continue\n                raise FileExistsError(\"activation output already exists: \"+name)\n            write_new(out,\"OPERATOR_REVIEW_APPROVED.json\",review_raw)\n        finally:os.close(out)\n        argv=[str(PYTHON),\"-B\",\"-E\",\"-s\",str(ADAPTER/\"prepare_profile.py\"),\"activate\",\n             \"--proposal\",str(PROPOSAL/\"PROFILE_NOT_READY.json\"),\"--proposal-sha256\",PENDING_SHA,\n             \"--review\",str(PROPOSAL/\"OPERATOR_REVIEW_APPROVED.json\"),\"--review-sha256\",REVIEW_SHA,\n             \"--output\",str(PROPOSAL/\"PROFILE_READY.json\")]\n        write_new(d,\"ACTIVATION_EXEC_INTENT.json\",canonical({\n          \"schema\":\"wsp-exact-profile-activation-intent-v1\",\"root_semantic_review_and_activation_GO_commit\":sys.argv[3],\n          \"root_semantic_review_original_commit\":\"dc1314bbe6e9edb1f2612c991030da7ee4b786b0\",\n          \"root_semantic_review_sha256\":ROOT_REVIEW_SHA,\"preflight_source_sha256\":sys.argv[1],\n          \"compact_approval_packet_sha256\":sys.argv[2],\"adapter_protocol_sha256\":ADAPTER_SHA,\n          \"original_proposal_sha256\":PENDING_SHA,\"explicit_review_sha256\":REVIEW_SHA,\n          \"expected_READY_sha256\":EXPECTED_READY_SHA,\"argv\":argv,\"same_pid_exec\":True,\n          \"CPU_affinity\":[cpu],\"RLIMIT_CPU\":30,\"RLIMIT_AS\":268435456,\"kernel_wall_timer_seconds_total\":60,\n          \"first_fence\":first_fence,\"last_preclaim_fence\":final_fence,\n          \"native_effect_admission_created\":False,\"native_model_solver_DP_build_calls\":0,\n          \"retry\":False,\"production_adoption\":False,\"expected_output_is_not_actual_completion\":True}))\n    finally:os.close(d)\n    env={k:v for k,v in os.environ.items() if k not in (\"PYTHONPATH\",\"PYTHONHOME\")}\n    env.update(PYTHONNOUSERSITE=\"1\",PYTHONDONTWRITEBYTECODE=\"1\",OMP_NUM_THREADS=\"1\",OPENBLAS_NUM_THREADS=\"1\")\n    os.chdir(ADAPTER);os.execve(PYTHON,argv,env)\nif __name__==\"__main__\":\n    try:main()\n    except BaseException as e:\n        sys.stdout.write(canonical({\"schema\":\"wsp-profile-activation-preflight-failure-v1\",\n          \"type\":type(e).__name__,\"message\":str(e)[:1024],\"retry\":False,\"native_calls\":0,\n          \"production_adoption\":False}).decode()+\"\\n\");sys.stdout.flush();raise SystemExit(2)\n"
REMOTE_SHA="60d3b5a434dde87cfe8e9e492556ba1121169e7368d91d09afbf49ecfbb4a19d"
PACKET_SHA="b6767dc3b44229b86f00fcf9f6cafaf69d61bdc684a8851d0ca507635aec0c6b"
EXPECTED_READY_SHA="3c99069ab896c393a5069621b7cbffdfdd3b1e39889eb1da8ced6446a82cd5d6"
def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def emit(v):
    raw=(json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
    need(len(raw)<=131072,"bounded gateway receipt")
    sys.stdout.buffer.write(raw);sys.stdout.buffer.flush()
def ssh_once(argv,data):
    start=time.monotonic();end=start+80
    p=None;sel=selectors.DefaultSelector();buf={"stdout":bytearray(),"stderr":bytearray()}
    r={"launch_attempts":1,"launch_returned":False,"reaped":False,"exit_code":None,
       "stdin_complete":False,"owned_ssh_group_kill_attempts":0,"error":None}
    sent=0
    try:
        p=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            bufsize=0,close_fds=True,start_new_session=True)
        r["launch_returned"]=True
        for stream,role,mode in ((p.stdin,"stdin",selectors.EVENT_WRITE),
                (p.stdout,"stdout",selectors.EVENT_READ),(p.stderr,"stderr",selectors.EVENT_READ)):
            os.set_blocking(stream.fileno(),False);sel.register(stream,mode,role)
        # Keep leader unreaped until drain/timeout; its PID cannot be reused for a foreign group.
        while sel.get_map():
            remaining=end-time.monotonic()
            if remaining<=0:raise TimeoutError("80-second SSH metadata activation transport deadline")
            for k,unused in sel.select(min(.2,remaining)):
                f,role=k.fileobj,k.data
                try:
                    if role=="stdin":
                        n=os.write(f.fileno(),data[sent:sent+8192])
                        if n<=0:raise BrokenPipeError("SSH stdin made no progress")
                        sent+=n
                        if sent==len(data):
                            r["stdin_complete"]=True;sel.unregister(f);f.close()
                    else:
                        block=os.read(f.fileno(),8192)
                        if not block:sel.unregister(f);f.close()
                        else:
                            cap=32768 if role=="stdout" else 8192
                            need(len(buf[role])+len(block)<=cap,"SSH "+role+" byte ceiling")
                            buf[role].extend(block)
                except BlockingIOError:pass
                except BrokenPipeError:
                    if role!="stdin":raise
                    sel.unregister(f);f.close()
        remaining=end-time.monotonic()
        if remaining<=0:raise TimeoutError("SSH exit deadline")
        r["exit_code"]=p.wait(timeout=remaining);r["reaped"]=True
    except BaseException as e:
        r["error"]={"type":type(e).__name__,"message":str(e)[:512]}
        if p is not None and not r["reaped"]:
            r["owned_ssh_group_kill_attempts"]+=1
            try:os.killpg(p.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            except BaseException as k:r["kill_error"]=type(k).__name__
            try:r["exit_code"]=p.wait(timeout=3);r["reaped"]=True
            except BaseException as w:r["reap_error"]=type(w).__name__
    finally:
        sel.close()
        if p is not None:
            for f in (p.stdin,p.stdout,p.stderr):
                try:f.close()
                except BaseException:pass
    r.update(stdin_bytes_sent=sent,wall_seconds=time.monotonic()-start)
    return r,bytes(buf["stdout"]),bytes(buf["stderr"])

def main():
    need(sys.platform=="darwin","fixed Mac transport")
    need(len(sys.argv)==3 and len(sys.argv[1])==64 and len(sys.argv[2])==40 and
         all(c in "0123456789abcdef" for x in sys.argv[1:] for c in x),"actual source and root activation GO commit")
    orig=getattr(sys,"orig_argv",None)
    if orig is not None:need("-c" in orig and sha(orig[orig.index("-c")+1].encode())==sys.argv[1],"actual gateway body")
    raw=sys.stdin.buffer.read(8193)
    need(len(raw)==2413 and sha(raw)==PACKET_SHA and sha(REMOTE_SOURCE.encode())==REMOTE_SHA,"compact exact source/review packet")
    packet=json.loads(raw)
    need(set(packet)=={"schema","root_semantic_review","operator_review"} and
         packet["schema"]=="wsp-exact-metadata-activation-approval-packet-v1","metadata-only activation packet")
    remote=[ROG_PY,"-B","-E","-s","-c",REMOTE_SOURCE,REMOTE_SHA,PACKET_SHA,sys.argv[2]]
    argv=["/usr/bin/ssh","-T","-o","BatchMode=yes","-o","ConnectTimeout=10",
          "-o","ConnectionAttempts=1","-o","LogLevel=ERROR","rog-ts",shlex.join(remote)]
    emit({"schema":"wsp-exact-profile-activation-gateway-intent-v1","GO_publication_commit":sys.argv[2],
          "gateway_sha256":sys.argv[1],"remote_source_sha256":REMOTE_SHA,"packet_sha256":PACKET_SHA,
          "ROG_same_pid_exec":True,"ROG_CPU_seconds":30,"ROG_AS_bytes":268435456,"ROG_kernel_timer_seconds":60,
          "ssh_attempts_max":1,"native_model_solver_DP_build_calls":0,"retry":False,"production_adoption":False})
    transport,out,err=ssh_once(argv,raw)
    result=None;passed=False
    try:
        result=json.loads(out)
        passed=(transport["exit_code"]==0 and transport["reaped"] and transport["stdin_complete"]
                and transport["error"] is None and result=={"status":"READY","profile_sha256":EXPECTED_READY_SHA,
                     "native_model_solver_DP_calls":0,"effect_admission_still_required":True})
    except (ValueError,TypeError):pass
    emit({"schema":"wsp-exact-profile-activation-gateway-result-v1",
          "status":"REMOTE_READY_REPORTED_REQUIRES_READBACK" if passed else "UNRESOLVED_OR_REFUSED",
          "GO_publication_commit":sys.argv[2],"gateway_sha256":sys.argv[1],"remote_source_sha256":REMOTE_SHA,
          "packet_sha256":PACKET_SHA,"transport":transport,"remote_result":result,
          "stdout_base64":base64.b64encode(out).decode(),"stderr_base64":base64.b64encode(err).decode(),
          "stdout_sha256":sha(out),"stderr_sha256":sha(err),"independent_READY_full_readback_required":True,
          "native_effect_admission_created":False,"new_native_model_solver_DP_build_calls":0,
          "original_operator_history":"UNKNOWN","operator_retirement_claim":False,
          "retry":False,"production_adoption":False})
    return 0 if passed else 2
if __name__=="__main__":
    try:raise SystemExit(main())
    except SystemExit:raise
    except BaseException as e:
        emit({"schema":"wsp-profile-activation-gateway-preflight-failure-v1","type":type(e).__name__,
              "message":str(e)[:1024],"retry":False,"native_calls":0,"production_adoption":False})
        raise SystemExit(2)
