"""One application-output gate. Never execute or repair the original job."""
import hashlib,json,os,resource,signal,stat,sys,time

BASE="/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/txn_local_adapter_20261214_5177_v2"
LEAF="profile_context_v1"
JOB="/home/qian-qi/.local/state/hepta-runtime-mac-worker/jobs/1a276d4f0d9-10ced-1b637"
PY="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
PYSHA="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
DIGEST="c39198c4ca0c6a14752dd3609db093340fd95b37ac3cc9413fd187b44266a4a6"
OLD_SOURCE="5d3bb46e806634fbe6a76322c5c74691782094f2f955312b610624df5bdd67d1"
OLD_PACKET="84b10f1633150e40b5ed0c8ccae16387381225eb17dcef37329626accc14d6fd"
INPUTS={"request.json":(22890,"5d60b1ad9a64f339c7f3683076d16c5f4663f6be1da4912d56ec1cf39bba3d0e"),
        "runner.py":(40463,"65564ce756f3a341def2cf34b2c0d54ef3e75960923c6002c4c56db13564ebf1"),
        "stdin.bin":(338324,OLD_PACKET)}
COUNTS={"original_file_read_attempts":0,"original_file_bytes_verified":0,"bounded_file_read_bytes":0,"python_ELF_bytes":0,
        "mkdir_attempts":0,"record_create_attempts":0,"record_bytes_submitted":0,
        "directory_fsyncs":0,"file_fsyncs":0}
def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def encode(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def ident(st):return {"device":st.st_dev,"inode":st.st_ino,"uid":st.st_uid,"mode":stat.S_IMODE(st.st_mode)}
def stamp(st):return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
def open_chain(path):
    need(path.startswith("/") and all(p not in (".","..","") for p in path[1:].split("/")),"canonical fixed directory")
    fds=[os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)]
    ids=[ident(os.fstat(fds[0]))]
    try:
        for part in path[1:].split("/"):
            fd=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fds[-1])
            fds.append(fd);ids.append(ident(os.fstat(fd)))
        return fds,ids
    except BaseException:
        for fd in reversed(fds):os.close(fd)
        raise
def close_chain(fds):
    for fd in reversed(fds):os.close(fd)
def verify_chain(path,expected):
    fds,ids=open_chain(path)
    try:need(ids==expected,"fixed parent directory identity changed")
    finally:close_chain(fds)
def syncdir(fd):
    os.fsync(fd);COUNTS["directory_fsyncs"]+=1
def read_at(fd,name,size,digest):
    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
    try:
        a=os.fstat(f)
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_uid==os.getuid()
             and not(a.st_mode&0o022) and a.st_size==size,"fixed owned regular input")
        chunks=[];used=0
        while True:
            b=os.read(f,min(65536,size+1-used))
            if not b:break
            COUNTS["bounded_file_read_bytes"]+=len(b);need(COUNTS["bounded_file_read_bytes"]<=450000,"metadata byte ceiling")
            chunks.append(b);used+=len(b);need(used<=size,"input extent changed")
        raw=b"".join(chunks)
        need(stamp(a)==stamp(os.fstat(f))==stamp(os.stat(name,dir_fd=fd,follow_symlinks=False))
             and len(raw)==size and sha(raw)==digest,"input identity or stability")
        return raw
    finally:os.close(f)
def write_new(fd,name,raw):
    need(name in ("APPLICATION_OUTPUT_FENCE.json","FENCE_COMMIT.json") and len(raw)<=16384,"finite fence output")
    COUNTS["record_create_attempts"]+=1;need(COUNTS["record_create_attempts"]<=2,"two create-only records")
    out=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
    try:
        with os.fdopen(os.dup(out),"wb") as f:
            n=f.write(raw);COUNTS["record_bytes_submitted"]+=n;need(n==len(raw),"short fence write")
            f.flush();os.fsync(f.fileno());COUNTS["file_fsyncs"]+=1
    finally:os.close(out)
    syncdir(fd);need(read_at(fd,name,len(raw),sha(raw))==raw,"fence readback")
    return {"name":name,"bytes":len(raw),"sha256":sha(raw)}

def main():
    # Kernel-enforced SIGALRM default action remains armed across all metadata IO.
    # No Python handler converts this deadline to a retry or continued write.
    signal.signal(signal.SIGALRM,signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL,30.0)
    resource.setrlimit(resource.RLIMIT_CPU,(10,10))
    resource.setrlimit(resource.RLIMIT_AS,(134217728,134217728))
    os.umask(0o077)
    started=time.monotonic()
    result={"schema":"wsp-metadata-application-output-fence-result-v1",
        "status":"PRECHECK_INCOMPLETE","gate_created":False,"durable_completion_observed":False,
        "original_job_id":"1a276d4f0d9-10ced-1b637","original_request_digest":DIGEST,
        "operator_history":"UNKNOWN","operator_retirement_claim":False,
        "global_quiescence_claim":False,"original_payload_invocations_by_this_fence":0,
        "native_model_solver_DP_build_calls":0,"profile_activation":False,"admission":False}
    fds=[];jobfds=[];gate=None;rc=2
    try:
        need(sys.platform=="linux" and os.getuid()==os.geteuid()==1000,"fixed ROG account/platform")
        need(sys.executable==PY and tuple(sys.version_info[:2])==(3,12),"fixed ROG Python path")
        need(0 in os.sched_getaffinity(0),"CPU0 available")
        os.sched_setaffinity(0,{0})
        need(len(sys.argv)==4 and len(sys.argv[1])==len(sys.argv[2])==64
             and len(sys.argv[3])==40 and all(c in "0123456789abcdef" for x in sys.argv[1:] for c in x),"frozen arguments")
        source=sys.orig_argv[sys.orig_argv.index("-c")+1].encode()
        need(sha(source)==sys.argv[1],"actual fence source identity")
        protocol_raw=sys.stdin.buffer.read(16385)
        need(len(protocol_raw)<=16384 and sha(protocol_raw)==sys.argv[2],"frozen protocol bytes")
        protocol=json.loads(protocol_raw)
        need(protocol["schema"]=="wsp-metadata-application-output-fence-protocol-v1"
             and protocol["source_files"]["application_fence.py"]["sha256"]==sys.argv[1]
             and protocol["original_request_digest"]==DIGEST and protocol["original_source_sha256"]==OLD_SOURCE
             and protocol["original_packet_sha256"]==OLD_PACKET and protocol["original_out"]==BASE+"/"+LEAF,
             "exact application gate contract")
        result.update(source_sha256=sys.argv[1],protocol_sha256=sys.argv[2],publication_commit=sys.argv[3])
        pyfd=os.open(PY,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            st=os.fstat(pyfd);need(stat.S_ISREG(st.st_mode) and st.st_size<=67108864,"bounded interpreter ELF")
            h=hashlib.sha256()
            while True:
                b=os.read(pyfd,65536)
                if not b:break
                COUNTS["python_ELF_bytes"]+=len(b);need(COUNTS["python_ELF_bytes"]<=67108864,"ELF read cap")
                h.update(b)
            need(stamp(st)==stamp(os.fstat(pyfd)) and h.hexdigest()==PYSHA,"fixed interpreter ELF")
        finally:os.close(pyfd)
        jobfds,jobids=open_chain(JOB)
        inputs={}
        for name,(size,digest) in INPUTS.items():
            COUNTS["original_file_read_attempts"]+=1
            inputs[name]=read_at(jobfds[-1],name,size,digest)
            COUNTS["original_file_bytes_verified"]+=len(inputs[name])
        verify_chain(JOB,jobids)
        request=json.loads(inputs["request.json"]);packet=json.loads(inputs["stdin.bin"])
        need(request["job_id"]==result["original_job_id"] and request["job_dir"]==JOB
             and request["request_digest"]==DIGEST and request["request_fingerprint"]==DIGEST
             and request["cwd"]==BASE and request["executable"]==PY
             and request["stdin_path"]==JOB+"/stdin.bin","original request identity")
        need(request["args"]==["-B","-c",packet["outer_source"],OLD_SOURCE,OLD_PACKET,
             "e94b8e00735fcb4f6f73b70bd9e6f954c1dbf30d"]
             and sha(packet["outer_source"].encode())==OLD_SOURCE,"original payload remains bound")
        fds,parent_ids=open_chain(BASE);parent=ident(os.fstat(fds[-1]))
        need(parent["uid"]==1000 and not(parent["mode"]&0o022),"owned non-writable task parent")
        verify_chain(BASE,parent_ids)
        result["parent_identity"]=parent
        COUNTS["mkdir_attempts"]+=1
        try:os.mkdir(LEAF,0o700,dir_fd=fds[-1])
        except FileExistsError:
            result["status"]="EXISTING_OUTPUT_UNRESOLVED"
            result["existing_output_not_modified"]=True
            rc=3
        else:
            result["gate_created"]=True
            gate=os.open(LEAF,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fds[-1])
            gid=ident(os.fstat(gate));result["gate_identity"]=gid
            need(gid["uid"]==1000 and gid["mode"]==0o700,"new gate directory identity")
            syncdir(fds[-1])
            verify_chain(BASE,parent_ids)
            need(ident(os.stat(LEAF,dir_fd=fds[-1],follow_symlinks=False))==gid,"original output pathname identity")
            certificate={"schema":"wsp-application-output-gate-fence-v1",
                "phase":"ATOMIC_DIRECTORY_CREATED_PARENT_SYNCED","original_job_id":result["original_job_id"],
                "original_request_digest":DIGEST,"original_source_sha256":OLD_SOURCE,
                "original_packet_sha256":OLD_PACKET,"original_out":BASE+"/"+LEAF,
                "parent_identity":parent,"gate_identity":gid,"source_sha256":sys.argv[1],
                "protocol_sha256":sys.argv[2],"publication_commit":sys.argv[3],
                "static_proof_sha256":protocol["static_proof_sha256"],
                "assumptions":["unchanged original payload","stable parent/path identity","no external deletion or replacement"],
                "claim":"Only subsequent original application writes/exec behind its exclusive OUT.mkdir are blocked.",
                "operator_history":"UNKNOWN","operator_retirement_claim":False,
                "global_quiescence_claim":False,"native_or_profile_authority_granted":False}
            first=write_new(gate,"APPLICATION_OUTPUT_FENCE.json",encode(certificate))
            verify_chain(BASE,parent_ids)
            need(ident(os.stat(LEAF,dir_fd=fds[-1],follow_symlinks=False))==gid,"gate pathname changed")
            commit={"schema":"wsp-application-output-gate-commit-v1","fence_record":first,
                "gate_identity":gid,"parent_identity":parent,"protocol_sha256":sys.argv[2],
                "phase":"FENCE_RECORD_READ_BACK_AND_FILE_GATE_PARENT_SYNC_OBSERVED",
                "operator_history":"UNKNOWN","native_or_profile_authority_granted":False}
            second=write_new(gate,"FENCE_COMMIT.json",encode(commit))
            syncdir(fds[-1]);verify_chain(BASE,parent_ids)
            need(ident(os.stat(LEAF,dir_fd=fds[-1],follow_symlinks=False))==gid,"final gate pathname identity")
            result.update(status="APPLICATION_OUTPUT_FENCED_DURABLE",durable_completion_observed=True,
                          records=[first,second],claim_scope=certificate["claim"],assumptions=certificate["assumptions"])
            rc=0
    except BaseException as error:
        result["status"]=("UNRESOLVED_PARTIAL_GATE" if result["gate_created"] else
                          "UNRESOLVED_MKDIR_ATTEMPT" if COUNTS["mkdir_attempts"] else "PRECHECK_REJECTED")
        result["error"]={"type":type(error).__name__,"message":str(error)[:512]}
        # Never repair, delete, overwrite, or add failure files after an uncertain IO.
    finally:
        if gate is not None:os.close(gate)
        close_chain(jobfds);close_chain(fds)
    result.update(counts=COUNTS,wall_seconds=time.monotonic()-started,retry=False)
    raw=encode(result);need(len(raw)<=16384,"bounded terminal metadata")
    sys.stdout.buffer.write(raw);sys.stdout.buffer.flush()
    return rc
if __name__=="__main__":raise SystemExit(main())
