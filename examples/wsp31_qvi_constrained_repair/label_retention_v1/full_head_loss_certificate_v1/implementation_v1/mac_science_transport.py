"""Mac-only bounded transport to the existing rog-ts SSH alias; no science executes on Mac."""
from pathlib import Path
import hashlib,json,os,resource,selectors,shlex,signal,subprocess,sys,time,traceback

EXPECTED_PHASE="science"
GUARD_SHA="418024fe503efdb1b5c57591d711dc00c07bb444d8c9a7abcd1bee9aa6c81e64"
ROG_PYTHON="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
PHASES={"stage":{"outer":175,"key":"wsp31-full90-mac-rogts-stage-20261214-5177-v1"},
        "science":{"outer":2390,"key":"wsp31-full90-mac-rogts-science-20261214-5177-v1"}}
SSH=["/usr/bin/ssh","-T","-o","BatchMode=yes","-o","ConnectTimeout=10","-o","ConnectionAttempts=1",
     "-o","LogLevel=ERROR","-o","ServerAliveInterval=10","-o","ServerAliveCountMax=3","rog-ts"]
LOG_CAP=8388608

def need(ok,message):
    if not ok:raise RuntimeError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def write_new(path,raw):
    with path.open("xb") as stream:
        need(stream.write(raw)==len(raw),"Transport receipt short write")
        stream.flush();os.fsync(stream.fileno())
    need(path.read_bytes()==raw,"Transport receipt readback")
    return {"name":path.name,"bytes":len(raw),"sha256":sha(raw)}
def save(path,value):
    return write_new(path,(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode())
def terminate_ssh(process):
    if process is None or process.poll() is not None:return
    try:os.killpg(process.pid,signal.SIGTERM)
    except ProcessLookupError:pass
    try:process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        try:process.wait(timeout=1)
        except subprocess.TimeoutExpired:pass

def main():
    started=time.monotonic();os.umask(0o077)
    process=None;owner=None;phase=None;failure=None;selector=None;streams={}
    ready=False;go_intent=False;go_written=False;remote_final=None
    byte_counts={"stdout":0,"stderr":0};hashes={k:hashlib.sha256() for k in byte_counts}
    def alarm(signum,frame):raise TimeoutError("Fixed Mac transport wall deadline")
    def interrupted(signum,frame):raise RuntimeError("Mac transport interrupted")
    signal.signal(signal.SIGALRM,alarm);signal.setitimer(signal.ITIMER_REAL,15)
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    resource.setrlimit(resource.RLIMIT_CPU,(20,20))
    try:
        need(len(sys.argv)==2 and len(sys.argv[1])==64,"Exact immutable envelope SHA argument")
        raw=sys.stdin.buffer.read(1048577)
        need(len(raw)<=1048576 and raw.endswith(b"\n") and sha(raw)==sys.argv[1],"Exact envelope identity")
        envelope=json.loads(raw);phase=envelope["phase"]
        need(phase==EXPECTED_PHASE and envelope["owner_id"]==PHASES[phase]["key"],"Fixed transport phase/owner")
        need(envelope["schema"]=="wsp31-full90-mac-rogts-envelope-v1" and
             sha(envelope["remote_guard_source"].encode())==GUARD_SHA and
             envelope["program_executable"]==ROG_PYTHON,"Frozen guard/interpreter identity")
        root=Path.home()/"wsp31_full90_rogts_transport_5177_v1"
        root.mkdir(mode=0o700,exist_ok=True);need(root.resolve()==root,"Mac task path must not be symlink")
        owner=root/phase;owner.mkdir(mode=0o700,exist_ok=False)
        write_new(owner/"ENVELOPE_PUBLIC.json",raw)
        remote_argv=[ROG_PYTHON,"-I","-B","-c",envelope["remote_guard_source"],sha(raw)]
        remote_command=shlex.join(remote_argv)
        ssh_argv=SSH+[remote_command]
        save(owner/"TRANSPORT_CLAIM.json",{"key":PHASES[phase]["key"],"phase":phase,
            "envelope_sha256":sha(raw),"remote_guard_source_sha256":GUARD_SHA,
            "ssh_argv_prefix":SSH,"remote_command_sha256":sha(remote_command.encode()),
            "remote_command_construction":"shlex.join exact argv; one SSH command argument",
            "remote_target_alias":"rog-ts","Mac_role":"transport only",
            "ROG_limits_enforced_by":"remote_guard child admission and independent watchdog",
            "original_OUT":envelope["original_OUT"],"go_intent":False,"no_retry":True})
        need(time.monotonic()-started<15,"Readiness budget consumed before SSH launch")
        deadline=started+PHASES[phase]["outer"]
        ready_deadline=started+15
        signal.setitimer(signal.ITIMER_REAL,max(0.01,deadline-time.monotonic()))
        for kind in ("stdout","stderr"):streams[kind]=(owner/("ssh."+kind+".log")).open("xb")
        process=subprocess.Popen(ssh_argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                 start_new_session=True,close_fds=True,bufsize=0)
        for stream in (process.stdin,process.stdout,process.stderr):os.set_blocking(stream.fileno(),False)
        selector=selectors.DefaultSelector()
        selector.register(process.stdin,selectors.EVENT_WRITE,"stdin")
        selector.register(process.stdout,selectors.EVENT_READ,"stdout")
        selector.register(process.stderr,selectors.EVENT_READ,"stderr")
        input_registered=True;outgoing=raw;sent=0;stdout_line=bytearray()
        while selector.get_map():
            now=time.monotonic()
            need(now<deadline,"Mac transport outer wall exceeded")
            if not go_written:need(now<ready_deadline,"No complete release within fixed 15-second readiness window")
            for key,mask in selector.select(timeout=0.1):
                kind=key.data;stream=key.fileobj
                if kind=="stdin":
                    if go_intent:need(time.monotonic()<ready_deadline,"Release window closed before GO write")
                    try:n=os.write(stream.fileno(),outgoing[sent:sent+16384])
                    except BlockingIOError:continue
                    need(n>0,"SSH stdin made no progress");sent+=n
                    if sent==len(outgoing):
                        selector.unregister(stream);input_registered=False
                        if go_intent:
                            go_written=True
                            save(owner/"GO_WRITTEN.json",{"envelope_sha256":sha(raw),
                                "complete_release_line_written":True,
                                "remote_execution_must_be_confirmed_from_same_owner":True})
                            stream.close()
                    continue
                try:chunk=os.read(stream.fileno(),16384)
                except BlockingIOError:continue
                if not chunk:
                    selector.unregister(stream);stream.close();continue
                byte_counts[kind]+=len(chunk);need(byte_counts[kind]<=LOG_CAP,"Fixed SSH log byte cap")
                need(streams[kind].write(chunk)==len(chunk),"SSH log short write")
                hashes[kind].update(chunk)
                if kind=="stdout":
                    stdout_line.extend(chunk);need(len(stdout_line)<=131072,"Fixed stdout framing cap")
                    while b"\n" in stdout_line:
                        line,rest=stdout_line.split(b"\n",1);stdout_line=bytearray(rest)
                        try:item=json.loads(line)
                        except (ValueError,UnicodeDecodeError):continue
                        if not isinstance(item,dict):continue
                        if item.get("event")=="READY_FOR_SINGLE_EXEC":
                            need(not ready and not go_intent and sent==len(raw),"Single ready/release transition")
                            need(time.monotonic()<ready_deadline and item.get("phase")==phase and
                                 item.get("owner_id")==PHASES[phase]["key"] and
                                 item.get("envelope_sha256")==sha(raw),"Authenticated route ready binding")
                            ready=True;go_intent=True
                            save(owner/"GO_INTENT.json",{"envelope_sha256":sha(raw),"ready_event":item,
                                "one_release_max":1,"intent_persisted_before_any_GO_byte":True})
                            outgoing+=("GO "+sha(raw)+"\n").encode()
                            if not input_registered:
                                selector.register(process.stdin,selectors.EVENT_WRITE,"stdin")
                                input_registered=True
                        elif item.get("event")=="REMOTE_OWNER_FINAL":
                            need(item.get("owner_id")==PHASES[phase]["key"] and remote_final is None,
                                 "Fixed unique remote final event")
                            remote_final=item
                            save(owner/"REMOTE_FINAL_EVENT.json",item)
                        elif item.get("event")=="REMOTE_CHILD_STILL_OBSERVED":
                            need(item.get("owner_id")==PHASES[phase]["key"],"Heartbeat owner identity")
                            print(json.dumps({"event":"same_remote_owner_observed","phase":phase,
                                "elapsed_seconds":item.get("elapsed_seconds")},sort_keys=True),flush=True)
            if process.poll() is not None:
                if input_registered:
                    selector.unregister(process.stdin);input_registered=False
                    process.stdin.close()
                if not any(k.data in ("stdout","stderr") for k in selector.get_map().values()):break
        process.wait(timeout=1)
    except BaseException as error:
        failure={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        terminate_ssh(process)
        if selector is not None:selector.close()
        for stream in streams.values():
            try:stream.flush();os.fsync(stream.fileno());stream.close()
            except BaseException as error:
                failure=failure or {"type":type(error).__name__,"message":str(error)}
    code=process.poll() if process is not None else None
    complete=(code==0 and remote_final is not None and remote_final.get("status")=="CHILD_EXITED"
              and remote_final.get("child_exit_code")==0 and not remote_final.get("watchdog_fired")
              and go_written and failure is None)
    result={"schema":"wsp31-full90-mac-transport-receipt-v1",
        "status":"REMOTE_TARGET_EXITED_ZERO_ARTIFACTS_PENDING_COLLECTION" if complete else
                 "NO_RELEASE_SENT_TRANSPORT_FAILURE" if not go_intent else
                 "SAME_REMOTE_OWNER_INSPECTION_REQUIRED",
        "phase":phase,"key":PHASES[phase]["key"] if phase in PHASES else None,
        "ready_received":ready,"go_intent_persisted":go_intent,"complete_GO_write":go_written,
        "ssh_return_code":code,"remote_final_event":remote_final,"failure":failure,
        "wall_seconds":time.monotonic()-started,"log_bytes":byte_counts,
        "log_sha256":{k:v.hexdigest() for k,v in hashes.items()},
        "Mac_role":"transport only; ROG resource enforcement is recorded by the remote child admission",
        "science_success_not_inferred_from_transport":True,"accepted_repair_claim":False,
        "automatic_retry_or_route_fallback":False}
    if owner is not None:
        identity=save(owner/"TRANSPORT_RECEIPT.json",result)
        print(json.dumps({"event":"mac_transport_finished","status":result["status"],
            "phase":phase,"receipt":identity,"receipt_path":str(owner/"TRANSPORT_RECEIPT.json"),
            "go_intent":go_intent,"ssh_return_code":code,"accepted_repair_claim":False},sort_keys=True),flush=True)
    else:print(json.dumps({"event":"MAC_BEFORE_CLAIM_FAILURE","failure":failure,"go_intent":False}),flush=True)
    return 0 if complete else 1

if __name__=="__main__":
    try:raise SystemExit(main())
    except SystemExit:raise
    except BaseException as error:
        print(json.dumps({"event":"MAC_FINALIZATION_FAILURE","type":type(error).__name__,
            "message":str(error),"existing_paths_preserved":True,"no_retry":True}),flush=True)
        raise SystemExit(2)
