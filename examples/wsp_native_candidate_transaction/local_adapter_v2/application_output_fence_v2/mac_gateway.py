"""One Mac -> configured rog-ts SSH transport for an application-only fence."""
import base64,hashlib,json,os,selectors,shlex,signal,subprocess,sys,time
ROG_PY="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def emit(v):
    raw=(json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
    need(len(raw)<=131072,"bounded gateway receipt")
    sys.stdout.buffer.write(raw);sys.stdout.buffer.flush()
def ssh_once(argv,data):
    start=time.monotonic();end=start+50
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
            if remaining<=0:raise TimeoutError("50-second SSH transport deadline")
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
    need(sys.platform=="darwin","fixed Mac transport platform")
    need(len(sys.argv)==4 and len(sys.argv[1])==len(sys.argv[2])==64 and len(sys.argv[3])==40
         and all(c in "0123456789abcdef" for x in sys.argv[1:] for c in x),"immutable request arguments")
    raw=sys.stdin.buffer.read(131073)
    need(len(raw)<=131072 and sha(raw)==sys.argv[2],"frozen source packet")
    packet=json.loads(raw)
    need(set(packet)=={"schema","fence_source","protocol","proof"} and
         packet["schema"]=="wsp-application-fence-source-packet-v1","closed packet schema")
    source=packet["fence_source"].encode();protocol_raw=packet["protocol"].encode();proof=packet["proof"].encode()
    need(len(source)<=32768 and len(protocol_raw)<=16384 and len(proof)<=32768,"fixed source/metadata caps")
    protocol=json.loads(protocol_raw);p_sha=sha(protocol_raw);f_sha=sha(source)
    need(protocol["source_files"]["application_fence.py"]=={"bytes":len(source),"sha256":f_sha}
         and protocol["source_files"]["mac_gateway.py"]["sha256"]==sys.argv[1]
         and protocol["static_proof_sha256"]==sha(proof),"source/proof binding")
    orig=getattr(sys,"orig_argv",None)
    body_check="BOUND_BY_FROZEN_H_REQUEST"
    if orig is not None:
        need("-c" in orig and sha(orig[orig.index("-c")+1].encode())==sys.argv[1],"actual gateway body")
        body_check="ACTUAL_ORIG_ARGV_SHA_MATCHED"
    remote=[ROG_PY,"-B","-c",source.decode("utf-8"),f_sha,p_sha,sys.argv[3]]
    argv=["/usr/bin/ssh","-T","-o","BatchMode=yes","-o","ConnectTimeout=10",
          "-o","ConnectionAttempts=1","-o","LogLevel=ERROR","rog-ts",shlex.join(remote)]
    emit({"schema":"wsp-application-fence-gateway-intent-v1","publication_commit":sys.argv[3],
          "gateway_sha256":sys.argv[1],"gateway_body_binding":body_check,"packet_sha256":sys.argv[2],
          "fence_source_sha256":f_sha,"protocol_sha256":p_sha,"ssh_launch_max":1,
          "ROG_processes_max":1,"ROG_CPU_seconds":10,"ROG_wall_timer_seconds":30,
          "ROG_address_space_bytes":134217728,"original_request_replayed":False,
          "native_model_solver_DP_build_calls":0,"retry":False})
    ssh,out,err=ssh_once(argv,protocol_raw)
    remote_result=None;valid=False
    try:
        remote_result=json.loads(out)
        valid=(ssh["exit_code"]==0 and ssh["reaped"] and ssh["stdin_complete"] and ssh["error"] is None
            and remote_result["schema"]=="wsp-metadata-application-output-fence-result-v1"
            and remote_result["status"]=="APPLICATION_OUTPUT_FENCED_DURABLE"
            and remote_result["durable_completion_observed"] is True
            and remote_result["source_sha256"]==f_sha and remote_result["protocol_sha256"]==p_sha
            and remote_result["publication_commit"]==sys.argv[3])
    except (ValueError,TypeError,KeyError):pass
    emit({"schema":"wsp-application-fence-gateway-result-v1",
          "status":"REMOTE_APPLICATION_FENCE_REPORTED_DURABLE" if valid else "UNRESOLVED_OR_REFUSED",
          "publication_commit":sys.argv[3],"gateway_sha256":sys.argv[1],"packet_sha256":sys.argv[2],
          "ssh":ssh,"stdout_base64":base64.b64encode(out).decode(),
          "stderr_base64":base64.b64encode(err).decode(),"stdout_sha256":sha(out),"stderr_sha256":sha(err),
          "remote_result":remote_result,"original_operator_history":"UNKNOWN",
          "operator_retirement_claim":False,"global_quiescence_claim":False,
          "native_or_profile_authority_granted":False,"retry":False})
    return 0 if valid else 2
if __name__=="__main__":
    try:raise SystemExit(main())
    except SystemExit:raise
    except BaseException as e:
        emit({"schema":"wsp-application-fence-gateway-preflight-error-v1",
              "type":type(e).__name__,"message":str(e)[:512],"retry":False})
        raise SystemExit(2)
