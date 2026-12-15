"""One transport only; actual immutable READY/profile/admission must already exist."""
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
            if remaining<=0:raise TimeoutError("80-second SSH native transport deadline")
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
    need(sys.platform=="darwin","fixed Mac gateway")
    need(len(sys.argv)==4 and len(sys.argv[1])==len(sys.argv[2])==64 and len(sys.argv[3])==40
         and all(c in "0123456789abcdef" for x in sys.argv[1:] for c in x),"no pending argument slots")
    raw=sys.stdin.buffer.read(196609)
    need(len(raw)<=196608 and sha(raw)==sys.argv[2],"exact approved execution packet")
    packet=json.loads(raw)
    need(set(packet)=={"schema","remote_source","protocol","actual_binding","transaction_request","effect_admission"} and
         packet["schema"]=="wsp-local-hia-precomplete-execution-packet-v1","closed real-window packet")
    source=packet["remote_source"].encode();protocol_raw=packet["protocol"].encode()
    need(len(source)<=32768 and len(protocol_raw)<=32768,"bounded source/protocol")
    protocol=json.loads(protocol_raw)
    need(protocol["schema"]=="wsp-local-hia-precomplete-execution-protocol-v1" and
         protocol["source_files"]["remote_native.py"]=={"bytes":len(source),"sha256":sha(source)} and
         protocol["source_files"]["mac_native.py"]["sha256"]==sys.argv[1] and
         protocol["native_hard_cap"]=={"controller":11,"patch":2},"source and budget pins")
    original=getattr(sys,"orig_argv",None);body="BOUND_BY_FROZEN_H_REQUEST"
    if original is not None:
        need("-c" in original and sha(original[original.index("-c")+1].encode())==sys.argv[1],"actual gateway source")
        body="ACTUAL_ORIG_ARGV_SHA_MATCHED"
    binding=json.loads(packet["actual_binding"])
    need(binding["status"]=="ROOT_REVIEWED_READY_AND_EFFECT_APPROVED","no automatic readiness or admission")
    # shlex.join accepts str only. The UTF-8 source is decoded before argv construction.
    remote=[ROG_PY,"-B","-E","-s","-c",source.decode("utf-8"),sha(source),sys.argv[2],sys.argv[3]]
    argv=["/usr/bin/ssh","-T","-o","BatchMode=yes","-o","ConnectTimeout=10","-o","ConnectionAttempts=1",
          "-o","LogLevel=ERROR","rog-ts",shlex.join(remote)]
    emit({"schema":"wsp-local-hia-real-window-gateway-intent-v1","publication_commit":sys.argv[3],
          "gateway_sha256":sys.argv[1],"gateway_binding":body,"packet_sha256":sys.argv[2],
          "protocol_sha256":sha(protocol_raw),"source_sha256":sha(source),
          "ROG_same_pid_exec":True,"ROG_CPU_seconds":30,"ROG_address_space_bytes":268435456,
          "ROG_kernel_wall_timer_seconds":60,"ssh_attempts_max":1,
          "native_hard_cap":{"controller":11,"patch":2},"retry":False,"production_adoption":False})
    transport,out,err=ssh_once(argv,raw)
    remote_result=None;accepted=False
    try:
        remote_result=json.loads(out)
        accepted=(transport["exit_code"]==0 and transport["reaped"] and transport["stdin_complete"]
                  and transport["error"] is None and remote_result=={
                      "status":"PASS","native_counts":{"controller":11,"patch":2},
                      "journal_complete":False,"production_adoption":False})
    except (ValueError,TypeError):pass
    emit({"schema":"wsp-local-hia-real-window-gateway-result-v1",
          "status":"REMOTE_FIXED_WINDOW_PASS_REPORTED" if accepted else "UNRESOLVED_OR_REFUSED",
          "publication_commit":sys.argv[3],"gateway_sha256":sys.argv[1],"packet_sha256":sys.argv[2],
          "protocol_sha256":sha(protocol_raw),"transport":transport,
          "stdout_base64":base64.b64encode(out).decode(),"stderr_base64":base64.b64encode(err).decode(),
          "stdout_sha256":sha(out),"stderr_sha256":sha(err),"remote_result":remote_result,
          "durable_native_ledger_and_full_artifact_readback_still_required":True,
          "counts_from_report_not_independent_audit":True,"retry":False,
          "production_adoption":False,"new_model_solver_DP_training_build_calls":0,
          "original_metadata_operator_status":"UNKNOWN","operator_retirement_claim":False})
    return 0 if accepted else 2

if __name__=="__main__":
    try:raise SystemExit(main())
    except SystemExit:raise
    except BaseException as e:
        emit({"schema":"wsp-local-hia-real-window-gateway-preflight-failure-v1",
              "type":type(e).__name__,"message":str(e)[:1024],"retry":False,"production_adoption":False})
        raise SystemExit(2)
