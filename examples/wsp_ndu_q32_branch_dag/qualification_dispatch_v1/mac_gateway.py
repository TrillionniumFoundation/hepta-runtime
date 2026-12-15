"""One Mac -> rog-ts transport for a separately gated, NOT_READY metadata context."""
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
            if remaining<=0:raise TimeoutError("80-second SSH metadata transport deadline")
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

REMOTE="\"\"\"Execute the frozen DAG qualification once, without rebuilding.\"\"\"\nimport hashlib,json,os,resource,signal,stat,sys\nfrom pathlib import Path\nPY=\"/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12\"\nARGV=[\"/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12\",\"-I\",\"-B\",\"/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_branch_dag_dependencies_20261215_5177_v1/runtime/examples/wsp_ndu_q32_branch_dag/qualify.py\",\"/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_branch_dag_dependencies_20261215_5177_v1/native_build_v1\",\"--source-protocol\",\"/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_branch_dag_dependencies_20261215_5177_v1/runtime/examples/wsp_ndu_q32_branch_dag/SOURCE_PROTOCOL.json\",\"--protocol-sha256\",\"c39c33ca21440f7cd611bd90efcbe3561831a04aec138ab167470a139168b9b2\",\"--build-binding\",\"/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_branch_dag_dependencies_20261215_5177_v1/native_build_v1/BUILD_BINDING.json\",\"--binding-sha256\",\"74319fa4c9df85de6d83e56953e1dd37f9a0f069a82aef4212fa18307ba185f9\",\"--out\",\"/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_branch_dag_dependencies_20261215_5177_v1/native_qualification_v1\"]\ndef need(ok,msg):\n    if not ok:raise ValueError(msg)\nneed(sys.platform==\"linux\" and os.getuid()==1000,\"fixed ROG platform/uid\")\nsignal.signal(signal.SIGALRM,signal.SIG_DFL)\nsignal.setitimer(signal.ITIMER_REAL,60)\nos.sched_setaffinity(0,{min(os.sched_getaffinity(0))})\nresource.setrlimit(resource.RLIMIT_CPU,(30,30))\nresource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))\nresource.setrlimit(resource.RLIMIT_FSIZE,(67108864,67108864))\nfd=os.open(PY,os.O_RDONLY|os.O_NOFOLLOW)\nwith os.fdopen(fd,\"rb\") as f:\n    st=os.fstat(f.fileno())\n    need(stat.S_ISREG(st.st_mode) and st.st_size==21233840,\"fixed Python ELF extent\")\n    raw=f.read(33554433)\n    need(len(raw)==21233840 and hashlib.sha256(raw).hexdigest()==\"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff\",\"fixed Python ELF SHA\")\ndel raw\nneed(not os.path.lexists(ARGV[-1]),\"qualification output must be new\")\nv=os.statvfs(\"/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_branch_dag_dependencies_20261215_5177_v1\")\nneed(v.f_bavail*v.f_frsize>=67108864,\"64 MiB free-space admission\")\nneed(sys.stdin.buffer.read(2)==b\"\\n\",\"single transport marker\")\nprint(json.dumps({\"event\":\"FROZEN_DAG_QUALIFICATION_EXEC_INTENT\",\"native_upper_bound\":78,\"reference_DP_upper_bound\":66,\"host_refusals\":10,\"build_calls\":0,\"model_calls\":0,\"solver_calls\":0,\"checkpoint_reads\":0,\"no_retry\":True},sort_keys=True),flush=True)\nos.execv(PY,ARGV)\n"
REMOTE_SHA="c1eb9393e716144e153dda69463b0a984ef1ab46d50d6bbdd39cf1a3b372eaf0"
def main():
    need(sys.platform=="darwin","fixed Mac transport")
    need(sha(REMOTE.encode())==REMOTE_SHA,"immutable remote source")
    argv=["/usr/bin/ssh","-T","-o","BatchMode=yes","-o","ConnectTimeout=10","-o","ConnectionAttempts=1","-o","LogLevel=ERROR","rog-ts",shlex.join([ROG_PY,"-I","-B","-c",REMOTE])]
    emit({"event":"ONE_DAG_QUALIFICATION_TRANSPORT_INTENT","remote_source_sha256":REMOTE_SHA,"build_calls":0,"native_upper_bound":78,"reference_DP_upper_bound":66,"no_retry":True})
    receipt,out,err=ssh_once(argv,b"\n")
    emit({"schema":"wsp-dag-qualification-transport-v1","ssh":receipt,"remote_source_sha256":REMOTE_SHA,"stdout":out.decode("utf-8","strict"),"stderr":err.decode("utf-8","replace"),"stdout_sha256":sha(out),"stderr_sha256":sha(err),"no_retry":True})
    return 0 if receipt["exit_code"]==0 and receipt["error"] is None and receipt["stdin_complete"] and receipt["reaped"] else 2
if __name__=="__main__":
    raise SystemExit(main())
