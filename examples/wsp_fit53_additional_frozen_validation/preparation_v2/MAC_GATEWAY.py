"""One bounded source-copy/private-input preparation after known preconnection failure."""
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
    start=time.monotonic();end=start+75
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
            if remaining<=0:raise TimeoutError("75-second SSH transport deadline")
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

PACKET_SHA="266adbdce71bbf6cd4a8735c83505222ad271f9216937401d5bf832c33e257b3"
def main():
    need(sys.platform=="darwin","fixed Mac transport")
    raw=sys.stdin.buffer.read(1048577)
    need(len(raw)<=1048576 and sha(raw)==PACKET_SHA,"exact transport packet")
    packet=json.loads(raw)
    need(set(packet)=={"schema","argv","stdin","remote_source_sha256"} and packet["schema"]=="wsp-frozen-source-transport-packet-v1","closed packet")
    av=packet["argv"]
    need(type(av) is list and len(av)>=5 and all(type(x) is str for x in av) and av[:4]==[ROG_PY,"-I","-B","-c"] and sha(av[4].encode())==packet["remote_source_sha256"],"exact remote source argv")
    data=packet["stdin"].encode();need(0<len(data)<=1048576,"bounded nonempty stdin")
    command=["/usr/bin/ssh","-T","-o","BatchMode=yes","-o","ConnectTimeout=10","-o","ConnectionAttempts=1","-o","LogLevel=ERROR","rog-ts",shlex.join(av)]
    emit({"event":"FROZEN_SINGLE_TRANSPORT_INTENT","packet_sha256":PACKET_SHA,"remote_source_sha256":packet["remote_source_sha256"],"no_retry":True})
    receipt,out,err=ssh_once(command,data)
    emit({"schema":"wsp-frozen-source-transport-result-v1","packet_sha256":PACKET_SHA,"remote_source_sha256":packet["remote_source_sha256"],"ssh":receipt,"stdout":out.decode("utf-8","strict"),"stderr":err.decode("utf-8","replace"),"stdout_sha256":sha(out),"stderr_sha256":sha(err),"no_retry":True})
    return 0 if receipt["exit_code"]==0 and receipt["error"] is None and receipt["stdin_complete"] and receipt["reaped"] else 2
if __name__=="__main__":raise SystemExit(main())
