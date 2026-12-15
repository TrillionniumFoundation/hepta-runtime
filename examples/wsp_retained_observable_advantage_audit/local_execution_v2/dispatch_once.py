"""Reuse the existing bounded local subprocess/GNU-timeout owner pattern once."""
import datetime,hashlib,json,os,pathlib,signal,subprocess,sys,time
ROOT=pathlib.Path("/tmp/wsp_retained_observable_advantage_20261215_5177_v2")
def save(name,raw):
    fd=os.open(ROOT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    fd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
def put(name,o):save(name,(json.dumps(o,sort_keys=True,indent=2)+"\n").encode())
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
raw=(ROOT/"REQUEST.json").read_bytes()
assert hashlib.sha256(raw).hexdigest()=="3141fd30325339e1af6a712fff470c0a144eaeecee5cc7e782a2105429a4cabb"
r=json.loads(raw);go=sys.argv[1]
assert len(go)==40 and set(go)<=set("0123456789abcdef")
assert r["request_id"]=="wsp-retained-observable-advantage-20261215-5177-v2"
assert r["maximum_dispatches"]==1 and r["argv"][:3]==["/usr/bin/timeout","--signal=KILL","120s"]
claim={"schema":"retained-observable-local-dispatch-claim-v2","request_id":r["request_id"],"source_go_commit":go,"request_sha256":hashlib.sha256(raw).hexdigest(),"started_UTC":utc(),"argv":r["argv"],"cwd":r["cwd"],"maximum_dispatches":1,"automatic_retry":False}
put("DISPATCH_CLAIM.json",claim)
start=time.monotonic();proc=None;out=b"";err=b"";watchdog=False
try:
    proc=subprocess.Popen(r["argv"],cwd=r["cwd"],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
    put("CHILD_STARTED.json",{"pid":proc.pid,"process_group":proc.pid,"owned_new_session":True,"at_UTC":utc()})
    try:out,err=proc.communicate(timeout=125)
    except subprocess.TimeoutExpired:
        watchdog=True;os.killpg(proc.pid,signal.SIGKILL);out,err=proc.communicate(timeout=5)
    rc=proc.returncode;error=None
except BaseException as exc:
    error={"type":type(exc).__name__,"message":str(exc)[:2048]}
    if proc is not None and proc.poll() is None:
        os.killpg(proc.pid,signal.SIGKILL)
        try:out,err=proc.communicate(timeout=5)
        except BaseException:pass
    rc=None if proc is None else proc.returncode
limit=1024*1024
truncated=len(out)+len(err)>limit
out_saved=out[:limit];err_saved=err[:max(0,limit-len(out_saved))]
save("SCIENTIFIC_STDOUT.raw",out_saved);save("SCIENTIFIC_STDERR.raw",err_saved)
rec={"schema":"retained-observable-local-dispatch-receipt-v2","status":"RETURNED" if error is None else "OWNER_FAILURE","request_id":r["request_id"],"source_go_commit":go,"request_sha256":claim["request_sha256"],"started_UTC":claim["started_UTC"],"finished_UTC":utc(),"wrapper_wall_seconds":time.monotonic()-start,"returncode":rc,"watchdog125_triggered":watchdog,"GNU_timeout_seconds":120,"timeout_signal":"KILL","stdout":{"bytes":len(out),"sha256":hashlib.sha256(out).hexdigest()},"stderr":{"bytes":len(err),"sha256":hashlib.sha256(err).hexdigest()},"log_truncated":truncated,"error":error,"maximum_dispatches":1,"automatic_retry":False,"HeptaCompute_execution_claim":False}
put("DISPATCH_RECEIPT.json",rec)
print(json.dumps(rec,sort_keys=True),flush=True)
raise SystemExit(0 if rc==0 and not truncated and error is None and not watchdog else 1)
