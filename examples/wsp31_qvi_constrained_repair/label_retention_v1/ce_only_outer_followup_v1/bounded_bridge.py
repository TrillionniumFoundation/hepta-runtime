"""Transport only: one fixed configured SSH route, one bound GO, no numerical imports."""
import hashlib
import json
import os
from pathlib import Path
import select
import shlex
import signal
import subprocess
import sys
import time
START=time.monotonic()
KEY="wsp31-ce-only-outer-20261215-5177-v1"
OWNER=Path.home()/"wsp31_ce_only_transport_20261215_5177_v1"
PY="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
REMOTE="import hashlib,json,os,resource,shutil,signal,stat,sys,time\nfrom pathlib import Path\nSTART=time.monotonic()\nROOT=Path(\"/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1/label_retention_ce_only_outer_v1\")\nKEY=\"wsp31-ce-only-outer-20261215-5177-v1\"\nPY=\"/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12\"\nchild=0\npidfd=-1\ndef stop_child():\n    if child:\n        try:\n            if pidfd>=0: signal.pidfd_send_signal(pidfd,signal.SIGKILL)\n            else: os.kill(child,signal.SIGKILL)\n        except ProcessLookupError: pass\ndef hard(signum,frame):\n    stop_child()\n    os._exit(124)\nsignal.signal(signal.SIGHUP,signal.SIG_IGN)\nsignal.signal(signal.SIGALRM,hard)\nsignal.setitimer(signal.ITIMER_REAL,340)\nos.sched_setaffinity(0,{min(os.sched_getaffinity(0))})\nif not hasattr(os,\"pidfd_open\") or not hasattr(signal,\"pidfd_send_signal\"):\n    raise RuntimeError(\"required original-child PID handle unavailable\")\nold_as=resource.getrlimit(resource.RLIMIT_AS)[1]\nold_cpu=resource.getrlimit(resource.RLIMIT_CPU)[1]\nif (old_as!=-1 and old_as<1984*1024**2) or (old_cpu!=-1 and old_cpu<320):\n    raise RuntimeError(\"inherited hard limit insufficient; do not weaken it\")\nresource.setrlimit(resource.RLIMIT_AS,(64*1024**2,old_as))\nresource.setrlimit(resource.RLIMIT_CPU,(2,old_cpu))\ndef digest(raw): return hashlib.sha256(raw).hexdigest()\ndef write(name,raw):\n    with (ROOT/name).open(\"xb\") as f:\n        f.write(raw);f.flush();os.fsync(f.fileno())\n    d=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY)\n    try: os.fsync(d)\n    finally: os.close(d)\ndef doc(name,value): write(name,(json.dumps(value,sort_keys=True,allow_nan=False)+\"\\n\").encode())\nlength=sys.stdin.buffer.readline(32)\nif not length.endswith(b\"\\n\") or not length[:-1].isdigit(): raise ValueError(\"payload extent\")\nn=int(length)\nif not 1<=n<=262144: raise ValueError(\"payload budget\")\nraw=sys.stdin.buffer.read(n)\nexpected=sys.argv[1]\nif len(raw)!=n or digest(raw)!=expected: raise ValueError(\"payload SHA\")\np=json.loads(raw)\nif p[\"schema\"]!=\"wsp31-ce-only-one-execution-payload-v1\" or p[\"request_id\"]!=KEY or p[\"root\"]!=str(ROOT):\n    raise ValueError(\"fixed request/root\")\nif set(p[\"files\"])!={\"common.py\",\"cached_problem.py\",\"exact_ce_dual.py\",\"proposal_adapter.py\",\"ce_only_once.py\",\"RUN_PLAN.json\"}: raise ValueError(\"source whitelist\")\nfor name,record in p[\"files\"].items():\n    b=record[\"content\"].encode()\n    if len(b)!=record[\"bytes\"] or digest(b)!=record[\"sha256\"]: raise ValueError(\"source file identity\")\nplan_raw=p[\"files\"][\"RUN_PLAN.json\"][\"content\"].encode()\nplan=json.loads(plan_raw)\nif plan[\"root\"]!=str(ROOT) or plan[\"out\"]!=str(ROOT/\"attempt_v1\") or plan[\"request_id\"]!=KEY:\n    raise ValueError(\"program contract\")\nif plan[\"source\"][\"sha256\"]!=p[\"files\"][\"ce_only_once.py\"][\"sha256\"]: raise ValueError(\"source-plan link\")\nhelpers={item[\"file\"]:item for item in plan[\"helpers\"]}\nif set(helpers)!={\"common.py\",\"cached_problem.py\",\"exact_ce_dual.py\",\"proposal_adapter.py\"}:\n    raise ValueError(\"exact helper plan whitelist\")\nfor name,spec in helpers.items():\n    if any(spec[key]!=p[\"files\"][name][key] for key in (\"bytes\",\"sha256\")):\n        raise ValueError(\"helper plan binding\")\n\nruntime=plan[\"runtime\"]\nif runtime[\"interpreter\"]!=PY or list(sys.version_info[:3])!=runtime[\"python_version\"]: raise ValueError(\"Python identity\")\nfor path,sha256,extent in ((PY,runtime[\"python_executable_sha256\"],None),\n        (runtime[\"libpython\"][\"path\"],runtime[\"libpython\"][\"sha256\"],runtime[\"libpython\"][\"bytes\"])):\n    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)\n    with os.fdopen(fd,\"rb\") as f:\n        st=os.fstat(f.fileno())\n        if not stat.S_ISREG(st.st_mode) or st.st_size>32*1024**2 or (extent is not None and st.st_size!=extent):\n            raise ValueError(\"runtime ELF extent\")\n        h=hashlib.sha256()\n        while True:\n            b=f.read(65536)\n            if not b: break\n            h.update(b)\n        if h.hexdigest()!=sha256: raise ValueError(\"runtime ELF SHA\")\nif shutil.disk_usage(ROOT.parent).free<256*1024**2: raise ValueError(\"minimum free disk 256MiB\")\nROOT.mkdir(mode=0o700,exist_ok=False)\nd=os.open(ROOT.parent,os.O_RDONLY|os.O_DIRECTORY)\ntry: os.fsync(d)\nfinally: os.close(d)\ndoc(\"TRANSPORT_CLAIM.json\",{\"request_id\":KEY,\"payload_sha256\":expected,\"child_dispatch_intent\":False,\n                          \"created_before_GO\":True,\"no_retry\":True})\nfor name,record in p[\"files\"].items(): write(name,record[\"content\"].encode())\nargv=[PY,\"-I\",\"-B\",str(ROOT/\"ce_only_once.py\"),\"--plan\",str(ROOT/\"RUN_PLAN.json\"),\n      \"--plan-sha256\",digest(plan_raw),\"--out\",str(ROOT/\"attempt_v1\")]\ndoc(\"ADMISSION.json\",{\"request_id\":KEY,\"payload_sha256\":expected,\"program_argv\":argv,\n    \"CPU_affinity\":sorted(os.sched_getaffinity(0)),\"runtime_pins_passed\":True,\n    \"minimum_free_disk_bytes\":256*1024**2,\"scientific_child_started\":False})\nprint(\"READY \"+expected,flush=True)\ngo=sys.stdin.buffer.readline(256)\nif go!=(\"GO \"+expected+\"\\n\").encode(): raise ValueError(\"complete bound GO absent\")\nif time.monotonic()-START>=340: raise TimeoutError(\"remote hard window exhausted\")\ndoc(\"CHILD_DISPATCH_INTENT.json\",{\"request_id\":KEY,\"payload_sha256\":expected,\"program_argv\":argv,\n    \"maximum_child_processes\":1,\"child_address_space_bytes\":1984*1024**2,\"child_CPU_seconds\":320})\nchild=os.fork()\nif child==0:\n    os.setsid()\n    signal.setitimer(signal.ITIMER_REAL,0)\n    resource.setrlimit(resource.RLIMIT_AS,(1984*1024**2,)*2)\n    resource.setrlimit(resource.RLIMIT_CPU,(320,320))\n    resource.setrlimit(resource.RLIMIT_FSIZE,(64*1024**2,)*2)\n    if len(os.sched_getaffinity(0))!=1: os._exit(126)\n    out=os.open(ROOT/\"science.stdout.log\",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)\n    err=os.open(ROOT/\"science.stderr.log\",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)\n    os.dup2(out,1);os.dup2(err,2);os.close(out);os.close(err)\n    os.chdir(ROOT)\n    os.environ.update(PATH=\"/usr/bin:/bin\",LANG=\"C\",LC_ALL=\"C\",PYTHONNOUSERSITE=\"1\",\n                      PYTHONDONTWRITEBYTECODE=\"1\",OMP_NUM_THREADS=\"1\",OPENBLAS_NUM_THREADS=\"1\")\n    os.execv(PY,argv)\ntry:\n    pidfd=os.pidfd_open(child)\n    resource.setrlimit(resource.RLIMIT_AS,(64*1024**2,)*2)\n    resource.setrlimit(resource.RLIMIT_CPU,(2,2))\n    doc(\"CHILD_STARTED.json\",{\"request_id\":KEY,\"pid\":child,\"payload_sha256\":expected,\n        \"guard_address_space_bytes\":64*1024**2,\"guard_CPU_seconds\":2,\"remote_deadline_from_entry_seconds\":340})\n    while True:\n        got,status=os.waitpid(child,os.WNOHANG)\n        if got:\n            code=os.waitstatus_to_exitcode(status)\n            child=0\n            doc(\"TRANSPORT_RESULT.json\",{\"status\":\"CHILD_RETURNED\",\"request_id\":KEY,\n                 \"child_returncode\":code,\"wall_seconds\":time.monotonic()-START,\n                 \"scientific_completion_must_be_read_from_attempt\":True})\n            print(json.dumps({\"status\":\"CHILD_RETURNED\",\"returncode\":code,\"root\":str(ROOT)},sort_keys=True),flush=True)\n            signal.setitimer(signal.ITIMER_REAL,0)\n            raise SystemExit(0 if code==0 else 1)\n        time.sleep(.05)\nexcept BaseException:\n    stop_child()\n    raise\n"

p=None
state={"request_id":KEY,"ssh_attempts":0,"go_write_intent":False,"go_write_returned":False}
def digest(raw): return hashlib.sha256(raw).hexdigest()
def save(name,raw):
    with (OWNER/name).open("xb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    d=os.open(OWNER,os.O_RDONLY)
    try: os.fsync(d)
    finally: os.close(d)
def record(name,value): save(name,(json.dumps(value,sort_keys=True,allow_nan=False)+"\n").encode())
def alarm(signum,frame): raise TimeoutError("350 second Mac transport deadline")
signal.signal(signal.SIGALRM,alarm)
signal.setitimer(signal.ITIMER_REAL,350)
raw=sys.stdin.buffer.read(262145)
expected=sys.argv[1]
if len(raw)>262144 or digest(raw)!=expected: raise ValueError("fixed payload SHA")
OWNER.mkdir(mode=0o700,exist_ok=False)
d=os.open(OWNER.parent,os.O_RDONLY)
try: os.fsync(d)
finally: os.close(d)
record("CLAIM.json",dict(state,payload_sha256=expected,no_retry=True))
stdout=bytearray();stderr=bytearray()
try:
    command=["/usr/bin/ssh","-T","-o","BatchMode=yes","-o","ConnectTimeout=10",
        "-o","ConnectionAttempts=1","-o","LogLevel=ERROR",
        "-o","ServerAliveInterval=10","-o","ServerAliveCountMax=3",
        "rog-ts",shlex.join([PY,"-I","-B","-c",REMOTE,expected])]
    state["ssh_attempts"]=1
    record("SSH_INTENT.json",dict(state,payload_sha256=expected,alias="rog-ts"))
    p=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    p.stdin.write(str(len(raw)).encode()+b"\n"+raw);p.stdin.flush()
    ready=False
    while not ready:
        remaining=12-(time.monotonic()-START)
        if remaining<=0: raise TimeoutError("bound READY/GO admission exceeded 12 seconds")
        readers,_,_=select.select([p.stdout,p.stderr],[],[],remaining)
        if not readers: raise TimeoutError("no bound READY")
        for f in readers:
            chunk=os.read(f.fileno(),4096)
            if not chunk: raise RuntimeError("SSH closed before bound READY")
            target=stdout if f is p.stdout else stderr
            target.extend(chunk)
            if len(target)>1048576: raise ValueError("transport log budget")
        if b"\n" in stdout:
            line=bytes(stdout).split(b"\n",1)[0]
            if line!=("READY "+expected).encode(): raise ValueError("unexpected readiness identity")
            ready=True
    state["go_write_intent"]=True
    record("GO_INTENT.json",dict(state,payload_sha256=expected))
    if time.monotonic()-START>=12: raise TimeoutError("GO not sent after 12 second admission")
    p.stdin.write(("GO "+expected+"\n").encode());p.stdin.flush()
    state["go_write_returned"]=True
    p.stdin.close();p.stdin=None
    more_out,more_err=p.communicate(timeout=max(.001,350-(time.monotonic()-START)))
    stdout.extend(more_out);stderr.extend(more_err)
    if len(stdout)>1048576 or len(stderr)>1048576: raise ValueError("transport log budget")
    state.update(status="SSH_RETURNED",ssh_returncode=p.returncode)
except BaseException as exc:
    state.update(status="TRANSPORT_FAILED_OR_UNKNOWN",error_type=type(exc).__name__,
                 error=str(exc)[:2048])
    if p is not None:
        if p.poll() is None:
            p.kill()
        try:
            a,b=p.communicate(timeout=.5)
            stdout.extend(a[:1048576]);stderr.extend(b[:1048576])
        except BaseException:
            pass
    state["remote_effect_status"]=("UNKNOWN_AFTER_GO_INTENT" if state["go_write_intent"]
                                    else "NO_BOUND_GO_SENT")
finally:
    signal.setitimer(signal.ITIMER_REAL,0)
    state["wall_seconds"]=time.monotonic()-START
    save("ssh.stdout.log",bytes(stdout[:1048576]))
    save("ssh.stderr.log",bytes(stderr[:1048576]))
    record("TRANSPORT_RESULT.json",state)
    print(json.dumps(state,sort_keys=True,allow_nan=False))
if state.get("ssh_returncode")!=0 or state["status"]!="SSH_RETURNED":
    raise SystemExit(1)
