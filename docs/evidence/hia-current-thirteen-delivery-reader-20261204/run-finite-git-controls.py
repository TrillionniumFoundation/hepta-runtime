"""Own the finite source/Git controls within one unchanged 120+3 allowance."""
from pathlib import Path
import ctypes
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "source"
OUTPUT = ROOT / sys.argv[1]
os.umask(0o077)
OUTPUT.mkdir(mode=0o700)
(OUTPUT / "tmp").mkdir(mode=0o700)
started = time.monotonic_ns()
deadline = started + 120_000_000_000
if not sys.platform.startswith("linux"):
    raise RuntimeError("this finite owner requires Linux waitpid/subreaper")
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(36, 1, 0, 0, 0) != 0:
    raise OSError(ctypes.get_errno(), "subreaper")

def pin(path):
    before = path.lstat()
    raw = path.read_bytes()
    after = path.lstat()
    values = lambda s: [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,
                        s.st_size,s.st_mtime_ns,s.st_ctime_ns]
    if values(before) != values(after) or not stat.S_ISREG(after.st_mode):
        raise ValueError("source changed during complete read")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "physical": values(after)}

def snapshot():
    return {p.relative_to(SOURCE).as_posix(): pin(p) for p in sorted(SOURCE.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts}

def write(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    with path.open("xb") as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    path.chmod(0o400)

before = snapshot()
python = Path(sys.executable).resolve(strict=True)
python_before = pin(python)
commands = [
    [sys.executable,"-I","-B","-m","unittest","discover","-s",str(SOURCE/"tests"),
     "-p","test_hia_current_distribution_integration.py","-v"],
    [sys.executable,"-I","-B","-m","unittest","discover","-s",str(SOURCE/"scripts"),
     "-p","test_runtime_ci_contract.py","-v"],
]
write(OUTPUT / "REQUEST.json", {"commands":commands,"started_ns":started,"deadline_ns":deadline,
    "wall_seconds":120,"cleanup_seconds":3,"source":before,"python":python_before,
    "scope":"finite real Git and raw import controls only; no target or product qualification"})
rows=[]
failure=None
for index,argv in enumerate(commands):
    row={"argv":argv,"started_ns":time.monotonic_ns()}
    rows.append(row)
    try:
        remaining=(deadline-time.monotonic_ns())/1e9
        if remaining<=0: raise TimeoutError("shared finite-control deadline exhausted")
        with (OUTPUT/f"{index}.stdout").open("xb") as out,(OUTPUT/f"{index}.stderr").open("xb") as err:
            child=subprocess.Popen(argv,cwd=SOURCE,env=dict(os.environ,TMPDIR=str(OUTPUT/"tmp"),
                PYTHONDONTWRITEBYTECODE="1"),stdout=out,stderr=err,start_new_session=True)
            row["pid"]=child.pid
            try: row["returncode"]=child.wait(timeout=max(.001,(deadline-time.monotonic_ns())/1e9))
            except BaseException:
                os.killpg(child.pid,signal.SIGKILL)
                child.wait(timeout=3)
                raise
        row["leader_reaped"]=True
        row["ended_ns"]=time.monotonic_ns()
        row["stdout"]=pin(OUTPUT/f"{index}.stdout")
        row["stderr"]=pin(OUTPUT/f"{index}.stderr")
        if row["returncode"] != 0:
            failure="finite controls returned nonzero"
            break
    except Exception as exc:
        row["error"]={"type":type(exc).__name__,"message":str(exc)}
        failure="finite controls did not complete"
        break
cleanup_started=time.monotonic_ns()
cleanup_deadline=cleanup_started+3_000_000_000
reaped=[]
echild=False
while time.monotonic_ns() < cleanup_deadline:
    try:
        pid,status=os.waitpid(-1,os.WNOHANG)
        if pid: reaped.append({"pid":pid,"status":status})
        else: time.sleep(.005)
    except ChildProcessError:
        echild=True
        break
after=snapshot()
python_after=pin(python)
adopted_exits_complete=all(os.WIFEXITED(row["status"]) and os.WEXITSTATUS(row["status"])==0
                           for row in reaped)
passed=(failure is None and len(rows)==len(commands) and all(x.get("returncode")==0 for x in rows)
        and before==after and python_before==python_after and echild and adopted_exits_complete)
result={"passed":passed,"failure":failure,"commands":rows,"started_ns":started,"deadline_ns":deadline,
    "ended_ns":time.monotonic_ns(),"cleanup_started_ns":cleanup_started,
    "cleanup_ns":time.monotonic_ns()-cleanup_started,"observed_echild":echild,"adopted_reaped":reaped,
    "adopted_exits_complete":adopted_exits_complete,
    "source_before":before,"source_after":after,"python_before":python_before,"python_after":python_after,
    "source_unchanged":before==after,"qualification_executed":False,
    "scope":"finite synthetic Git F/D/R custody and original selector source controls; no actual D or native execution"}
write(OUTPUT/"RESULT.json",result)
print(json.dumps({"passed":passed,"result":str(OUTPUT/"RESULT.json"),"sha256":hashlib.sha256((OUTPUT/"RESULT.json").read_bytes()).hexdigest(),
                  "observed_echild":echild,"source_unchanged":before==after},sort_keys=True))
raise SystemExit(0 if passed else 1)
