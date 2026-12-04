"""Run only the private aggregate epoch source controls; no project/native programs."""
from pathlib import Path
import base64
import ctypes
import errno
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import time
import traceback
import zipfile

ROOT = Path(sys.argv[1])
COPY = Path("/workspace/scratch/a0c846c577cc/runtime-aggregate-mutation-profile-v1/candidate/.github/scripts")
FIELDS = ("st_dev","st_ino","st_mode","st_uid","st_gid","st_nlink","st_size","st_mtime_ns","st_ctime_ns")
def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
        "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read(path):
    assert path.resolve(strict=True)==path
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        assert stat.S_ISREG(before.st_mode) and before.st_nlink==1
        raw=bytearray()
        while block:=os.read(fd,1<<20):raw.extend(block)
        stamp=lambda s:{k:str(getattr(s,k)) for k in FIELDS}
        assert stamp(before)==stamp(os.fstat(fd))==stamp(path.lstat())
        assert len(raw)==before.st_size
        return bytes(raw),stamp(before)
    finally:os.close(fd)
def save(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    with path.open("xb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
def main():
    started=time.monotonic()
    assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
    os.umask(0o022)
    spec=json.load(sys.stdin)
    ROOT.mkdir(mode=0o700)
    scripts=ROOT/"source/.github/scripts"
    scripts.mkdir(parents=True)
    data=ROOT/"data";data.mkdir()
    out=ROOT/"actual";out.mkdir()
    evidence=out/"evidence";evidence.mkdir()
    save(ROOT/"input.json",spec)
    protected={}
    copied_before={}
    for name,row in spec["copy"].items():
        raw,identity=read(COPY/name)
        assert pin(raw)=={k:row[k] for k in ("bytes","sha256","git_blob")}
        copied_before[name]={"pin":pin(raw),"stat":identity}
        target=scripts/name
        target.write_bytes(raw);target.chmod(row["mode"])
        protected[str(target.relative_to(ROOT))]=pin(raw)
    for name,row in spec["source"].items():
        raw=row["content"].encode()
        assert pin(raw)==row["pin"]
        target=scripts/name
        with target.open("xb") as f:f.write(raw)
        target.chmod(0o644)
        protected[str(target.relative_to(ROOT))]=pin(raw)
    manifest={}
    for name,row in spec["data"].items():
        raw=row["content"].encode()
        assert pin(raw)==row["pin"]
        target=data/name
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(raw);target.chmod(0o644)
        protected[str(target.relative_to(ROOT))]=pin(raw)
        manifest[name]=pin(raw)
    save(data/"manifest.json",manifest)
    protected["data/manifest.json"]=pin((data/"manifest.json").read_bytes())
    def snapshot():
        answer={}
        for name,p in protected.items():
            raw,identity=read(ROOT/name)
            assert pin(raw)==p
            answer[name]={"pin":p,"stat":identity}
        return answer
    before=snapshot()
    save(out/"source-before.json",before)
    save(out/"copy-before.json",copied_before)
    report={"schema":"hia.aggregate-mutation-source-controls.v1",
        "python":sys.version,"executable":sys.executable,"native_or_rust_executed":False,
        "full_original_13_20_39_business_domains_executed":False,
        "physical_mutation_fixture":"exact three nested original code objects; strict original FS.verify",
        "receipt_controls":"explicit synthetic report/command/reader values",
        "original_aggregate_qualification_claimed":False,"budget_seconds":60,"cleanup_seconds":3,
        "preparation_elapsed_seconds":time.monotonic()-started}
    libc=ctypes.CDLL(None,use_errno=True)
    assert libc.prctl(36,1,0,0,0)==0
    cmd=[sys.executable,"-I","-B",str(scripts/"test_hia_native_aggregate_mutation_profile.py"),"-v"]
    env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C.UTF-8",
        "PYTHONDONTWRITEBYTECODE":"1","HOME":str(ROOT),
        "AGGREGATE_EPOCH_DATA":str(data),"AGGREGATE_EPOCH_EVIDENCE":str(evidence)}
    timing=time.monotonic()
    deadline=timing+60
    timed=False
    cleanup_started=None
    children=[]
    with (out/"controls.stdout").open("xb") as stdout,(out/"controls.stderr").open("xb") as stderr:
        child=subprocess.Popen(cmd,cwd=ROOT,env=env,stdout=stdout,stderr=stderr,start_new_session=True)
        raw=Path("/proc")/str(child.pid)/"stat"
        actualstat=raw.read_text()
        starttime=actualstat[actualstat.rfind(")")+2:].split()[19]
        report.update(command=cmd,pid=child.pid,starttime=starttime,process_group=child.pid)
        try:
            code=child.wait(timeout=max(.001,deadline-time.monotonic()))
        except subprocess.TimeoutExpired:
            timed=True;cleanup_started=time.monotonic()
            os.killpg(child.pid,signal.SIGTERM)
            try:code=child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid,signal.SIGKILL);code=child.wait(timeout=.5)
        for stream in (stdout,stderr):stream.flush();os.fsync(stream.fileno())
    elapsed=time.monotonic()-timing
    reaped=[]
    while True:
        try:
            pid,status=os.waitpid(-1,os.WNOHANG)
        except ChildProcessError:
            echild=True;break
        if pid==0:
            echild=False;break
        reaped.append({"pid":pid,"wait_status":status})
    try:os.killpg(child.pid,0);absent=False
    except ProcessLookupError:absent=True
    after=snapshot()
    save(out/"source-after.json",after)
    copied_after={}
    for name in copied_before:
        raw,identity=read(COPY/name)
        copied_after[name]={"pin":pin(raw),"stat":identity}
    save(out/"copy-after.json",copied_after)
    stderr=(out/"controls.stderr").read_bytes()
    stdout=(out/"controls.stdout").read_bytes()
    report.update(returncode=code,timed_out=timed,elapsed_seconds=elapsed,
        cleanup_elapsed_seconds=None if cleanup_started is None else time.monotonic()-cleanup_started,
        reaped=reaped,ECHILD=echild,process_group_absent=absent,
        source_files=len(before),source_before_after_equal=before==after,
        copied_before_after_equal=copied_before==copied_after,
        stdout=pin(stdout),stderr=pin(stderr))
    report["passed"]=(code==0 and not timed and elapsed<=60 and echild and absent
        and before==after and copied_before==copied_after and stderr.endswith(b"\nOK\n"))
    save(out/"report.json",report)
    with zipfile.ZipFile(ROOT/"original-controls.zip","x",zipfile.ZIP_DEFLATED) as z:
        for path in sorted(out.rglob("*")):
            if path.is_file():z.write(path,path.relative_to(out))
    zraw=(ROOT/"original-controls.zip").read_bytes()
    print(json.dumps({"passed":report["passed"],"elapsed":elapsed,"returncode":code,
        "report":pin((out/"report.json").read_bytes()),"zip":pin(zraw),"root":str(ROOT)}),flush=True)
    raise SystemExit(0 if report["passed"] else 1)
if __name__=="__main__":main()

