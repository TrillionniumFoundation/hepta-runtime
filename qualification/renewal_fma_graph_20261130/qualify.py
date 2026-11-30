"""Focused source/build qualification; never opens actual research inputs."""
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
REPO=HERE.parents[1]
OUT=Path(os.environ.get("RUNNER_TEMP","/tmp"))/"renewal-fma-graph-public-build"
OUT.mkdir(mode=0o700,exist_ok=True)
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def save(name,raw):
    with (OUT/name).open("xb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return dict(bytes=len(raw),sha256=sha(raw))


def record(name,value):
    return save(name,(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode())


def bind():
    raw=(HERE/"PROTOCOL.json").read_bytes();p=json.loads(raw)
    if p["status"]!="DRAFT_NOT_EXECUTABLE":raise ValueError("public controls require unexecuted draft")
    checked={}
    for path,expected in p["source_sha256"].items():
        value=(HERE/path).read_bytes()
        if sha(value)!=expected:raise ValueError("complete source hash: "+path)
        checked[path]=dict(bytes=len(value),sha256=expected)
    for path,expected in p["runtime_source_sha256"].items():
        value=(REPO/path).read_bytes()
        if sha(value)!=expected:raise ValueError("dependency source hash: "+path)
        checked[path]=dict(bytes=len(value),sha256=expected)
    return p,dict(protocol_sha256=sha(raw),sources=checked,private_model_calls=0,
                  github_commit=os.environ.get("GITHUB_SHA"))


def child(index,args):
    start=time.monotonic();before=resource.getrusage(resource.RUSAGE_CHILDREN)
    proc=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,start_new_session=True)
    out=b"";timeout=False;reaped=False;error=None
    try:
        out,_=proc.communicate(timeout=480);reaped=True
    except subprocess.TimeoutExpired as exc:
        timeout=True;out=exc.output or b"";save(f"STEP_{index}_TIMEOUT_PREFIX.log",out)
        try:os.killpg(proc.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        try:out,_=proc.communicate(timeout=10);reaped=True
        except subprocess.TimeoutExpired as second:
            if second.output is not None:out=second.output
            error="cleanup timeout; complete child cost unknown"
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    log=save(f"STEP_{index}.log",out)
    item=dict(command=args,returncode=proc.returncode,timeout=timeout,reaped=reaped,error=error,log=log,
        complete_waited_cpu_seconds=(after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime) if reaped else None,
        wall_seconds=time.monotonic()-start)
    record(f"STEP_{index}.json",item)
    print(json.dumps(item,sort_keys=True),flush=True)
    if timeout or not reaped or proc.returncode!=0:raise RuntimeError("original focused command failed")


def controls():
    p,source=bind()
    record("SOURCE.json",source)
    manifest=str(HERE/"Cargo.toml")
    commands=[
        ["cargo","build","--locked","--release","--manifest-path",manifest],
        ["cargo","clippy","--locked","--manifest-path",manifest,"--all-targets","--","-D","warnings"],
        ["cargo","test","--locked","--release","--manifest-path",manifest,"--lib","--","--test-threads=1","--nocapture"],
        [sys.executable,"-B","-m","unittest","discover","-s",str(HERE),"-p","test_compare.py","-v"],
    ]
    for index,args in enumerate(commands):child(index,args)
    binary=HERE/"target/release/hepta-renewal-fma-graph-research"
    raw=binary.read_bytes()
    if len(raw)>8<<20:raise ValueError("bounded public ELF")
    binary_pin=save(binary.name,raw)
    record("BUILD.json",dict(source_commit=os.environ.get("GITHUB_SHA"),binary=binary_pin,
        rust_controls=3,python_controls=4,manufactured_graphs=1,manufactured_hidden_rows=7,
        manufactured_head_rows=7,manufactured_fma_words=336,manufactured_unfused_words=336,
        actual_private_checkpoints=0,actual_private_native_children=0,actual_new_worlds=0,
        prior_primitive_controls_rerun=False,production_kernel_changed=False))
    _,after=bind()
    if source!=after:raise ValueError("source changed during public qualification")


if __name__=="__main__":
    if sys.argv[1:]==["bind"]:record("PRE_BUILD_SOURCE.json",bind()[1])
    elif sys.argv[1:]==["controls"]:controls()
    else:raise SystemExit("bind or controls")
