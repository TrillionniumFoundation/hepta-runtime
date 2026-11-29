"""Public build and bounded pure controls only; no private input or inference."""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parent
REPO=ROOT.parents[1]
OUTPUT=Path(os.environ["RUNNER_TEMP"])/"renewal-native-parity-build"
OUTPUT.mkdir(mode=0o700,exist_ok=True)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def save(name,value):
    raw=json.dumps(value,sort_keys=True,indent=2,allow_nan=False).encode()+b"\n"
    path=OUTPUT/name
    with path.open("xb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return dict(bytes=len(raw),sha256=sha(raw))


protocol=json.loads((ROOT/"PROTOCOL.json").read_text())
for path,expected in protocol["source_sha256"].items():
    if sha((ROOT/path).read_bytes())!=expected:raise ValueError("local source pin")
for path,expected in protocol["runtime_source_sha256"].items():
    if sha((REPO/path).read_bytes())!=expected:raise ValueError("Runtime source pin")
if sys.argv[1]=="bind":
    record=dict(source=subprocess.check_output(["git","rev-parse","HEAD"],cwd=REPO).decode().strip(),
        protocol_sha256=sha((ROOT/"PROTOCOL.json").read_bytes()),
        local_sources=protocol["source_sha256"],runtime_sources=protocol["runtime_source_sha256"],
        real_checkpoint_calls=0,private_protocol_status=protocol["status"])
    save("SOURCE.json",record);print("PARITY_SOURCE "+json.dumps(record,sort_keys=True))
elif sys.argv[1]=="controls":
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    started=time.monotonic()
    proc=subprocess.Popen([sys.executable,"-B","-m","unittest","test_controls","-v"],cwd=ROOT,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
    timed_out=False
    try:
        stdout,stderr=proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        timed_out=True
        os.killpg(proc.pid,signal.SIGKILL)
        stdout,stderr=proc.communicate(timeout=5)
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    (OUTPUT/"CONTROLS.stdout").write_bytes(stdout);(OUTPUT/"CONTROLS.stderr").write_bytes(stderr)
    passed=not timed_out and proc.returncode==0 and b"Ran 9 tests" in stderr and b"\nOK\n" in stderr
    executable=ROOT/"target/release/hepta-renewal-native-parity-research"
    payload=executable.read_bytes()
    (OUTPUT/"hepta-renewal-native-graph-probe").write_bytes(payload)
    record=dict(source=subprocess.check_output(["git","rev-parse","HEAD"],cwd=REPO).decode().strip(),
        all_pass=passed,tests=9,exit_code=proc.returncode,timed_out=timed_out,process_reaped=True,
        wall_seconds=time.monotonic()-started,
        waited_child_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
        complete_cost_unknown=timed_out,
        native_elf_sha256=sha(payload),native_elf_bytes=len(payload),
        rustc=subprocess.check_output(["rustc","--version"]).decode().strip(),
        stdout_sha256=sha(stdout),stderr_sha256=sha(stderr),
        native_probe_executions=0,real_checkpoint_calls=0,hidden_forwards=0,head_forwards=0,
        scope="Nine mapping/process controls; actual three child fixtures are separate from zero model inference")
    save("BUILD_AND_CONTROLS.json",record)
    print(stdout.decode(),end="");print(stderr.decode(),end="")
    print("PARITY_BUILD "+json.dumps(record,sort_keys=True))
    if not passed:raise SystemExit(1)
else:
    raise ValueError("fixed qualification command")
