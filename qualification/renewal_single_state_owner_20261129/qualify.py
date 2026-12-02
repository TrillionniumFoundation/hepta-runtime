"""Read-only source binding and one real short-child owner integration control."""
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
REPO=HERE.parents[1]
OUT=Path(os.environ["RUNNER_TEMP"])/"renewal-one-state-owner-controls"
OUT.mkdir(mode=0o700,exist_ok=True)
digest=lambda raw:hashlib.sha256(raw).hexdigest()


def save(name,raw):
    with (OUT/name).open("xb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return dict(bytes=len(raw),sha256=digest(raw))


def verify():
    raw=(HERE/"OWNER_PROTOCOL.json").read_bytes()
    protocol=json.loads(raw)
    for path,sha in protocol["local_sources"].items():
        if digest((HERE/path).read_bytes())!=sha:raise ValueError("owner source pin")
    for path,sha in protocol["control_source_sha256"].items():
        if digest((REPO/path).read_bytes())!=sha:raise ValueError("control source pin")
    return protocol,digest(raw)


protocol,pin=verify()
if sys.argv[1:]==["bind"]:
    source=dict(source_commit=subprocess.check_output(["git","rev-parse","HEAD"],cwd=REPO).decode().strip(),
        owner_protocol_sha256=pin,local_sources=protocol["local_sources"],
        controls=protocol["control_source_sha256"],actual_model_calls=0)
    save("SOURCE.json",(json.dumps(source,sort_keys=True,indent=2)+"\n").encode())
    print("ONE_STATE_OWNER_SOURCE "+json.dumps(source,sort_keys=True))
elif sys.argv[1:]==["run"]:
    before=resource.getrusage(resource.RUSAGE_CHILDREN);started=time.monotonic()
    process=subprocess.run([sys.executable,"-B",str(HERE/"test_integration.py"),"-v"],
        cwd=REPO,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=35)
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    pin_log=save("CONTROLS.log",process.stdout)
    records=[]
    for line in process.stdout.decode().splitlines():
        key="ONE_STATE_OWNER_INTEGRATION "
        if key+"{" in line:records.append(json.loads(line[line.index(key)+len(key):]))
    result=dict(schema="hepta.renewal.one-state-owned-public-controls.v1",
        complete=process.returncode==0 and len(records)==1,exit_code=process.returncode,
        owner_protocol_sha256=pin,records=records,tests=3,log=pin_log,
        full_control_child_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
        full_control_child_wall_seconds=time.monotonic()-started,
        actual_model_calls=0,actual_native_trace_calls=0,actual_scientific_calls=0,
        actual_short_science_child_controls=1,
        control_timeout_scope="Any timeout is UNKNOWN and no qualification; this receipt only describes actual completed controls")
    save("RESULT.json",(json.dumps(result,sort_keys=True,indent=2)+"\n").encode())
    print(process.stdout.decode(),end="")
    print("ONE_STATE_OWNER_RESULT "+json.dumps(result,sort_keys=True))
    if not result["complete"]:raise SystemExit(1)
    if verify()[1]!=pin:raise ValueError("source changed during control")
else:
    raise SystemExit("qualify.py bind|run")
