"""Build/source and six public fixture controls only; no actual inputs."""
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
OUT=Path(os.environ["RUNNER_TEMP"])/"renewal-one-state-source"
OUT.mkdir(mode=0o700,exist_ok=True)
digest=lambda raw:hashlib.sha256(raw).hexdigest()


def save(name,raw):
    with (OUT/name).open("xb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return dict(bytes=len(raw),sha256=digest(raw))


def verify():
    raw=(HERE/"PROTOCOL.json").read_bytes()
    protocol=json.loads(raw)
    for name,expected in protocol["source_sha256"].items():
        if digest((REPO/name).read_bytes())!=expected:
            raise ValueError("source changed: "+name)
    original=(REPO/"src/mcp/weight_semantic/complete_graph.rs").read_text()
    declaration='#[path = "single_state_diagnostic.rs"]\npub mod single_state_diagnostic;\n\n'
    if original.count(declaration)!=1 or digest(original.replace(declaration,"").encode())!=protocol["unchanged_graph_source_sha256"]:
        raise ValueError("original graph/readout arithmetic was edited")
    return protocol,digest(raw)


def invoke(command,name,marker,expected):
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    start=time.monotonic()
    process=subprocess.Popen(command,cwd=REPO,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    timed_out=False
    try:
        raw,_=process.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        timed_out=True
        process.kill()
        raw,_=process.communicate(timeout=5)
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    if len(raw)>1<<20:raise ValueError("public control output cap")
    pin=save(name+".log",raw)
    decoded=raw.decode()
    records=[]
    for line in decoded.splitlines():
        where=line.find(marker)
        if where>=0:records.append(json.loads(line[where+len(marker):]))
    record=dict(command=command,exit_code=process.returncode,child_reaped=True,timed_out=timed_out,
        child_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
        child_wall_seconds=time.monotonic()-start,log=pin,public_work=records)
    save(name+".json",(json.dumps(record,sort_keys=True,indent=2)+"\n").encode())
    print("ONE_STATE_CONTROL_JOB "+json.dumps(record,sort_keys=True))
    if timed_out or process.returncode!=0 or len(records)!=expected:
        raise ValueError("public controls failed or incomplete")
    return record


protocol,pin=verify()
if sys.argv[1:]==["bind"]:
    record=dict(source_commit=subprocess.check_output(["git","rev-parse","HEAD"],cwd=REPO).decode().strip(),
        protocol_sha256=pin,source_sha256=protocol["source_sha256"],
        rustc=subprocess.check_output(["rustc","--version"]).decode().strip(),
        real_checkpoint_calls=0)
    save("SOURCE.json",(json.dumps(record,sort_keys=True,indent=2)+"\n").encode())
    print("ONE_STATE_SOURCE "+json.dumps(record,sort_keys=True))
elif len(sys.argv)==3 and sys.argv[1]=="controls":
    manifest=Path(sys.argv[2])
    artifacts=[json.loads(line) for line in manifest.read_text().splitlines() if line.startswith("{")]
    executables=[row["executable"] for row in artifacts if row.get("reason")=="compiler-artifact"
        and row.get("profile",{}).get("test") and row.get("executable")]
    if len(executables)!=1:raise ValueError("one exact crate test executable")
    records=[invoke([executables[0],"single_state_diagnostic::tests","--test-threads=1","--nocapture"],
                    "RUST_CONTROLS","ONE_STATE_PUBLIC_CONTROL ",1),
        invoke([sys.executable,"-B",str(HERE/"test_trace.py"),"-v"],
                    "PYTHON_CONTROLS","ONE_STATE_PYTHON_CONTROL ",2)]
    binary=HERE/"target/release/hepta-renewal-single-state-diagnostic"
    raw=binary.read_bytes()
    if len(raw)>128<<20:raise ValueError("native ELF cap")
    elf=save(binary.name,raw)
    if verify()[1]!=pin:raise ValueError("source seal changed")
    result=dict(schema="hepta.renewal.one-state-public-controls.v1",
        complete=True,protocol_sha256=pin,records=records,native_elf=elf,
        rust_controls=3,python_controls=3,real_checkpoint_calls=0,
        synthetic_rust_hidden_equivalent_rows=2,synthetic_rust_head_rows=1,
        synthetic_python_hidden_rows=2,synthetic_python_physical_semantic_rows=1,
        graph_constructions=0,dynamic_programs=0,actual_one_state_gate_run=False,
        original_five_parent_strict_parity="UNCHANGED_0_OF_5")
    save("RESULT.json",(json.dumps(result,sort_keys=True,indent=2)+"\n").encode())
    print("ONE_STATE_RESULT "+json.dumps(result,sort_keys=True))
else:
    raise SystemExit("qualify.py bind | controls compiler-artifacts.jsonl")
