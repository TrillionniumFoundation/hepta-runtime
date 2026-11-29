"""Run only the real Runtime source-boundary tests, isolated per process."""
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[2]
OUT=Path(os.environ["RUNNER_TEMP"])/"renewal-owned-source"
digest=lambda raw:hashlib.sha256(raw).hexdigest()
PATHS=(
    "src/mcp/rea_model_session_renewal_source.rs",
    "src/mcp/rea_model_session_renewal_capsule.rs",
    "src/mcp/rea_model_session_renewal_source_tests.rs",
    "src/mcp/rea_model_session_renewal_capsule_tests.rs",
    "src/mcp/rea_model_session_weight.rs",
    "src/mcp/rea_model_session_weight_tests.rs",
    "src/mcp/server.rs",
    "qualification/renewal_owned_source_20261129/qualify.py",
    ".github/workflows/wsp-renewal-owned-source.yml")
def save(name,value):
    with (OUT/name).open("xb") as stream:
        stream.write((json.dumps(value,sort_keys=True,indent=2)+"\n").encode())
        stream.flush();os.fsync(stream.fileno())

if sys.argv[1:]==["bind"]:
    OUT.mkdir(mode=0o700)
    actual=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT).decode().strip()
    if actual!=os.environ["EXPECTED_SOURCE"]:raise ValueError("exact checkout differs")
    sources={path:dict(bytes=len((ROOT/path).read_bytes()),sha256=digest((ROOT/path).read_bytes())) for path in PATHS}
    record=dict(schema="hepta.renewal-owned-source.build-identity.v1",source_commit=actual,
        sources=sources,cargo_lock_sha256=digest((ROOT/"Cargo.lock").read_bytes()),
        rustc=subprocess.check_output(["rustc","+1.95.0","-vV"]).decode(),
        actual_model_calls=0,actual_private_original_source_calls=0)
    save("SOURCE.json",record)
    print("RENEWAL_OWNED_SOURCE "+json.dumps(record,sort_keys=True))
elif sys.argv[1:]==["run"]:
    rows=[json.loads(line) for line in (OUT/"build.jsonl").read_text().splitlines() if line.startswith("{")]
    bins=[row["executable"] for row in rows if row.get("reason")=="compiler-artifact"
        and row.get("profile",{}).get("test") and row.get("executable")]
    if len(bins)!=1:raise RuntimeError("one actual library test executable required")
    binary=Path(bins[0])
    listing=subprocess.check_output([str(binary),"--list"],text=True,timeout=30)
    names=[line.removesuffix(": test") for line in listing.splitlines() if line.endswith(": test")]
    chosen=[name for name in names if "::renewal_source::" in name
        or "session_request_schema_preserves_all_eight" in name
        or "session_request_wire_keeps_f32_and_all_seven" in name]
    if len(chosen)!=11:raise RuntimeError("exact nine source controls plus two schema compatibility controls")
    results=[];proofs=[]
    for index,name in enumerate(chosen):
        before=resource.getrusage(resource.RUSAGE_CHILDREN);started=time.monotonic()
        process=subprocess.run([str(binary),"--exact",name,"--nocapture","--test-threads=1"],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
        after=resource.getrusage(resource.RUSAGE_CHILDREN)
        record=dict(test=name,exit_code=process.returncode,
            child_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
            wall_seconds=time.monotonic()-started,
            stdout_sha256=digest(process.stdout),stderr_sha256=digest(process.stderr))
        results.append(record)
        (OUT/(str(index)+".stdout")).write_bytes(process.stdout)
        (OUT/(str(index)+".stderr")).write_bytes(process.stderr)
        for line in process.stdout.decode().splitlines():
            marker="RENEWAL_SOURCE_MCP_PROOF "
            if marker+"{" in line:
                proofs.append(json.loads(line.split(marker,1)[1]))
                print(line,flush=True)
        print("RENEWAL_OWNED_CONTROL "+json.dumps(record,sort_keys=True),flush=True)
        if process.returncode:
            print(process.stdout.decode()[-12000:]);print(process.stderr.decode()[-12000:])
    result=dict(schema="hepta.renewal-owned-source.actual-controls.v1",
        source_commit=os.environ["EXPECTED_SOURCE"],test_binary_sha256=digest(binary.read_bytes()),
        tests=results,proofs=proofs,separate_processes=True,retries=0,
        all_pass=all(row["exit_code"]==0 for row in results) and len(proofs)==1,
        actual_model_calls=0,actual_private_original_source_calls=0,
        hidden_forwards=0,head_forwards=0,optimizer_calls=0,weight_writes=0,
        actual_installed_runtime_or_release_stdio_call=False,
        original_five_parent_numerical_gate="0/5_UNCHANGED",production_promotion=False)
    save("TESTS.json",result)
    print("RENEWAL_OWNED_RESULT "+json.dumps(result,sort_keys=True))
    subprocess.run(["git","diff","--exit-code"],cwd=ROOT,check=True)
    if not result["all_pass"]:raise SystemExit(1)
else:raise SystemExit("qualify.py bind|run")
