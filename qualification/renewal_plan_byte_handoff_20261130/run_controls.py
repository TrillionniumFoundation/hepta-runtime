"""Public typed-replay and shared-byte-core controls. Never load original checkpoints."""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
OUT = Path(os.environ["RUNNER_TEMP"]) / "renewal-plan-byte-handoff"
SHA = lambda b: hashlib.sha256(b).hexdigest()

def save(name, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    with (OUT / name).open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())

def bind():
    OUT.mkdir(mode=0o700)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if commit != os.environ["EXPECTED_SOURCE"]:
        raise ValueError("exact source checkout")
    directories = [
        "qualification/renewal_plan_byte_handoff_20261130",
        "qualification/renewal_single_bias_20261129",
        "qualification/renewal_single_bias_wire_20261129",
        "qualification/renewal_exact_envelope_20261129",
        "src/mcp/weight_semantic",
    ]
    paths = subprocess.check_output(["git", "ls-files", *directories], cwd=ROOT, text=True).splitlines()
    paths += ["src/mcp/weight_renewal_q147.rs", "src/mcp/weight_renewal_q147_norm.rs",
        "src/mcp/weight_renewal_q147_tests.rs", "src/mcp/weight_renewal_q147_norm_tests.rs",
        ".github/workflows/wsp-renewal-plan-byte-handoff.yml"]
    paths = sorted(set(p for p in paths if p.endswith((".rs", ".toml", ".lock", ".py", ".json", ".yml"))
        and "/evidence/" not in p))
    record = dict(schema="hepta.renewal.plan-byte-handoff.source.v1", commit=commit,
        sources={p:dict(bytes=len((ROOT/p).read_bytes()),sha256=SHA((ROOT/p).read_bytes())) for p in paths},
        root_cargo_toml_sha256=SHA((ROOT/"Cargo.toml").read_bytes()),
        root_cargo_lock_sha256=SHA((ROOT/"Cargo.lock").read_bytes()),
        rustc=subprocess.check_output(["rustc","+1.95.0","-vV"],text=True))
    save("SOURCE.json", record)
    print("PLAN_BYTE_HANDOFF_SOURCE "+json.dumps(record,sort_keys=True),flush=True)

def execute(binary, name, index):
    previous = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    process = subprocess.Popen([str(binary),"--exact",name,"--nocapture","--test-threads=1"],
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
    out = err = b""
    timeout, reaped = False, False
    try:
        out,err=process.communicate(timeout=90)
        reaped=True
    except subprocess.TimeoutExpired as exc:
        timeout=True
        out=exc.output if exc.output is not None else out
        err=exc.stderr if exc.stderr is not None else err
        try:os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        try:
            out,err=process.communicate(timeout=10);reaped=True
        except subprocess.TimeoutExpired as later:
            out=later.output if later.output is not None else out
            err=later.stderr if later.stderr is not None else err
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu=after.ru_utime+after.ru_stime-previous.ru_utime-previous.ru_stime
    (OUT/f"{index}.stdout").write_bytes(out);(OUT/f"{index}.stderr").write_bytes(err)
    row=dict(test=name,exit_code=process.returncode,direct_child_reaped=reaped,timed_out=timeout,
        waited_child_cpu_seconds=cpu,complete_child_cpu_seconds=cpu if reaped and not timeout else None,
        wall_seconds=time.monotonic()-start,stdout_sha256=SHA(out),stderr_sha256=SHA(err))
    proofs=[]
    for line in out.decode(errors="replace").splitlines():
        if "TYPED_PLAN_HANDOFF_PROOF {" in line:
            raw=line.split("TYPED_PLAN_HANDOFF_PROOF ",1)[1]
            proofs.append(json.loads(raw));print("TYPED_PLAN_HANDOFF_PROOF "+raw,flush=True)
    print("PLAN_BYTE_HANDOFF_CONTROL "+json.dumps(row,sort_keys=True),flush=True)
    if process.returncode or timeout:
        print(out.decode(errors="replace")[-10000:],flush=True)
        print(err.decode(errors="replace")[-10000:],flush=True)
    return row,proofs

def run():
    rows=[json.loads(line) for line in (OUT/"build.jsonl").read_text().splitlines() if line.startswith("{")]
    bins=[row["executable"] for row in rows if row.get("reason")=="compiler-artifact"
        and row.get("profile",{}).get("test") and row.get("executable")]
    if len(bins)!=1:raise ValueError("one isolated library test binary")
    binary=Path(bins[0])
    names=[line.removesuffix(": test") for line in subprocess.check_output(
        [str(binary),"--list"],text=True,timeout=10).splitlines() if line.endswith(": test")]
    if len(names)!=8 or sum("handoff_tests::" in name for name in names)!=2:
        raise ValueError("exact six reused byte controls and two typed-handoff controls")
    records=[];proofs=[]
    for i,name in enumerate(names):
        row,found=execute(binary,name,i);records.append(row);proofs.extend(found)
        if row["timed_out"] or not row["direct_child_reaped"]:break
    passed=len(records)==8 and all(x["exit_code"]==0 and not x["timed_out"] for x in records) and len(proofs)==1
    result=dict(schema="hepta.renewal.plan-byte-handoff.controls.v1",source_commit=os.environ["EXPECTED_SOURCE"],
        test_binary_sha256=SHA(binary.read_bytes()),all_pass=passed,tests=records,proofs=proofs,
        actual_original_checkpoint_calls=0,original_private_data_loaded=False,
        runtime_mcp_calls=0,production_promotions=0,full_original_positive_handoff_qualified=False,
        actual_scientific_quality_evaluations=0,
        synthetic_graph_and_math_work="Exactly the public fixture proof ledger; not zero forwards.",
        no_new_original_forward=True,retries=0)
    save("TESTS.json",result)
    print("PLAN_BYTE_HANDOFF_RESULT "+json.dumps(result,sort_keys=True),flush=True)
    subprocess.run(["git","diff","--exit-code"],cwd=ROOT,check=True)
    if not passed:raise SystemExit(1)

if sys.argv[1:]==["bind"]:bind()
elif sys.argv[1:]==["run"]:run()
else:raise SystemExit("run_controls.py bind|run")
