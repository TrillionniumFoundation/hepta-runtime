"""Qualify the actual Runtime binary with public byte/process fixtures, never original data."""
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
OUT = Path(os.environ["RUNNER_TEMP"]) / "renewal-q147-trial"
digest = lambda raw: hashlib.sha256(raw).hexdigest()
PREFIXES = ("RENEWAL_Q147_FILES_PROOF ", "RENEWAL_Q147_CRASH_PROOF ",
    "RENEWAL_Q147_CORRUPTION_PROOF ", "RENEWAL_Q147_UNKNOWN_PROOF ",
    "RENEWAL_Q147_CANCEL_PROOF ", "RENEWAL_Q147_MCP_PROOF ")
PATHS = [
    "src/mcp/mod.rs", "src/mcp/server.rs", "src/mcp/weight_artifact_cohort.rs",
    "src/mcp/server_tests.rs", "src/mcp/weight_artifact_cohort_tests.rs",
    "src/mcp/rea_model_session_weight.rs", "src/mcp/rea_model_session_weight_tests.rs",
    "src/mcp/rea_model_session_renewal_source.rs", "src/mcp/rea_model_session_renewal_capsule.rs",
    "src/mcp/weight_renewal_q147.rs", "src/mcp/weight_renewal_q147_norm.rs",
    "src/mcp/weight_renewal_q147_tests.rs", "src/mcp/weight_renewal_q147_norm_tests.rs",
    "src/mcp/rea_model_session_renewal_trial.rs", "src/mcp/rea_model_session_renewal_trial_tests.rs",
    "src/mcp/weight_artifact_renewal_q147.rs", "src/mcp/weight_artifact_renewal_q147_model.rs",
    "src/mcp/weight_artifact_renewal_q147_store.rs", "src/mcp/weight_artifact_renewal_q147_tests.rs",
    "qualification/renewal_q147_trial_20261130/qualify.py",
    "qualification/renewal_q147_trial_20261130/PROTOCOL.json",
    ".github/workflows/wsp-renewal-q147-trial.yml",
]

def save(name, value):
    with (OUT / name).open("xb") as stream:
        stream.write((json.dumps(value, sort_keys=True, indent=2) + "\n").encode())
        stream.flush()
        os.fsync(stream.fileno())

def bind():
    OUT.mkdir(mode=0o700)
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT).decode().strip()
    if actual != os.environ["EXPECTED_SOURCE"]:
        raise ValueError("exact source checkout required")
    sources = {path: dict(bytes=len((ROOT / path).read_bytes()),
        sha256=digest((ROOT / path).read_bytes())) for path in PATHS}
    record = dict(schema="hepta.renewal-q147-trial.build-identity.v1", source_commit=actual,
        sources=sources, cargo_lock_sha256=digest((ROOT / "Cargo.lock").read_bytes()),
        rustc=subprocess.check_output(["rustc", "+1.95.0", "-vV"]).decode(),
        actual_model_calls=0, actual_private_original_source_calls=0)
    save("SOURCE.json", record)
    print("RENEWAL_Q147_SOURCE " + json.dumps(record, sort_keys=True), flush=True)

def run_control(binary, index, name):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic()
    process = subprocess.Popen([str(binary), "--exact", name, "--nocapture", "--test-threads=1"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    timed_out = False
    stdout = stderr = b""
    reaped = False
    try:
        stdout, stderr = process.communicate(timeout=90)
        reaped = True
    except subprocess.TimeoutExpired as error:
        timed_out = True
        stdout = error.output if error.output is not None else stdout
        stderr = error.stderr if error.stderr is not None else stderr
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            out, err = process.communicate(timeout=10)
            stdout, stderr = out, err
            reaped = True
        except subprocess.TimeoutExpired as later:
            stdout = later.output if later.output is not None else stdout
            stderr = later.stderr if later.stderr is not None else stderr
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    (OUT / (str(index) + ".stdout")).write_bytes(stdout)
    (OUT / (str(index) + ".stderr")).write_bytes(stderr)
    waited = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    record = dict(test=name, exit_code=process.returncode, timed_out=timed_out,
        direct_child_reaped=reaped, complete_cost_known=reaped and not timed_out,
        waited_child_cpu_seconds=waited,
        child_cpu_seconds=waited if reaped and not timed_out else None,
        wall_seconds=time.monotonic() - started,
        stdout_sha256=digest(stdout), stderr_sha256=digest(stderr))
    proofs = []
    for line in stdout.decode(errors="replace").splitlines():
        for marker in PREFIXES:
            if marker + "{" in line:
                proofs.append(dict(kind=marker.strip(), value=json.loads(line.split(marker, 1)[1])))
                print(line, flush=True)
    print("RENEWAL_Q147_CONTROL " + json.dumps(record, sort_keys=True), flush=True)
    if process.returncode or timed_out:
        print(stdout.decode(errors="replace")[-12000:], flush=True)
        print(stderr.decode(errors="replace")[-12000:], flush=True)
    return record, proofs

def run():
    rows = [json.loads(line) for line in (OUT / "build.jsonl").read_text().splitlines()
        if line.startswith("{")]
    bins = [row["executable"] for row in rows if row.get("reason") == "compiler-artifact"
        and row.get("profile", {}).get("test") and row.get("executable")]
    if len(bins) != 1:
        raise RuntimeError("one actual Runtime library-test executable required")
    binary = Path(bins[0])
    listing = subprocess.check_output([str(binary), "--list"], text=True, timeout=30)
    names = [line.removesuffix(": test") for line in listing.splitlines() if line.endswith(": test")]
    chosen = [name for name in names if (any(piece in name for piece in (
        "weight_renewal_q147::", "::renewal_trial::", "::renewal_q147::tests::",
        "session_request_schema_preserves_all_nine", "session_request_wire_keeps_f32_and_all_eight",
        "registered_tool_schemas_have_object_roots_and_all_model_session_routes"))
        and not name.endswith("::renewal_q147_process_fixture_entry"))]
    if len(chosen) != 18:
        raise RuntimeError("exact six byte/radius, four session, five process and three registry/compatibility controls")
    results, proofs = [], []
    for index, name in enumerate(chosen):
        record, found = run_control(binary, index, name)
        results.append(record)
        proofs.extend(found)
        if record["timed_out"] or not record["direct_child_reaped"]:
            break
    passed = (len(results) == 18 and all(row["exit_code"] == 0 and not row["timed_out"] for row in results)
        and {row["kind"] for row in proofs} == {prefix.strip() for prefix in PREFIXES})
    result = dict(schema="hepta.renewal-q147-trial.actual-public-controls.v1",
        source_commit=os.environ["EXPECTED_SOURCE"], test_binary_sha256=digest(binary.read_bytes()),
        tests=results, proofs=proofs, all_pass=passed, retries=0, separate_processes=True,
        process_controls_use_manufactured_models=True,
        actual_original_checkpoint_calls=0, actual_release_stdio_calls=0,
        hidden_forwards=0, head_forwards=0, graph_enumerations=0,
        dp_calls=0, optimizer_calls=0, gradient_calls=0,
        fixture_artifact_writes=True, original_training_source_writes=0,
        source_to_verified_plan_implemented=False, independent_quality_verified=False,
        production_promotion=False, original_five_parent_numeric_gate="0/5_UNCHANGED",
        cost_scope="waited test process and its reaped children; compile costs separate; timeout full cost UNKNOWN")
    save("TESTS.json", result)
    print("RENEWAL_Q147_RESULT " + json.dumps(result, sort_keys=True), flush=True)
    subprocess.run(["git", "diff", "--exit-code"], cwd=ROOT, check=True)
    if not passed:
        raise SystemExit(1)

if sys.argv[1:] == ["bind"]:
    bind()
elif sys.argv[1:] == ["run"]:
    run()
else:
    raise SystemExit("qualify.py bind|run")

