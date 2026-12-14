"""Prepared single-attempt WSP32 transport; execute only after publication review.

Inputs are read-only. The hard-coded attempt directory is an exclusive claim.
No installation, qualification, model preparation, optimization or retry occurs.
The numerical child alone performs the frozen 2784/1004/1004 validation budget.
"""
from pathlib import Path
import argparse
import datetime
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import time
import traceback
import zipfile

HERE = Path(__file__).resolve().parent
PROTOCOL_SHA256 = "c543b3ae8c9662d909f975e430c00f3c4eb69f75fb6a85e67d3e8d7b167c9fe8"
QUALIFICATION_SHA256 = "93076553f09a4e93dc036adbd12c61820ee0b44cb7503238c16f7847f71c3df9"
SOURCE_SEAL_SHA256 = "22e1afb550ad40b40919f383db5fc4ff0abc3c7eda76b3a32cda6a7a9b46e5df"
REVIEW_SHA256 = "aee06fec1334ea5187deea5e1ff860d7bfc10b6ba0c4c2540408ba79167f4df1"
ENVIRONMENT = Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1")
PYTHON = ENVIRONMENT / "python_install/python/bin/python3.12"
DEPS = ENVIRONMENT / "deps"
RESEARCH = ENVIRONMENT / "research"
KERNEL = ENVIRONMENT / "code"
TARGET = KERNEL / "target"
MOTHER = RESEARCH / "fit53_historical/value_edit/inputs/fit_53_A.json.gz"
CANDIDATE = Path("/home/qian-qi/wsp27_warmstart_20261214_5177_v1/CANDIDATE.json.gz")
OBSERVATION = Path("/home/qian-qi/wsp30_platform_identity_20261214_5177_v1/run_v1")
SNAPSHOT = OBSERVATION / "wsp30_platform_identity_evidence.zip"
NUMERIC_PROFILE = OBSERVATION / "evidence/run/NUMERIC_PROFILE.json"
RUNTIME_PROFILE = OBSERVATION / "private/RUNTIME_PROFILE.json"
ATTEMPT_PARENT = Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery")
ATTEMPT = ATTEMPT_PARENT / "wsp32_c543b3ae_science_attempt_v1"
OPERATOR_IDEMPOTENCY_KEY = "wsp32-fixed-snapshot-c543b3ae-20261214-5177-v1"
TIMEOUT_SECONDS = 600
PYTHON_SHA256 = "869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
SNAPSHOT_SHA256 = "3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f"
NUMERIC_PROFILE_SHA256 = "7a099d104199d3b239c875b811f7e4d0e5b3a50b7e6860ea8960639b932ff2d0"
RUNTIME_PROFILE_SHA256 = "93b5de6cc634b07de0a905fe786172f594bda565f766e09e778aae26afbfa9ae"
PRIOR_RECEIPT_SHA256 = "af52edb452be456eb0c05689f2eea19999c1a33092e18a63f6e048fb25432f51"
SOURCE_NAMES = {"common.py", "snapshot_io.py", "gate_rows.py", "complete_forward.py",
                "run_validation.py", "profile_runtime.py", "freeze_protocol.py", "qualify_rows.py"}
BUDGETS = dict(Q_rows=1500, fixed_terminal_rows=1284, native_calls_max=2784,
    candidate_predict_calls=1004, hidden_audit_calls=1004, additional_represent_calls=0,
    original_prepare_world_calls=0, optimizer_calls=0, parameter_edits=0,
    new_candidates=0, whole_attempts=1)
PUBLIC_NAMES = {"RUN_STARTED.json", "PROFILE_BEFORE.json", "PROFILE_AFTER.json",
    "PROBLEM.json", "NATIVE_Q.json", "NATIVE_terminal.json", "COMPLETE_FORWARD.json",
    "RESULTS.json", "FAILURE.json", "MANIFEST.json", "COMPLETE.json"}
PRIVATE_NAMES = {"ROW_AUDIT.jsonl.gz", "CANDIDATE_FORWARD.npz",
                 "RUNTIME_BEFORE.json", "RUNTIME_AFTER.json", "MANIFEST.json"}


def sha(body):
    return hashlib.sha256(body).hexdigest()


def parse(body):
    def reject(value):
        raise ValueError("nonfinite JSON constant: " + value)
    return json.loads(body, parse_constant=reject)


def read_regular(path):
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("absolute input path required")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("single-link regular input required")
        body = stream.read()
        after = os.fstat(stream.fileno())
        stable = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        if any(getattr(before, k) != getattr(after, k) for k in stable):
            raise ValueError("input changed during read")
    return body


def bound(path, expected):
    body = read_regular(path)
    if sha(body) != expected:
        raise ValueError("bound input identity differs: " + Path(path).name)
    return body


def directory(path):
    if not path.is_absolute() or path.is_symlink() or not path.is_dir():
        raise ValueError("existing absolute nonsymlink directory required")


def write(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def preflight(receipt, phase):
    receipt["preflight_phase"] = phase
    receipt["fixed_input_preflight_pass"] = False
    # The final protocol is the first scientific input checked, before any child.
    protocol_raw = bound(HERE / "PROTOCOL_FROZEN.json", PROTOCOL_SHA256)
    protocol = parse(protocol_raw)
    if (protocol["schema"] != "wsp32-frozen-current-snapshot-validation-v1"
            or protocol["budgets"] != BUDGETS or set(protocol["source_sha256"]) != SOURCE_NAMES
            or set(protocol["public_outputs"]) != PUBLIC_NAMES
            or set(protocol["private_outputs"]) != PRIVATE_NAMES):
        raise ValueError("frozen source/budget/output contract differs")
    for name, expected in protocol["source_sha256"].items():
        bound(HERE / name, expected)
    qualification = parse(bound(HERE / "HOST_ROW_QUALIFICATION.json", QUALIFICATION_SHA256))
    bound(HERE / "HOST_ROW_SOURCE_SEAL.json", SOURCE_SEAL_SHA256)
    review = parse(bound(HERE / "INDEPENDENT_REVIEW.json", REVIEW_SHA256))
    if (protocol["qualification_sha256"] != QUALIFICATION_SHA256
            or qualification["source_seal_sha256"] != SOURCE_SEAL_SHA256
            or not qualification["all_pass"] or qualification["checks_passed"] != 10
            or review["protocol_sha256"] != PROTOCOL_SHA256
            or review["status"] != "pass_static_scope_actual_execution_pending"
            or review["blocking_source_defects"]):
        raise ValueError("preparation qualification/review binding differs")
    for path in (HERE, DEPS, RESEARCH, KERNEL, TARGET):
        directory(path)
    checks = (
        ("python_executable", PYTHON, PYTHON_SHA256),
        ("mother_gzip", MOTHER, "f08c9cf21a819ab3b666447533caa3cfbc022a3da2da4ea11df07d8268513edd"),
        ("candidate_gzip", CANDIDATE, "ebbf0dab626ac7d44b75618e49f6df297dc3327fd9ac32286a9c9bd59e527385"),
        ("native_image", TARGET / "affine_margin.so", "dbc512b30fcf613f40ee332bb1f45503f3ed3ffef5c9342ecf3c86aab98649a2"),
        ("native_build_receipt", TARGET / "build.json", "0a1e074d4093fa82977e0c353933e8b51e6f05203a439a3561afbd4816379252"),
        ("native_qualification", KERNEL / "evidence/qualification.json", "f8b18c0a9e9047fb4a4e710cf2b55902baa6fe95ec9d31cba51de150147b660d"),
        ("kernel_protocol", KERNEL / "PROTOCOL_FROZEN.json", "fdfc59856750d36fbb13af423018bafb2767fcdba9304bfc6b1070fb1cab701d"),
        ("old_integration_protocol", KERNEL / "INTEGRATION_PROTOCOL_FROZEN.json", "21035769491d0ef7ad8c9710abd98f1056c4a6c2f0c8752ab0af5dde66ecd80f"),
    )
    receipt["checked_input_files"] = {}
    for name, path, expected in checks:
        body = bound(path, expected)
        receipt["checked_input_files"][name] = dict(bytes=len(body), sha256=expected)
    archive = bound(SNAPSHOT, SNAPSHOT_SHA256)
    if len(archive) != 440923:
        raise ValueError("snapshot extent differs")
    public_profile = bound(NUMERIC_PROFILE, NUMERIC_PROFILE_SHA256)
    private_profile = bound(RUNTIME_PROFILE, RUNTIME_PROFILE_SHA256)
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        names = z.namelist()
        if len(names) != 19 or len(set(names)) != 19:
            raise ValueError("snapshot member count differs")
        if (z.read("run/NUMERIC_PROFILE.json") != public_profile
                or z.read("private/RUNTIME_PROFILE.json") != private_profile):
            raise ValueError("reference profile copies differ from bound archive")
        prior_raw = z.read("HOST_TRANSPORT_RECEIPT.json")
        if sha(prior_raw) != PRIOR_RECEIPT_SHA256:
            raise ValueError("original snapshot transport differs")
        prior = parse(prior_raw)
    if (prior["scientific_cpu_affinity"] != [0] or prior["child_return_code"] != 0
            or not prior["diagnostic_completed"] or prior["python_executable_sha256"] != PYTHON_SHA256):
        raise ValueError("original snapshot runtime/affinity binding differs")
    if 0 not in os.sched_getaffinity(0):
        raise ValueError("original CPU 0 unavailable; no substitute CPU is chosen")
    numeric = parse(public_profile)
    if (numeric["python"] != "3.12.16" or numeric["numpy"] != "2.3.5"
            or numeric["scipy"] != "1.17.0" or numeric["cpu_affinity_count"] != 1
            or numeric["python_executable"]["sha256"] != PYTHON_SHA256):
        raise ValueError("reference profile numerical package identity differs")
    receipt.update(snapshot_archive_sha256=SNAPSHOT_SHA256, snapshot_archive_bytes=len(archive),
        reference_numeric_profile_sha256=NUMERIC_PROFILE_SHA256,
        reference_private_profile_sha256=RUNTIME_PROFILE_SHA256,
        reference_transport_sha256=PRIOR_RECEIPT_SHA256,
        scientific_cpu_affinity=[0], fixed_input_preflight_pass=True,
        live_profile_gate_inside_bound_child_before_scientific_calls=True)
    receipt["completed_preflight_phases"].append(phase)
    return protocol


def collect(evidence, private, receipt):
    files, errors, public_files, private_files = [], [], {}, {}
    for dirname, allowed, prefix, identities in (
            (evidence / "run", PUBLIC_NAMES, "run", public_files),
            (private, PRIVATE_NAMES, "private", private_files)):
        if not dirname.exists():
            continue
        if dirname.is_symlink() or not dirname.is_dir():
            errors.append("non-directory output root: " + prefix)
            continue
        for path in sorted(dirname.iterdir()):
            if path.is_symlink() or not path.is_file() or path.name not in allowed:
                errors.append("unexpected retained output entry: " + prefix + "/" + path.name)
                continue
            body = read_regular(path)
            identities[path.name] = dict(bytes=len(body), sha256=sha(body))
            files.append((path, prefix + "/" + path.name))
    receipt.update(public_result_manifest=public_files, private_result_manifest=private_files,
        collection_errors=errors, collection_complete=not errors, collected_archive_is_private=True,
        unexpected_outputs_retained_on_disk=True, public_publication_requires_review=True)
    if errors:
        receipt["all_declared_scientific_gates_pass"] = False
    return files


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--publication-commit", required=True)
    args = ap.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.publication_commit):
        raise ValueError("reviewed full 40-hex publication commit required")
    os.umask(0o077)
    directory(ATTEMPT_PARENT)
    # This directory creation is the unique attempt claim. Even a preflight
    # failure retains it; no option can select another work directory or retry.
    ATTEMPT.mkdir(mode=0o700)
    started = time.perf_counter()
    evidence, private = ATTEMPT / "evidence", ATTEMPT / "private"
    evidence.mkdir(mode=0o700)
    receipt = dict(schema="wsp32-single-host-validation-transport-v1",
        utc_started=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        host_launcher_sha256=sha(read_regular(Path(__file__).resolve())),
        protocol_sha256=PROTOCOL_SHA256, publication_commit=args.publication_commit,
        publication_commit_is_dispatch_binding_source_bytes_checked_independently=True,
        operator_idempotency_key=OPERATOR_IDEMPOTENCY_KEY,
        expected_scientific_budgets=BUDGETS, whole_attempts_claimed=1,
        scientific_process_start_requested=False, scientific_process_started=False,
        completed_preflight_phases=[],
        scientific_process_return_code=None, actual_child_progress=None,
        scientific_status="not_started", all_declared_scientific_gates_pass=False,
        execution_provider="same_bound_ROG_WSP30_CPU_environment",
        original_wsp28_failure_unchanged=True, frozen_old_hashes_replaced=False,
        dependency_installations=0, qualification_reruns=0, native_rebuilds=0,
        candidate_generation=0, parameter_edits=0, optimizer_calls=0,
        new_holdout=False, production_adoption=False, automatic_retry=False,
        timeout_seconds=TIMEOUT_SECONDS)
    write(ATTEMPT / "ATTEMPT_CLAIM.json", dict(
        protocol_sha256=PROTOCOL_SHA256, publication_commit=args.publication_commit,
        operator_idempotency_key=OPERATOR_IDEMPOTENCY_KEY, utc=receipt["utc_started"],
        exclusive_directory_claim=True, no_scientific_retry=True))
    write(evidence / "HOST_TRANSPORT_DECISION.json", receipt)
    child = None
    try:
        preflight(receipt, "before_child")
        env = dict(os.environ)
        env.pop("PYTHONHOME", None)
        env["PYTHONPATH"] = str(DEPS)
        for key in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
            env[key] = "1"
        cmd = [str(PYTHON), "-B", str(HERE / "run_validation.py"),
            "--research-root", str(RESEARCH), "--wsp28-root", str(KERNEL),
            "--snapshot", str(SNAPSHOT), "--incumbent", str(CANDIDATE),
            "--target", str(TARGET), "--output", str(evidence / "run"),
            "--private-output", str(private), "--protocol", str(HERE / "PROTOCOL_FROZEN.json")]
        receipt["scientific_process_start_requested"] = True
        with (evidence / "science.stdout.log").open("x") as out, (
                evidence / "science.stderr.log").open("x") as err:
            child = subprocess.Popen(cmd, cwd=str(HERE), env=env, stdout=out, stderr=err,
                preexec_fn=lambda: os.sched_setaffinity(0, {0}))
            receipt["scientific_process_started"] = True
            receipt["child_pid"] = child.pid
            try:
                return_code = child.wait(timeout=TIMEOUT_SECONDS)
            except BaseException:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=30)
                raise
        receipt["scientific_process_return_code"] = return_code
        complete_path = evidence / "run/COMPLETE.json"
        if complete_path.is_file():
            complete = parse(read_regular(complete_path))
            receipt["scientific_status"] = complete["status"]
            receipt["actual_child_progress"] = complete["progress"]
        receipt["all_declared_scientific_gates_pass"] = bool(
            return_code == 0 and receipt["scientific_status"] == "completed_all_declared_gates_pass")
        if receipt["all_declared_scientific_gates_pass"]:
            result = parse(read_regular(evidence / "run/RESULTS.json"))
            if (not result["all_declared_gates_pass"] or result["protocol_sha256"] != PROTOCOL_SHA256
                    or not result["inputs_unchanged"]):
                raise ValueError("child completion/result linkage differs")
        # Recheck source and fixed inputs after the one child, without another
        # numerical profile probe, model call, row check or native invocation.
        preflight(receipt, "after_child")
    except BaseException as error:
        receipt["all_declared_scientific_gates_pass"] = False
        receipt.update(transport_error_type=type(error).__name__, transport_error=str(error),
                       transport_traceback=traceback.format_exc())
        if child is not None:
            receipt["scientific_process_return_code"] = child.poll()
        if not receipt["scientific_process_started"]:
            receipt["scientific_status"] = "failed_before_child_no_scientific_execution"
        elif receipt["scientific_status"] == "not_started":
            receipt["scientific_status"] = "child_failed_or_interrupted_progress_requires_partial_evidence"
    finally:
        receipt["utc_completed"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        receipt["elapsed_wall_seconds"] = time.perf_counter() - started
        try:
            files = collect(evidence, private, receipt)
        except BaseException as error:
            files = []
            receipt.update(collection_complete=False, all_declared_scientific_gates_pass=False,
                collection_errors=[type(error).__name__ + ": " + str(error)],
                partial_outputs_remain_in_original_attempt_directory=True)
        write(evidence / "HOST_TRANSPORT_RECEIPT.json", receipt)
        artifact = ATTEMPT / "wsp32_snapshot_margin_evidence_private.zip"
        with zipfile.ZipFile(artifact, "x", compression=zipfile.ZIP_DEFLATED) as z:
            z.write(ATTEMPT / "ATTEMPT_CLAIM.json", "ATTEMPT_CLAIM.json")
            for name in ("HOST_TRANSPORT_DECISION.json", "HOST_TRANSPORT_RECEIPT.json",
                         "science.stdout.log", "science.stderr.log"):
                path = evidence / name
                if path.is_file() and not path.is_symlink():
                    z.write(path, name)
            for path, name in files:
                z.write(path, name)
        summary = dict(status="private_attempt_evidence_retained",
            scientific_status=receipt["scientific_status"],
            all_declared_scientific_gates_pass=receipt["all_declared_scientific_gates_pass"],
            collection_complete=receipt["collection_complete"],
            artifact=str(artifact), bytes=artifact.stat().st_size,
            sha256=sha(read_regular(artifact)), no_retry=True)
        print(json.dumps(summary, sort_keys=True), flush=True)
    raise SystemExit(0 if receipt["all_declared_scientific_gates_pass"] else 2)


if __name__ == "__main__":
    main()
