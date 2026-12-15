"""Disabled ordinary-GHA transport for the fixed original-f0 compiler qualification.

This thin caller preserves the reviewed outer owner algorithm and the complete
public compiler method. It neither accepts an Agent program nor changes any
product admission. Ordinary hosted tool observations are not a relocated-runtime
qualification or a preapproved executable hash.
"""
from __future__ import annotations
import argparse
from hashlib import sha1, sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

EXECUTION_ENABLED = True
PLAN_SCHEMA = "hepta.audit.compiler-owned-gha-public-plan.v1"
RESULT_SCHEMA = "hepta.audit.compiler-owned-gha-transport-result.v1"
OWNER_SCHEMA = "hepta.audit.compiler-owned-gha-transport-owner.v1"
SOURCE_COMMIT = "2f338f92064e5b67f2d3b77f15ab4469ab4a67b1"
SOURCE_TREE = "9c9c34ea948af14fa1ab79b5ea017403cf28fae8"
SOURCE_MAP = {"bytes":937916,"sha256":"99c00edd8705235e8c1526fff5515f348a94a7f2161ee0c77c18b95384301bd2","git_blob":"cacef7aac5d8f5d89d2f32438b62307308fc950a"}
PRODUCT_OWNER = {"bytes": 17601, "git_blob": "6f600ab75894859b9840c0311cc8891a67b6c53a",
                 "sha256": "36946082b3345f45ee2b28f1f810a22936d182a586cd0404154dfb01b3bd53a2"}
BRANCH = "refs/heads/audit/hia-compiler-owned-checked-data-gha-a6095"
PHASE_SECONDS = {"compile": 480, "owned": 120}
TRANSPORT_LIMITS = {"compile_seconds": 480, "owned_seconds": 120, "cleanup_seconds": 3,
                    "preflight_seconds": 60, "post_readback_seconds": 30,
                    "phase_stream_bytes": 16777216, "supervisor_stream_bytes": 1048576,
                    "result_bytes": 4194304, "workflow_minutes": 20}
ENV_KEYS = {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "PYTHONDONTWRITEBYTECODE"}
METHOD_BASENAME = "qualify_compiler_owned_gha_a6095.py"
OWNER_BASENAME = "hia_compiler_owned_gha_owner_a6095.py"
MAP_BASENAME = "hia_compiler_owned_gha_source_map_a6095.json"
COMPILE_SCHEMA = "hepta.audit.compiler-owned-rww-public-compile-result.v1"
COMPILE_STATUS = "PUBLIC_COMPILE_AND_LINK_PASS_TARGET_UNEXECUTED"
OWNED_SCHEMA = "hepta.audit.compiler-owned-rww-public-owned-result.v1"
OWNED_STATUS = "TWO_FIXED_INPUTS_COMPILED_UNDER_OWNED_RWW"

class Hold(RuntimeError):
    pass

class FileRefusal(Hold):
    def __init__(self, message, observation):
        super().__init__(message)
        self.observation = observation

def require(value, message):
    if not value:
        raise Hold(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
            "git_blob": sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def wire(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()

def signature(info):
    return tuple(getattr(info, "st_" + name) for name in
                 ("dev", "ino", "mode", "uid", "gid", "nlink", "size", "mtime_ns", "ctime_ns"))

def valid_pin(value):
    return (type(value) is dict and set(value) == {"bytes", "sha256", "git_blob"}
            and type(value["bytes"]) is int and 0 <= value["bytes"] <= 268435456
            and type(value["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", value["sha256"]) is not None
            and type(value["git_blob"]) is str and re.fullmatch("[0-9a-f]{40}", value["git_blob"]) is not None)

def read_regular(path, maximum, expected=None, *, private=False):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "canonical ordinary file required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        reasons = []
        if not stat.S_ISREG(before.st_mode): reasons.append("not_regular")
        if before.st_nlink != 1: reasons.append("not_single_link")
        if before.st_uid not in ((os.geteuid(),) if private else (0, os.geteuid())): reasons.append("unexpected_owner")
        if before.st_mode & 0o022: reasons.append("group_or_other_writable")
        if not 0 <= before.st_size <= maximum: reasons.append("extent_outside_bound")
        if reasons:
            raise FileRefusal("file custody or extent differs",
                {"path": str(path), "mode": before.st_mode, "nlink": before.st_nlink,
                 "uid": before.st_uid, "gid": before.st_gid, "bytes": before.st_size,
                 "maximum": maximum, "failed_conditions": reasons,
                 "identity_accepted": False, "file_body_read": False, "accepted_sha256": None})
        chunks, length = [], 0
        while True:
            part = os.read(fd, min(65536, maximum + 1 - length))
            if not part:
                break
            chunks.append(part); length += len(part)
            require(length <= maximum, "bounded file read exceeded")
        raw = b"".join(chunks)
        after = os.fstat(fd)
        require(signature(before) == signature(after) == signature(path.stat(follow_symlinks=False))
                and length == after.st_size and (expected is None or pin(raw) == expected),
                "same-FD identity or complete bytes changed")
        return raw, {"dev": after.st_dev, "ino": after.st_ino, "mode": after.st_mode,
                     "uid": after.st_uid, "gid": after.st_gid, "nlink": after.st_nlink,
                     "bytes": after.st_size, "mtime_ns": after.st_mtime_ns, "ctime_ns": after.st_ctime_ns}
    finally:
        os.close(fd)

def write_new(path, raw, maximum=4194304):
    require(type(raw) is bytes and len(raw) <= maximum, "evidence extent exceeds its fixed bound")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        offset = 0
        while offset < len(raw):
            count = os.write(fd, raw[offset:])
            require(count > 0, "short evidence write")
            offset += count
        os.fsync(fd)
    finally:
        os.close(fd)
    return pin(raw)

def save(path, value):
    return write_new(path, wire(value))

def check_time(deadline):
    if time.monotonic() >= deadline:
        raise Hold("fixed transport observation/publication deadline exceeded")

def finish(path, value, deadline):
    check_time(deadline)
    result = save(path, value)
    check_time(deadline)
    print(json.dumps({"schema": RESULT_SCHEMA, "status": value["status"],
                      "result": result, "all_input_equivalence_proved": False}, sort_keys=True), flush=True)
    check_time(deadline)
    return result

def private_directory(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "canonical private directory required")
    info = path.stat(follow_symlinks=False)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700, "private directory custody differs")
    return {"dev": info.st_dev, "ino": info.st_ino, "mode": info.st_mode,
            "uid": info.st_uid, "gid": info.st_gid}

def load_reviewed_python(path, expected, module_name):
    raw, _ = read_regular(path, 1048576, expected)
    spec = importlib.util.spec_from_file_location(module_name, str(path))
    require(spec is not None and spec.loader is not None, "reviewed Python source has no loader")
    module = importlib.util.module_from_spec(spec)
    # Executing these pinned Python definitions is not native image loading.
    # The original method main and the transport owner main are not called here.
    spec.loader.exec_module(module)
    require(read_regular(path, 1048576, expected)[0] == raw, "reviewed Python source changed while loading definitions")
    return module

def accept_owner(report, phase):
    seconds = PHASE_SECONDS.get(phase)
    require(seconds is not None and type(report) is dict
            and report.get("schema") == OWNER_SCHEMA and report.get("phase") == phase
            and report.get("status") == "TRANSPORT_PROCESS_COMPLETED"
            and type(report.get("transport_seconds")) is int and report["transport_seconds"] == seconds
            and type(report.get("cleanup_seconds")) is int and report["cleanup_seconds"] == 3
            and report.get("subreaper_enabled") is True and report.get("transport_started") is True
            and type(report.get("returncode")) is int and report["returncode"] == 0
            and type(report.get("supervisor_returncode")) is int and report["supervisor_returncode"] == 0
            and report.get("exit_observed_before_deadline") is True
            and report.get("timed_out") is False and report.get("interrupted_signals") == []
            and report.get("event_overflow") is False and "owner_error" not in report
            and report.get("client_interrupted") is False and report.get("client_completion_late") is False
            and type(report.get("client_elapsed_ns")) is int
            and 0 <= report["client_elapsed_ns"] < (seconds + 3 + 2) * 1000000000,
            "outer owner did not report timely final success")
    cleanup = report.get("cleanup")
    require(type(cleanup) is dict and cleanup.get("attempted") is True
            and cleanup.get("complete") is True and cleanup.get("observed_echild") is True
            and cleanup.get("leader_reaped") is True and cleanup.get("deadline_exceeded") is False
            and cleanup.get("errors") == [] and cleanup.get("remaining_direct_children") == []
            and type(cleanup.get("elapsed_ns")) is int and 0 <= cleanup["elapsed_ns"] < 3000000000,
            "outer owner has no complete bounded ECHILD cleanup")
    return report

def same_task(expected, actual):
    require(type(expected) is dict and expected == actual
            and set(expected) == {"dev", "ino", "mode", "uid", "gid"}
            and all(type(value) is int for value in expected.values())
            and all(type(value) is int for value in actual.values())
            and stat.S_ISDIR(expected["mode"]) and stat.S_IMODE(expected["mode"]) == 0o700,
            "compile and owned phases are not the same private task inode")

def validate_compile_result(raw, expected, owner, *, failure_present):
    accept_owner(owner, "compile")
    require(failure_present is False, "compile failure record forbids owned execution even if a result exists")
    require(type(raw) is bytes and len(raw) <= 4194304, "complete bounded compile result required")
    value = json.loads(raw)
    require(type(value) is dict and value.get("schema") == COMPILE_SCHEMA
            and value.get("status") == COMPILE_STATUS
            and value.get("product_commit") == SOURCE_COMMIT and value.get("product_tree") == SOURCE_TREE
            and valid_pin(value.get("method")) and valid_pin(value.get("plan")) and valid_pin(value.get("source_map"))
            and value.get("method") == expected["method"] and value.get("plan") == expected["plan"]
            and value.get("source_map") == SOURCE_MAP
            and value.get("source_manifest") == expected["source_manifest"]
            and value.get("target_executed") is False and value.get("owned_qualification") == "PENDING"
            and value.get("all_input_equivalence_proved") is False
            and valid_pin(value.get("build_child")), "compile result identity or scope differs")
    child = value.get("child_result")
    require(type(child) is dict and child.get("schema") == "hepta.audit.compiler-owned-rww-public-build-child.v1"
            and child.get("status") == "COMPILER_OWNED_CODE_LINKED_UNEXECUTED"
            and child.get("product_commit") == SOURCE_COMMIT and child.get("product_tree") == SOURCE_TREE
            and child.get("source_manifest") == expected["source_manifest"]
            and child.get("actual_public_entries") ==
                {"graph": 1, "module_frontend": 1, "module_object": 1, "resource_linker": 1}
            and all(type(value) is int for value in child["actual_public_entries"].values())
            and all(child.get(key) is False for key in
                    ("target_executed", "full_f0_native_execution_pass", "installed_pass", "mcp_pass")),
            "public builder child identity/counts/unexecuted scope differs")
    return value, pin(raw)

def validate_owned_result(raw, expected, owner, *, failure_present):
    accept_owner(owner, "owned")
    require(failure_present is False, "owned failure record forbids success")
    require(type(raw) is bytes and len(raw) <= 4194304, "complete bounded owned result required")
    value = json.loads(raw)
    require(type(value) is dict and value.get("schema") == OWNED_SCHEMA
            and value.get("status") == OWNED_STATUS
            and value.get("product_commit") == SOURCE_COMMIT and value.get("product_tree") == SOURCE_TREE
            and valid_pin(value.get("method")) and valid_pin(value.get("plan")) and valid_pin(value.get("source_map"))
            and value.get("method") == expected["method"] and value.get("plan") == expected["plan"]
            and value.get("source_map") == SOURCE_MAP
            and all(value.get(key) is False for key in
                    ("full_input_replaced_by_small_input", "all_input_equivalence_proved",
                     "three_generation_v2_bootstrap", "installed_pass", "mcp_pass", "absolute_safety")),
            "owned result source or finite qualification scope differs")
    state = value.get("state", {})
    cases = state.get("cases")
    require(type(cases) is list and [row.get("case") for row in cases] == ["small-bytesum", "full-selfhost"]
            and all(row.get("target_outcome") == "FINITE_INPUT_COMPILATION_PASS" for row in cases)
            and type(state.get("native_entry_count")) is int and state["native_entry_count"] == 2
            and state.get("compile_result") == expected["compile_result"]
            and state.get("automatic_retry") is False,
            "both original distinct inputs must have complete successful observations")
    return value, pin(raw)

def read_phase_originals(folder, phase, owner_module, returned, command, environment, owner_pin, method_pin):
    records = {}
    for suffix, maximum in ((".stdout", 16777216), (".stderr", 16777216),
                            (".owner.json", 4194304), (".owner.json.request.json", 262144),
                            (".owner.json.stdout.log", 1048576), (".owner.json.stderr.log", 1048576)):
        raw, _ = read_regular(folder / (phase + suffix), maximum, private=True)
        records[suffix] = {"pin": pin(raw), "raw": raw}
    request_raw = records[".owner.json.request.json"]["raw"]
    receipt_raw = records[".owner.json"]["raw"]
    request, receipt = json.loads(request_raw), json.loads(receipt_raw)
    owner_module.validate_request(request, owner_pin["sha256"], execution=False)
    require(request["command"] == command and request["env"] == environment
            and request["cwd"] == str(folder) and request["parent_pid"] == os.getpid()
            and request["method_sha256"] == method_pin["sha256"],
            "original phase request differs from the reviewed same-process command")
    require(receipt.get("schema") == OWNER_SCHEMA and receipt.get("phase") == phase
            and receipt.get("request_sha256") == pin(request_raw)["sha256"]
            and receipt.get("implementation_sha256") == owner_pin["sha256"]
            and receipt.get("parent_pid") == os.getpid()
            and receipt.get("scope") == "fixed-method outer lifecycle only"
            and receipt.get("original_product_owner_unchanged") == PRODUCT_OWNER["git_blob"]
            and returned.get("receipt_sha256") == pin(receipt_raw)["sha256"]
            and returned.get("supervisor_pid") == receipt.get("supervisor_pid")
            and all(returned.get(key) == value for key, value in receipt.items() if key != "status"),
            "original owner request/receipt/return identity join differs")
    if returned.get("status") == "TRANSPORT_PROCESS_COMPLETED":
        require(receipt.get("status") == "TRANSPORT_PROCESS_COMPLETED", "raw owner receipt was not successful")
    return {suffix: item["pin"] for suffix, item in records.items()}

def read_compile_gate(task, expected, returned):
    raw, _ = read_regular(task / "compile-result.json", 4194304, private=True)
    compilation, complete_pin = validate_compile_result(raw, expected, returned,
        failure_present=os.path.lexists(task / "compile-failure.json"))
    child_raw, _ = read_regular(task / "build-child-result.json", 4194304,
                               compilation["build_child"], private=True)
    require(json.loads(child_raw) == compilation["child_result"], "complete original child result differs")
    return compilation, complete_pin

def failure_status(value):
    if (type(value) is dict and value.get("schema") == "hepta.audit.compiler-owned-rww-public-failure.v1"
            and value.get("status") == "HOLD" and value.get("native_qualification") is False
            and value.get("automatic_retry") is False):
        cases = value.get("completed", {}).get("cases")
        if type(cases) is list and any(type(row) is dict and row.get("target_outcome") == "CAPACITY_HOLD"
                                     for row in cases):
            return "CAPACITY_HOLD"
    return "FAILED_OR_UNCONFIRMED"

def exact_command(phase, args, plan_sha, compile_sha=None):
    require(phase in PHASE_SECONDS and (phase == "owned") == (compile_sha is not None),
            "closed phase command requires its exact predecessor result")
    result = [sys.executable, "-I", "-B", str(args.method), "--phase", phase,
              "--source", str(args.source), "--task", str(args.task_root / "product-task"),
              "--plan", str(args.method_plan), "--plan-sha256", plan_sha,
              "--source-map", str(args.source_map)]
    if phase == "owned":
        require(re.fullmatch("[0-9a-f]{64}", compile_sha or "") is not None, "complete compile result digest required")
        result.extend(["--compile-result-sha256", compile_sha])
    return result

def clean_environment():
    require(set(os.environ) == ENV_KEYS and os.environ["PATH"] == "/usr/bin:/bin"
            and os.environ["LANG"] == os.environ["LC_ALL"] == "C.UTF-8"
            and os.environ["PYTHONDONTWRITEBYTECODE"] == "1",
            "the ordinary qualification requires the fixed six-key token-free environment")
    for key in ("HOME", "TMPDIR"):
        private_directory(Path(os.environ[key]))
    return dict(os.environ)


def require_plan(plan):
    require(type(plan) is dict and plan.get("schema") == PLAN_SCHEMA
            and plan.get("product_commit") == SOURCE_COMMIT and plan.get("product_tree") == SOURCE_TREE
            and plan.get("source_map") == SOURCE_MAP
            and type(plan.get("execution_enabled")) is bool
            and wire(plan.get("transport_limits")) == wire(TRANSPORT_LIMITS)
            and type(plan.get("source_file_count")) is int and plan["source_file_count"] == 3394
            and type(plan.get("source_bytes")) is int and plan["source_bytes"] == 92332666
            and type(plan.get("source_authority_files_including_contract")) is int
            and plan["source_authority_files_including_contract"] == 1196
            and plan.get("entry") == "f0"
            and plan.get("caller_supplied_program") is False
            and plan.get("runtime_claim") == "ordinary-hosted-job-observation-only",
            "closed full-f0/source/ordinary-GHA plan differs")
    require(EXECUTION_ENABLED is True and plan["execution_enabled"] is True,
            "ordinary-GHA qualification is disabled")
    for key in ("method", "transport_owner", "controller"):
        require(valid_pin(plan.get(key)), "exact reviewed source pin is required: " + key)
    return plan


def failure_record(task, phase):
    name = task / (phase + "-failure.json")
    if not os.path.lexists(name):
        return None
    raw, _ = read_regular(name, 4194304, private=True)
    value = json.loads(raw)
    return {"pin": pin(raw), "status": failure_status(value), "recorded_failure": value}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--task-root", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--controller-commit", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True)
    parser.add_argument("--ref", required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode,
            "isolated Python without bytecode is required")
    require(re.fullmatch("[0-9a-f]{40}", args.controller_commit) is not None
            and re.fullmatch("[1-9][0-9]*", args.run_id) is not None
            and args.run_attempt == "1" and args.ref == BRANCH,
            "only the explicit dedicated branch and first recorded run attempt are accepted")
    require(re.fullmatch("[0-9a-f]{64}", args.plan_sha256) is not None,
            "the reviewed complete plan digest is required")
    preflight_deadline = time.monotonic() + TRANSPORT_LIMITS["preflight_seconds"]
    environment = clean_environment()
    controller = Path(__file__).resolve(strict=True)
    folder = controller.parent
    args.method = folder / METHOD_BASENAME
    args.method_plan = args.plan
    args.source_map = folder / MAP_BASENAME
    owner_path = folder / OWNER_BASENAME
    raw, _ = read_regular(args.plan, 262144)
    require(pin(raw)["sha256"] == args.plan_sha256, "plan differs from the workflow literal")
    plan = require_plan(json.loads(raw))
    read_regular(controller, 1048576, plan["controller"])
    method = load_reviewed_python(args.method, plan["method"], "_compiler_owned_gha_method")
    owner = load_reviewed_python(owner_path, plan["transport_owner"], "_compiler_owned_gha_owner")
    method.require_plan(plan, execution=True)
    require(owner.TRANSPORT_ENABLED is True and owner.SCHEMA == OWNER_SCHEMA
            and owner.PHASE_SECONDS == PHASE_SECONDS and owner.CLEANUP_SECONDS == 3
            and owner.METHOD_ENABLED_SHA256 == plan["method"]["sha256"]
            and owner.ORIGINAL_OWNER_BLOB == PRODUCT_OWNER["git_blob"],
            "the independent outer owner and reviewed method are not the same activation")
    require(args.source.is_absolute() and args.source.resolve(strict=True) == args.source,
            "canonical exact product checkout required")
    require(args.task_root.is_absolute() and not os.path.lexists(args.task_root)
            and args.task_root.parent.resolve(strict=True) == args.task_root.parent
            and args.task_root != args.source and args.source not in args.task_root.parents,
            "new private evidence directory outside the product is required")
    private_directory(args.task_root.parent)
    os.umask(0o077)
    args.task_root.mkdir(mode=0o700)
    inputs = args.task_root / "inputs"
    inputs.mkdir(mode=0o700)
    for path, expected in ((controller, plan["controller"]), (args.method, plan["method"]),
                           (owner_path, plan["transport_owner"]), (args.source_map, SOURCE_MAP),
                           (args.plan, pin(raw))):
        original, _ = read_regular(path, 2097152, expected)
        write_new(inputs / (path.name + ".original"), original, 2097152)
    state = {"controller_commit": args.controller_commit, "run_id": args.run_id,
             "run_attempt": 1, "ref": args.ref, "plan": pin(raw),
             "source_commit": SOURCE_COMMIT, "source_tree": SOURCE_TREE,
             "qualification_kind": "fixed-original-f0-compiler-owned-rww",
             "caller_supplied_program": False, "automatic_retry": False, "phases": {}}
    phase, post_deadline = "preflight", preflight_deadline
    source_before = runtime_before = sources = None
    product_task = args.task_root / "product-task"
    try:
        source_before = method.source_binding(args.source, plan, args.source_map)
        current_sources = method.attach_source(args.source)
        sources = current_sources()
        require(len(sources) == 1196
                and all(source_before.get(path, {}).get("sha256") == digest for path, digest in sources.items()),
                "registered authority differs from the fixed complete source map")
        runtime_before = method.runtime_identity(plan)
        state["source_before"] = save(args.task_root / "source-before.json", source_before)
        state["source_authority"] = save(args.task_root / "source-authority.json", sources)
        state["runtime_before"] = save(args.task_root / "runtime-before.json", runtime_before)
        check_time(preflight_deadline)
        expected = {"method": plan["method"], "plan": pin(raw), "source_manifest": sources}
        transport_root = args.task_root / "transport"
        transport_root.mkdir(mode=0o700)
        task_identity = None
        for phase in ("compile", "owned"):
            if phase == "owned":
                same_task(task_identity, private_directory(product_task))
                require(not os.path.lexists(product_task / "compile-failure.json"),
                        "a compile failure can never authorize the target phase")
                require(method.source_binding(args.source, plan, args.source_map) == source_before
                        and current_sources() == sources
                        and method.runtime_identity(plan) == runtime_before,
                        "source or hosted interpreter changed before the owned phase")
                check_time(post_deadline)
            stage = transport_root / phase
            stage.mkdir(mode=0o700)
            command = exact_command(phase, args, pin(raw)["sha256"],
                                    expected.get("compile_result", {}).get("sha256") if phase == "owned" else None)
            owner.validate_command(phase, command)
            post_deadline = None
            try:
                returned = owner.run_transport_owned(phase, command, cwd=stage, env=environment,
                                                     method_sha256=plan["method"]["sha256"])
            finally:
                # This is the fixed post-readback budget, not extra product time.
                post_deadline = time.monotonic() + TRANSPORT_LIMITS["post_readback_seconds"]
            save(stage / "owner-return.json", returned)
            state["phases"][phase] = {"owner": returned}
            state["phases"][phase]["originals"] = read_phase_originals(
                stage, phase, owner, returned, command, environment,
                plan["transport_owner"], plan["method"])
            accept_owner(returned, phase)
            check_time(post_deadline)
            if phase == "compile":
                compilation, complete_pin = read_compile_gate(product_task, expected, returned)
                require(compilation["child_result"]["runtime_identity"] == runtime_before,
                        "public build child used a different hosted interpreter")
                expected["compile_result"] = complete_pin
                task_identity = private_directory(product_task)
                state["compile_gate"] = save(args.task_root / "compile-gate.json", {
                    "compile_result": complete_pin, "method": plan["method"], "plan": pin(raw),
                    "same_task_identity": task_identity,
                    "raw_owner_and_final_zero_exit_checked": True,
                    "compile_failure_absent": True, "target_not_yet_started": True})
            else:
                owned_raw, _ = read_regular(product_task / "owned-result.json", 4194304, private=True)
                _, final_pin = validate_owned_result(owned_raw, expected, returned,
                    failure_present=os.path.lexists(product_task / "owned-failure.json"))
                state["owned_result"] = final_pin
                same_task(task_identity, private_directory(product_task))
            check_time(post_deadline)
        require(method.source_binding(args.source, plan, args.source_map) == source_before
                and current_sources() == sources
                and method.runtime_identity(plan) == runtime_before,
                "source or hosted interpreter changed at final acceptance")
        state["source_after"] = save(args.task_root / "source-after.json", source_before)
        state["runtime_after"] = save(args.task_root / "runtime-after.json", runtime_before)
        for path, expected_pin in ((controller, plan["controller"]), (args.method, plan["method"]),
                                   (owner_path, plan["transport_owner"]), (args.source_map, SOURCE_MAP),
                                   (args.plan, pin(raw))):
            read_regular(path, 2097152, expected_pin)
        result = {"schema": RESULT_SCHEMA, "status": "TWO_FIXED_INPUTS_COMPILED_UNDER_OWNED_RWW",
                  "state": state, "product_commit": SOURCE_COMMIT, "product_tree": SOURCE_TREE,
                  "target_cases": ["small-bytesum", "full-selfhost"], "actual_target_calls": 2,
                  "ordinary_hosted_environment_observed": True,
                  "private_runtime_qualified": False, "installed_pass": False, "mcp_pass": False,
                  "all_input_equivalence_proved": False, "three_generation_v2_bootstrap": False,
                  "absolute_safety": False, "arbitrary_agent_program_entry": False}
        finish(args.task_root / "transport-result.json", result, post_deadline)
        return 0
    except BaseException as exc:
        # Never restart a product phase or renew an already established deadline.
        state["failed_phase"] = phase
        state["error"] = {"type": type(exc).__name__, "message": str(exc)}
        if isinstance(exc, FileRefusal):
            state["file_refusal"] = exc.observation
        if post_deadline is None:
            post_deadline = time.monotonic() + TRANSPORT_LIMITS["post_readback_seconds"]
        try:
            check_time(post_deadline)
            recorded = failure_record(product_task, phase) if phase in PHASE_SECONDS else None
            state["original_method_failure"] = recorded
            status = "CAPACITY_HOLD" if recorded and recorded["status"] == "CAPACITY_HOLD" else "FAILED_OR_UNCONFIRMED"
            finish(args.task_root / "transport-failure.json", {
                "schema": RESULT_SCHEMA, "status": status, "state": state,
                "native_qualification": False, "automatic_retry": False,
                "all_input_equivalence_proved": False}, post_deadline)
        except BaseException as publication_error:
            # Original files remain available to the workflow's unconditional upload.
            print(json.dumps({"schema": RESULT_SCHEMA, "status": "FAILURE_PUBLICATION_INCOMPLETE",
                              "original_error": state["error"],
                              "publication_error": type(publication_error).__name__}, sort_keys=True), flush=True)
        raise


if __name__ == "__main__":
    raise SystemExit(main())
