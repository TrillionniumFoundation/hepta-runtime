# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Managed EVALUATE's finite raw-custody tail; no provider or seed creation.

The reviewed cloud payload restores exact prior artifacts and installs the
already-frozen numerical dependencies before calling this module. It supplies
a root-reviewed PLAN and the original EVALUATE context. This module invokes the
unchanged materializer/owner at most once, with four bounded log files total.
It cannot draw entropy, choose a candidate, change a scientific limit, allocate
a runtime, upload inputs, collect or release.
"""
from pathlib import Path
import contextlib
import hashlib
import json
import os
import resource
import runpy
import signal
import sys
import time
import traceback
import fresh32_output_contract as policy
import fresh32_raw_custody as raw

CONTROL_CAP = 32 * raw.MIB
CONTROL_FILE_CAP = raw.MIB
OWNER_INTERRUPT_SECONDS = 515
OWNER_LATEST_START_SECONDS = 25
PAYLOAD_SOFT_END_SECONDS = 585
CUSTODY_SECONDS = 60


def finite_metadata(path, cap=raw.MIB, pin=None):
    data = raw.metadata(path, cap)
    if pin is not None:
        raw.need(raw.identity(data) == pin, "exact original metadata pin")
    return data, raw.parse(data)


def write_control(root, name, value):
    path = root / name
    data = raw.canonical(value)
    raw.need(len(data) <= CONTROL_FILE_CAP, "bounded full control original")
    rows = [p for p in root.iterdir() if p.is_file()]
    raw.need(len(rows) < 32 and sum(p.stat().st_size for p in rows) + len(data) <= CONTROL_CAP,
             "all32 control originals bounded")
    return raw.create(path, data, CONTROL_FILE_CAP)


def original_main(source, name, args, out, err, log_offsets):
    """Unchanged source at original __file__; no function replacement."""
    out.flush(); err.flush()
    first = {"stdout": out.buffer.tell(), "stderr": err.buffer.tell()}
    prior_argv, prior_path = sys.argv, list(sys.path)
    code = None
    try:
        sys.argv = [name, *args]
        sys.path.insert(0, str(source))
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                runpy.run_path(str(source / name), run_name="__main__")
                code = 0
            except SystemExit as exc:
                code = exc.code if type(exc.code) is int else 0 if exc.code is None else 1
                if code:
                    raise
    finally:
        sys.argv, sys.path[:] = prior_argv, prior_path
        out.flush(); err.flush()
        os.fsync(out.fileno()); os.fsync(err.fileno())
        log_offsets.append({"module": name, "start": first,
            "end": {"stdout": out.buffer.tell(), "stderr": err.buffer.tell()},
            "function_return_code": code, "source_rewritten": False})
    return code


def append_log(path, pin):
    # Same task-owned log is opened without O_CREAT, truncation or replacement.
    data = raw.metadata(path, 32 * raw.MIB)
    raw.need(raw.identity(data) == pin, "exact initial transport log")
    before = path.lstat()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
    try:
        raw.need(raw.stamp(os.fstat(fd)) == raw.stamp(before), "same log descriptor before append")
        stream = os.fdopen(fd, "a", encoding="utf-8", newline="")
    except BaseException:
        os.close(fd)
        raise
    return stream


def source_gate(source):
    seal_raw, seal = finite_metadata(source / "SOURCE_SEAL.json",
        pin={"bytes": 4291, "sha256": policy.SCIENCE_SEAL})
    raw.need(set(p.name for p in source.iterdir()) == set(seal["files"]) | {"SOURCE_SEAL.json"},
             "all31 exact source names before original main")
    for name, pin in seal["files"].items():
        data = raw.metadata(source / name, raw.MIB)
        raw.need(raw.identity(data) == pin, "all31 exact source bytes")
    return raw.identity(seal_raw)


def prior_gates(rows):
    raw.need(isinstance(rows, list) and len(rows) <= 8, "finite original prior roots")
    scopes, total, count = [], 0, 0
    for item in rows:
        raw.need(set(item) == {"root", "prefix", "members"}, "exact prior custody scope")
        root = raw.no_links(item["root"])
        expected = item["members"]
        count += len(expected)
        raw.need(count <= 2048, "all original prior scopes at most2048members")
        raw.need(isinstance(expected, dict) and len(expected) <= 1024,
                 "bounded original prior namespace")
        current, _ = raw.scan([{"root": str(root), "prefix": item["prefix"], "bucket": "inputs"}])
        raw.need(set(current) == {item["prefix"] + "/" + n for n in expected},
                 "whole prior root, not selected good files")
        for name, pin in expected.items():
            raw.name_ok(name)
            data = raw.metadata(root / name, policy.INPUT_BYTES)
            raw.need(raw.identity(data) == pin, "exact prior original bytes at original path")
            total += len(data)
        scopes.append({"root": str(root), "prefix": item["prefix"], "bucket": "inputs"})
    raw.need(total <= policy.INPUT_BYTES, "all restored original prior bytes at most8MiB")
    return scopes


def admission(plan, root, source, context):
    raw.need(plan.get("schema") == "fresh32-evaluate-custody-plan-v1"
             and plan.get("request_id") == policy.REQUEST_ID
             and plan.get("source_seal_sha256") == policy.SCIENCE_SEAL
             and plan.get("protocol_sha256") == policy.SCIENCE_PROTOCOL
             and plan.get("scientific_source_modified") is False
             and plan.get("seed_generation_here") is False,
             "reviewed exact scientific transport scope")
    raw.need(root.name == "fresh_evaluate_resource_v2"
             and context["run_root"] == str(root / "attempt")
             and context["source_directory"] == str(source)
             and context.get("phase") == "EVALUATE"
             and context["execution_context"].get("kind") == "heptacompute-colab"
             and context["execution_context"].get("production_adoption") is False,
             "actual EVALUATE context and owned paths")
    raw.need(set(x.name for x in root.iterdir()) == {"inputs", "control", "logs"},
             "all producer files inside frozen three pre-attempt roots")
    control_pins = plan["initial_control_pins"]
    raw.need(isinstance(control_pins, dict) and len(control_pins) <= 15
             and set(p.name for p in (root / "control").iterdir()) ==
                 set(control_pins) | {"CUSTODY_PLAN.json"},
             "exact at most16 initial control originals")
    for name, pin in control_pins.items():
        raw.need("/" not in raw.name_ok(name)
                 and raw.identity(raw.metadata(root / "control" / name, CONTROL_FILE_CAP)) == pin,
                 "initial control full byte pins")
    raw.need(sum(p.stat().st_size for p in (root / "control").iterdir()) <= 16 * raw.MIB,
             "initial control total at most16MiB")
    raw.need(set(p.name for p in (root / "inputs").iterdir()) ==
             {policy.INPUT_NAME, "extracted"}, "only raw TAR and exact extracted input namespace")
    raw.need(set(p.name for p in (root / "logs").iterdir()) ==
             {"transport.stdout", "transport.stderr"}, "two shared complete transport logs")
    raw.need(set(plan["initial_transport_logs"]) == {"transport.stdout", "transport.stderr"},
             "exact setup-stream prefix identities")
    for name, pin in plan["initial_transport_logs"].items():
        raw.need(raw.identity(raw.metadata(root / "logs" / name, 32 * raw.MIB)) == pin,
                 "all setup stream bytes before append")
    source_gate(source)
    managed_raw, managed = finite_metadata(root / "control/MANAGED_OWNER.original.json")
    ctx = managed["context"]
    raw.need(managed["schema"] == "hepta-colab-private-remote-owner-v1"
             and ctx["task_id"] == policy.REQUEST_ID
             and ctx["account_identity_sha256"] == policy.ACCOUNT_ID
             and ctx["provider_request_id"] == ctx["provision_key"] == policy.PROVIDER_KEY
             and root.parent == Path("/content/hepta_jobs") / ctx["job_id"] / "work",
             "original managed owner and exact work namespace")
    raw.need(managed["files"] == [{"name": policy.INPUT_NAME, **plan["input_pin"]}]
             and 0 < plan["input_pin"]["bytes"] <= policy.INPUT_BYTES,
             "one prebound raw private TAR at most8MiB")
    body = raw.metadata(root / "inputs" / policy.INPUT_NAME, policy.INPUT_BYTES)
    raw.need(raw.identity(body) == plan["input_pin"], "whole mounted private input original")
    input_rows, _ = raw.scan([{"root": str(root / "inputs/extracted"),
                              "prefix": "inputs/extracted", "bucket": "inputs"}])
    raw.need(len(input_rows) <= 1024 and sum(r["bytes"] for r in input_rows.values()) <= policy.INPUT_BYTES,
             "uncompressed exact input expansion at most8MiB and1024members")
    # The cloud input builder separately fixes all member names/SHA and restores
    # the historical absolute paths. This engine does not alter those originals.
    expected = plan["extracted_members"]
    raw.need(set(input_rows) == {"inputs/extracted/" + n for n in expected},
             "full exact input namespace")
    for name, pin in expected.items():
        raw.need(raw.identity(raw.metadata(root / "inputs/extracted" / name, policy.INPUT_BYTES)) == pin,
                 "all extracted input original bytes")
    py = context["python"]
    raw.need(list(sys.version_info[:3]) == [3, 13, 18]
             and Path(sys.executable).resolve() == Path(py["path"]).resolve(),
             "frozen current Colab Python")
    raw.need(raw.identity(raw.metadata(py["path"], 32 * raw.MIB)) ==
             {k: py[k] for k in ("bytes", "sha256")}, "frozen Python image bytes")
    def enough(x, minimum):
        return x == resource.RLIM_INFINITY or x >= minimum
    limits = {n: list(resource.getrlimit(getattr(resource, "RLIMIT_" + n)))
              for n in ("AS", "CPU", "FSIZE")}
    raw.need(enough(limits["AS"][1], 2 * 1024**3)
             and enough(limits["CPU"][1], 500)
             and limits["FSIZE"] == [32 * raw.MIB, 32 * raw.MIB],
             "inherit original2GiB/500hardCPU and unchanged32MiB FSIZE")
    raw.need(0 in os.sched_getaffinity(0) and context["CPU"] == 0,
             "original CPU0 available")
    fs = os.statvfs(root)
    raw.need(fs.f_bavail * fs.f_frsize >= 4 * 1024**3,
             "4GiB observed free space for all originals plus raw volumes")
    return ctx, {"limits": limits, "affinity": sorted(os.sched_getaffinity(0)),
        "free_bytes_observed": fs.f_bavail * fs.f_frsize,
        "free_space_is_reservation": False, "NumPy_imported_here": False,
        "numerical_contract_checked_by_original_EVALUATE_before_and_after_generator": True}


def finish(root, output, plan, managed_context, workflow, prior_scopes, check):
    control = root / "control"
    request_path = control / "PHASE_REQUEST.json"
    owner_path = root / "attempt/OWNER_RESULT.json"
    request_raw = raw.metadata(request_path, 2 * raw.MIB) if request_path.exists() else None
    owner_raw = raw.metadata(owner_path, raw.MIB) if owner_path.exists() else None
    if owner_raw is None:
        raw.need(workflow["owner_call_attempted"] is False,
                 "called owner without retained final authority remains UNKNOWN")
        state = "NOT_DISPATCHED"
    else:
        owner = raw.parse(owner_raw)
        if owner.get("child_started") is False:
            raw.need(owner.get("exit_code") is None and owner.get("reaped") is False,
                     "original owner explicit no-child result")
            state = "NOT_DISPATCHED"
        else:
            raw.need(owner.get("child_started") is True and owner.get("reaped") is True
                     and type(owner.get("exit_code")) is int, "original child fully reaped")
            state = "REAPED_SUCCEEDED" if (owner.get("status") == "CHILD_SUCCEEDED"
                and owner["exit_code"] == 0 and owner.get("error") is None) else "REAPED_FAILED"
    workflow_raw = raw.canonical(workflow)
    raw.create(control / "WORKFLOW_RESULT.json", workflow_raw, CONTROL_FILE_CAP)
    binding = {"request_id": policy.REQUEST_ID, "phase": "EVALUATE",
        "source_seal_sha256": policy.SCIENCE_SEAL, "protocol_sha256": policy.SCIENCE_PROTOCOL,
        "managed_context": managed_context, "original_owner_state": state,
        "original_request": None if request_raw is None else raw.identity(request_raw),
        "original_owner_result": None if owner_raw is None else raw.identity(owner_raw),
        "workflow_result": raw.identity(workflow_raw),
        "new_seed_retry_allowed": False, "production_adoption": False}
    scopes = [{"root": str(root / "inputs"), "prefix": "inputs", "bucket": "inputs"},
        {"root": str(control), "prefix": "control", "bucket": "control"},
        {"root": str(root / "logs"), "prefix": "logs", "bucket": "logs"}, *prior_scopes]
    if (root / "attempt").exists():
        scopes.append({"root": str(root / "attempt"), "prefix": "attempt", "bucket": "owner"})
    manifest, mpin = raw.pack(scopes, output, binding, check=check)
    receipt = {"schema": "fresh32-evaluate-raw-custody-complete-v1", "manifest": mpin,
        "tar": {k: manifest["tar"][k] for k in ("bytes", "sha256")},
        "binding": binding, "original_member_count": manifest["member_count"],
        "all64_static_artifacts_declared": True, "custody_complete": True,
        "scientific_success": state == "REAPED_SUCCEEDED",
        "science_failure_originals_preserved": True, "reseed_allowed": False}
    raw.create(output / policy.RECEIPT, raw.canonical(receipt), raw.RECEIPT_CAP)
    return receipt


def run(plan_path, plan_pin, payload_started_monotonic):
    # The frozen managed payload captures this before dependency/bootstrap work.
    # It is execution metadata, not supplied by an account/HTTP or model output.
    started = time.monotonic()
    raw.need(type(payload_started_monotonic) in (int, float)
             and 0 <= started - payload_started_monotonic <= OWNER_LATEST_START_SECONDS,
             "entire managed payload setup leaves bounded original science and custody")
    plan_path = raw.no_links(plan_path)
    plan_raw, plan = finite_metadata(plan_path, pin=plan_pin)
    root = raw.no_links(Path(plan_path).parent.parent)
    control = root / "control"; logs = root / "logs"
    output = root.parent
    source = root / "inputs/extracted/source"
    context_raw, context = finite_metadata(control / "EVALUATE_CONTEXT.json", pin=plan["context_pin"])
    raw.need(plan_path == control / "CUSTODY_PLAN.json", "one fixed custody plan path")
    workflow = {"schema": "fresh32-evaluate-workflow-terminal-v1",
        "request_id": policy.REQUEST_ID, "source_seal_sha256": policy.SCIENCE_SEAL,
        "protocol_sha256": policy.SCIENCE_PROTOCOL, "new_attempt_allowed": False,
        "materializer_calls_attempted": 0, "owner_call_attempted": False,
        "owner_call_returned": False, "owner_returncode": None, "failure": None}
    raw.need(isinstance(plan.get("prior_roots"), list) and len(plan["prior_roots"]) <= 8,
             "finite prebound prior root scopes")
    prior_scopes = [{"root": r["root"], "prefix": r["prefix"], "bucket": "inputs"}
                    for r in plan["prior_roots"]]
    owner_original, managed_original = finite_metadata(control / "MANAGED_OWNER.original.json")
    managed_context = managed_original["context"]
    raw.need(managed_original["schema"] == "hepta-colab-private-remote-owner-v1"
             and managed_context["task_id"] == policy.REQUEST_ID
             and managed_context["account_identity_sha256"] == policy.ACCOUNT_ID
             and managed_context["provider_request_id"] == managed_context["provision_key"] == policy.PROVIDER_KEY
             and root.parent == Path("/content/hepta_jobs") / managed_context["job_id"] / "work",
             "exact original managed owner before any new phase")

    offsets = []
    # No original owner module is invoked before all checked bindings/admission.
    def alarm(*_):
        raise TimeoutError("managed original-owner interrupt deadline")
    signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL,
        max(0.001, payload_started_monotonic + OWNER_INTERRUPT_SECONDS - time.monotonic()))
    try:
        checked_context, observed = admission(plan, root, source, context)
        raw.need(checked_context == managed_context, "same original managed context")
        raw.need(prior_gates(plan["prior_roots"]) == prior_scopes, "exact restored prior scope list")
        write_control(control, "RESOURCE_ADMISSION.json", observed)
        with append_log(logs / "transport.stdout", plan["initial_transport_logs"]["transport.stdout"]) as out, \
             append_log(logs / "transport.stderr", plan["initial_transport_logs"]["transport.stderr"]) as err:
            workflow["materializer_calls_attempted"] = 1
            original_main(source, "materialize_request.py",
                ["--context", str(control / "EVALUATE_CONTEXT.json"),
                 "--output", str(control / "PHASE_REQUEST.json")], out, err, offsets)
            request_raw = raw.metadata(control / "PHASE_REQUEST.json", 2 * raw.MIB)
            request_pin = raw.identity(request_raw)
            raw.need(time.monotonic() - payload_started_monotonic <= OWNER_LATEST_START_SECONDS,
                     "whole payload setup leaves original480s science inside managed600s")
            write_control(control, "OWNER_CALL_INTENT.json", {"request": request_pin,
                "original_owner": "owner.py", "maximum_invocations": 1, "retry": False,
                "owner_is_current_process_function": True})
            workflow["owner_call_attempted"] = True
            try:
                workflow["owner_returncode"] = original_main(source, "owner.py",
                    ["--request", str(control / "PHASE_REQUEST.json"),
                     "--sha256", request_pin["sha256"], "--bytes", str(request_pin["bytes"])],
                    out, err, offsets)
            except SystemExit as exc:
                workflow["owner_returncode"] = exc.code if type(exc.code) is int else 1
                raise
            finally:
                workflow["owner_call_returned"] = True
    except BaseException as exc:
        # No arbitrary output/model value is added to the exception summary.
        workflow["failure"] = {"type": type(exc).__name__, "message": str(exc),
                               "traceback": traceback.format_exc(limit=20)}
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    write_control(control, "TRANSPORT_LOG_OFFSETS.json", {"segments": offsets,
        "initial_setup_prefixes": plan["initial_transport_logs"],
        "all_original_stream_bytes_preserved": True, "logs_truncated": False})
    raw.need(managed_context is not None, "pre-context failure cannot claim a bound complete archive")
    workflow["elapsed_before_custody_seconds"] = time.monotonic() - started
    workflow["payload_elapsed_before_custody_seconds"] = time.monotonic() - payload_started_monotonic
    end = min(time.monotonic() + CUSTODY_SECONDS,
              payload_started_monotonic + PAYLOAD_SOFT_END_SECONDS)
    def check():
        raw.need(time.monotonic() <= end, "bounded raw custody finalization")
    receipt = finish(root, output, plan, managed_context, workflow, prior_scopes, check)
    print(json.dumps({"schema": "fresh32-custody-terminal-summary-v1",
        "request_id": policy.REQUEST_ID, "scientific_success": receipt["scientific_success"],
        "custody_complete": True, "manifest": receipt["manifest"]}), flush=True)
    if not receipt["scientific_success"]:
        raise SystemExit(1)
