# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One official transport and new public F32 cold control; no build or old qualification."""
import importlib.util
import json
import os
from pathlib import Path
import platform
import resource
import shutil
import signal
import stat
import sys
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
sys.path.insert(0, str(HERE.parent))
import control_support as C
import artifact_admission


def check_sources(plan):
    for name, pin in plan["source_files"].items():
        relative = Path(name)
        C.require(not relative.is_absolute() and ".." not in relative.parts, "fixed source member")
        C.read(REPO / relative, pin, cap=131072)


def environment(output, plan):
    p = plan["execution"]
    C.require(os.environ.get("GITHUB_ACTIONS") == "true"
              and os.environ.get("GITHUB_REPOSITORY") == p["repository"]
              and os.environ.get("GITHUB_RUN_ATTEMPT") == "1"
              and os.environ.get("GITHUB_RUN_NUMBER") == "1"
              and os.environ.get("GITHUB_REF") == "refs/heads/" + p["branch"]
              and os.environ.get("GITHUB_EVENT_NAME") == "push", "only the new first official execution")
    C.require(os.environ.get("RUNNER_OS") == "Linux" and os.environ.get("RUNNER_ARCH") == "X64"
              and os.environ.get("ImageOS") == "ubuntu24", "explicit ubuntu24 x86_64 profile")
    C.require(platform.python_implementation() == "CPython" and sys.version_info[:2] == (3, 12)
              and sys.dont_write_bytecode, "new CPython3.12 -B control environment")
    for name in ("fork", "wait4", "waitid", "P_ALL", "P_PIDFD", "WNOWAIT", "pidfd_open", "sched_setaffinity"):
        C.require(hasattr(os, name), "required Linux owner interface: " + name)
    C.require(hasattr(signal, "pidfd_send_signal")
              and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL, "pidfd/default SIGCHLD")
    try:
        os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        pass
    else:
        raise ValueError("new driver must begin with ECHILD")
    hard = resource.getrlimit(resource.RLIMIT_CPU)[1]
    C.require(hard == resource.RLIM_INFINITY or hard >= 485, "unchanged inherited owner CPU hard ceiling")
    C.require(shutil.disk_usage(output).free >= plan["limits"]["minimum_free_bytes"], "actual output filesystem floor")
    resource.setrlimit(resource.RLIMIT_CPU, (60, 485))
    resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (128 << 20, 128 << 20))
    affinity = sorted(os.sched_getaffinity(0))
    C.require(affinity, "nonempty actual affinity")
    os.sched_setaffinity(0, {affinity[0]})
    python = C.read(Path(sys.executable).resolve(strict=True), cap=64 << 20)
    return dict(schema="hepta-public-cold-official-environment-v1",
        python_version=sys.version, python_elf=dict(bytes=len(python), sha256=C.digest(python)),
        kernel={k: getattr(platform.uname(), k) for k in ("system", "release", "version", "machine")},
        image_os=os.environ["ImageOS"],
        image_version=os.environ.get("ImageVersion"), cpu=affinity[0],
        original_affinity=affinity, allowed_affinity=sorted(os.sched_getaffinity(0)),
        available_bytes=shutil.disk_usage(output).free, output_device=output.stat().st_dev,
        original_numeric_capsule_claimed=False, complete_profile_scope="Public small F32 lifecycle only")


def publish_known_prefix(output, bundle, report):
    """Only statically named reaped-parent receipts or an owner-certified no-writer tree."""
    external = output / "external_completed_http_once_v1"
    actual = output / "actual_completed_http_once_v1"
    owner, process = None, None
    for source, name in ((external / "EXTERNAL_WAIT.json", "EXTERNAL_WAIT.original.json"),
                         (actual / "OWNER_FINAL.json", "OWNER_FINAL.original.json")):
        if source.exists():
            body = C.read(source, cap=65536)
            C.put(bundle / name, body)
            if name.startswith("OWNER"):
                owner = json.loads(body)
    if owner is not None:
        process = owner.get("worker_process")
    known = bool(isinstance(process, dict) and process.get("child_reaped") is True
                 and process.get("process_group_terminated") is True and process.get("cleanup_certain") is True)
    report["inner_cleanup_certain"] = known
    if not known:
        report["unknown_writer_tree_traversed"] = False
        return owner
    credentials = actual / "control/credentials"
    tokens = []
    if credentials.exists():
        for path in credentials.iterdir():
            C.require(path.name in ("A.token", "B.token"), "bounded credential exclusion")
            raw = C.read(path, cap=64)
            C.require(len(raw) == 64 and all(v in b"0123456789abcdef" for v in raw), "credential exact shape")
            tokens.append(raw)
    selected = {}
    # A complete owner's archive has already scanned all raw payloads for token values.
    if owner.get("archive") is not None:
        pin = owner["archive"]["archive"]
        raw = C.read(actual / "CONTROL_RESULTS.zip", pin, cap=32 << 20)
        selected["CONTROL_RESULTS.zip"] = raw
        for name in ("ARCHIVE_SUMMARY.json", "CREDENTIAL_DISPOSITION.json", "PREPACK.json"):
            selected[name] = C.read(actual / name, cap=1 << 20)
    else:
        # Packaging itself may have failed after certified cleanup. Preserve that
        # bounded raw prefix without republishing credentials or changing evidence.
        total = 0
        for path in sorted(actual.rglob("*")):
            row = path.lstat()
            if stat.S_ISDIR(row.st_mode):
                continue
            C.require(stat.S_ISREG(row.st_mode) and row.st_nlink == 1 and row.st_uid == os.geteuid(),
                      "regular owned known-cleanup prefix")
            relative = path.relative_to(actual).as_posix()
            if relative in ("control/credentials/A.token", "control/credentials/B.token"):
                continue
            body = C.read(path, cap=32 << 20 if relative == "CONTROL_RESULTS.zip" else 4 << 20)
            total += len(body)
            C.require(len(selected) < 512 and total <= 32 << 20, "fixed failure-prefix cap")
            selected["failure_prefix/" + relative] = body
        report["packaging_failed_prefix_retained"] = True
    for name, raw in selected.items():
        C.require(all(token not in raw for token in tokens), "credential value in prefix: do not publish")
        target = bundle / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        C.put(target, raw)
    for name in ("STDOUT.log", "STDERR.log", "CLAIM_BEFORE_FORK.json"):
        path = external / name
        if path.exists():
            raw = C.read(path, cap=4 << 20)
            C.require(all(token not in raw for token in tokens), "credential value in outer log")
            C.put(bundle / ("EXTERNAL_" + name), raw)
    return owner


def main():
    C.require(len(sys.argv) == 1 and sys.dont_write_bytecode, "fixed no-argument -B official entry")
    plan_raw = C.read(HERE / "PLAN.json", cap=65536)
    plan = json.loads(plan_raw)
    C.require(plan["status"] == "SEALED_FOR_ONE_OFFICIAL_PUBLIC_COLD_CONTROL",
              "DRAFT does not authorize transport or control")
    check_sources(plan)
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    C.require(run_id.isascii() and run_id.isdigit() and 0 < len(run_id) <= 20, "official run id")
    temporary = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    output = temporary / ("hepta-public-cold-actions-" + run_id + "-attempt1")
    output.mkdir(mode=0o700, exist_ok=False)
    bundle = output / "bundle"
    bundle.mkdir(mode=0o700)
    started, started_cpu = time.monotonic(), time.process_time()
    report = dict(schema="hepta-public-completed-cold-official-v1", complete=False,
        execution_id=plan["execution"]["execution_id"], official_run_id=int(run_id),
        official_source_commit=os.environ.get("GITHUB_SHA"), official_run_attempt=1,
        primary_planned_control_executions=0, new_public_control_attempts=0,
        root_rebuilds=0, original_qualification_runs=0, original_model_calls=0,
        stage="environment", error=None, external_reaped=False, external_waited_cpu_seconds=None,
        interrupted_publication_qualified=False, fixed_b_cold_recovery_qualified=False,
        live_rollback_qualified=False, new_model_quality=False, production_adoption=False)
    C.put(bundle / "PLAN.original.json", plan_raw)
    exit_code = 1
    try:
        capsule = environment(output, plan)
        C.save(bundle / "ENVIRONMENT.json", capsule)
        report["stage"] = "original_official_artifact_admission"
        token = os.environ.pop("GITHUB_TOKEN", "")
        C.require(token, "workflow read-only artifact credential required")
        try:
            binary = artifact_admission.admit(REPO, plan, output, token)
        finally:
            token = None
            os.environ.pop("GITHUB_TOKEN", None)
        report["stage"] = "stage_exact_source_and_new_request"
        source = output / "source"
        source.mkdir(mode=0o700)
        proto_raw = C.read(HERE / "CONTROL_PROTOCOL.json", plan["control_protocol"], cap=65536)
        proto = json.loads(proto_raw)
        C.require(proto["status"] == "SEALED_FOR_ONE_PUBLIC_COMPLETED_COLD_RECONCILE",
                  "control protocol remains DRAFT")
        for name, pin in proto["source_files"].items():
            raw = C.read(HERE.parent / name, pin, cap=131072)
            compile(raw, name, "exec")
            target = source / name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            C.put(target, raw)
        C.put(source / "PROTOCOL.json", proto_raw)
        request = dict(schema="hepta-public-completed-http-cold-request-v1",
            source_root=str(source), runtime=str(binary),
            output=str(output / "actual_completed_http_once_v1"),
            protocol_sha256=C.digest(proto_raw))
        request_path = output / "REQUEST.json"
        request_pin = C.save(request_path, request)
        C.put(bundle / "REQUEST.original.json", C.read(request_path, cap=65536))
        C.put(bundle / "CONTROL_PROTOCOL.original.json", proto_raw)
        C.save(bundle / "SOURCE_READBACK.json", dict(source_files=plan["source_files"],
            staged_sources=proto["source_files"], request=request_pin,
            protocol=plan["control_protocol"], original_math_unchanged=True))
        argv = [sys.executable, "-B", str(source / "external_wait.py"), str(request_path),
                request_pin["sha256"], C.digest(proto_raw), str(output / "external_completed_http_once_v1")]
        report["stage"] = "before_unique_external_fork"
        C.save(bundle / "CONTROL_INTENT.json", dict(argv=argv, request=request_pin,
            execution_id=report["execution_id"], no_retry=True, primary_executions=0))
        report["new_public_control_attempts"] = 1
        pid = os.fork()
        if pid == 0:
            try:
                os.execve(sys.executable, argv, {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "PYTHONDONTWRITEBYTECODE": "1"})
            except BaseException:
                os._exit(125)
        report["external_pid"] = pid
        got, status, usage = os.wait4(pid, 0)
        C.require(got == pid, "exact external observer reaped")
        report.update(external_reaped=True, external_exit_code=os.waitstatus_to_exitcode(status),
            external_waited_cpu_seconds=usage.ru_utime + usage.ru_stime,
            stage="publish_known_complete_or_failed_prefix")
        owner = publish_known_prefix(output, bundle, report)
        check_sources(plan)
        C.read(binary, plan["original_build"]["elf"], cap=32 << 20)
        C.require(report["external_exit_code"] == 0 and owner is not None
                  and owner.get("status") == "COMPLETE" and report["inner_cleanup_certain"],
                  "new control failed or unknown; original prefix retained, no retry")
        external = json.loads(C.read(output / "external_completed_http_once_v1/EXTERNAL_WAIT.json", cap=65536))
        C.require(external["reaped"] is True and external["exit_code"] == 0, "actual external waiter terminal")
        C.require(owner["request_sha256"] == request_pin["sha256"]
                  and owner["protocol_sha256"] == C.digest(proto_raw), "same new owned invocation")
        report.update(complete=True, stage="control_complete_pending_official_terminal_and_independent_readback")
        exit_code = 0
    except BaseException as error:
        report["error"] = dict(type=type(error).__name__, message_sha256=C.digest(str(error).encode()))
    finally:
        os.environ.pop("GITHUB_TOKEN", None)
        # Raw official API responses can identify real GitHub actors. Keep their
        # original bytes in private job staging; publish only an explicitly
        # separate hash/validation projection, never call that projection raw.
        transport = output / "transport"
        transport_pins = {}
        if transport.exists():
            for path in sorted(transport.iterdir()):
                raw = C.read(path, cap=2 << 20)
                transport_pins[path.name] = dict(bytes=len(raw), sha256=C.digest(raw))
        C.save(bundle / "TRANSPORT_PUBLIC_RECEIPT.json", dict(
            schema="hepta-public-cold-transport-projection-v1",
            original_raw_response_pins=transport_pins, original_build=plan["original_build"],
            complete_artifact_admission=report["stage"] not in
                ("environment", "original_official_artifact_admission"),
            api_raw_contents_uploaded=False, original_build_files_uploaded=False,
            raw_api_retention="Private ephemeral job staging only; not claimed durably archived here.",
            projection_is_not_raw=True, real_operator_identity_included=False))
        report.update(controller_self_cpu_seconds=time.process_time() - started_cpu,
            wall_before_final_receipt=time.monotonic() - started,
            cost_scope="Controller self and its waited external process are disjoint. External, owner, worker and HTTP server costs are nested and are not added again.",
            final_write_upload_official_cleanup_tail="UNKNOWN",
            independent_readback=False, official_job_terminal_not_self_authenticated=True)
        C.save(bundle / "RESULT.json", report)
        pins = {str(path.relative_to(bundle)): dict(bytes=path.stat().st_size,
                sha256=C.digest(C.read(path, cap=32 << 20)))
                for path in sorted(bundle.rglob("*")) if path.is_file()}
        C.save(bundle / "ARTIFACT_MEMBERS.json", dict(schema="hepta-public-cold-official-members-v1",
            members=pins, contains_original_checkpoint=False, includes_token_values=False,
            old_build_zip_reuploaded=False, original_build_identity=plan["original_build"]["archive"]))
        print(json.dumps(report, sort_keys=True), flush=True)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
