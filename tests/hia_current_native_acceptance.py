#!/usr/bin/env python3
"""Consume the current native distribution, installed Worker and MCP owner.

This profile uses the committed seven-root/derived-frontend product contract.
It does not reinterpret the historical source-F/distribution-D relationship.
The original public default/false build gate executes before any installation
is consumed. The native HIA endpoint has its own catalog and fourteen routes;
the general Runtime catalog and historical protocol oracle remain separate.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import signal
import struct
import subprocess
import sys
import tempfile
import time
import traceback
import types


NATIVE_STAGES = (("bootstrap", 360), ("cold", 360), ("post-bootstrap", 360),
                 ("ordinary-release", 1830), ("install", 360), ("verify", 360),
                 ("installed-rebuild", 1830), ("wheel", 3600))
AUDIT_TOOLS = {"request_history", "request_archive", "usage_stats"}
HOST = "public_native"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read_json(raw):
    def fields(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "duplicate JSON field: " + key)
            value[key] = item
        return value
    def constant(value):
        raise ValueError("nonfinite JSON value: " + value)
    return json.loads(raw, object_pairs_hook=fields, parse_constant=constant)


def pin(raw):
    return {"bytes": len(raw), "sha256": digest(raw)}


def content(row):
    require(type(row) is dict and type(row.get("bytes")) is int and row["bytes"] >= 0
            and type(row.get("sha256")) is str
            and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]), "invalid complete byte identity")
    return {name: row[name] for name in ("bytes", "sha256")}


def isolated_module_command(source, module, cache, arguments):
    """Run the unchanged selected entry with a private, empty import cache."""
    require(re.fullmatch(r"tools\.[a-z_]+", module) is not None,
            "qualification module must be from the admitted tools namespace")
    code = """import importlib.machinery, importlib.util, runpy, sys
from pathlib import Path
root, module, cache = sys.argv[1:4]
sys.pycache_prefix = cache
sys.path.insert(0, root)
spec = importlib.machinery.PathFinder.find_spec('tools', [root])
assert spec is not None
assert list(spec.submodule_search_locations or []) == [str(Path(root) / 'tools')]
sys.modules['tools'] = importlib.util.module_from_spec(spec)
if spec.loader is not None:
    spec.loader.exec_module(sys.modules['tools'])
sys.argv = [module, *sys.argv[4:]]
runpy.run_module(module, run_name='__main__', alter_sys=True)
"""
    return [sys.executable, "-I", "-B", "-c", code, str(source), module,
            str(cache), *map(str, arguments)]


def job_query(record, config, installation, target):
    """Admit only original native jobs in this fresh same-host campaign."""
    require(type(record) is dict and type(record.get("id")) is str
            and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", record["id"]), "invalid durable native job identity")
    identifier = record["id"]
    remote = Path(config["hosts"][HOST]["remote_state_dir"]) / "jobs" / identifier
    require(record.get("host") == HOST and record.get("ssh_target") == target
            and record.get("execution_mode") == "operator" and record.get("system_jobctl") is False
            and record.get("executable") == str(installation / "hia-agent-worker")
            and record.get("cwd") == str(installation)
            and record.get("remote_job_dir") == str(remote)
            and record.get("unit") == "hepta-runtime-job-" + identifier
            and type(record.get("idempotency_key")) is str
            and re.fullmatch(r"hia-agent-[0-9a-f]{64}", record["idempotency_key"])
            and type(record.get("request_digest")) is str
            and re.fullmatch(r"[0-9a-f]{64}", record["request_digest"]),
            "durable native job is outside this campaign's exact authority")
    return {"job_dir": str(remote), "job_id": identifier, "unit": record["unit"],
            "request_digest": record["request_digest"]}


def observation_frame(query):
    parts = [query[name].encode() for name in ("job_dir", "job_id", "unit", "request_digest")]
    return struct.pack("<8s9Q", b"HIAJOBQ1", 1, 0, 0, 16384, *map(len, parts), 63) + b"".join(parts)


def project_native_terminal_observation(observed, query, request_raw, terminal_raw,
                                        witness_raw, streams, public):
    """Independently verify one deferred native terminal; never relaunch it.

    The installed observation image emits a hash witness for its caller to
    check. This is an acceptance-reader projection, not a claim that the raw
    native response already contained the public confirmed status.
    """
    require(type(query) is dict
            and set(query) == {"job_dir", "job_id", "unit", "request_digest"}
            and all(type(value) is str for value in query.values())
            and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", query["job_id"])
            and query["unit"] == "hepta-runtime-job-" + query["job_id"]
            and re.fullmatch(r"[0-9a-f]{64}", query["request_digest"])
            and Path(query["job_dir"]).is_absolute(), "invalid original native observation query")
    require(type(observed) is dict and set(observed) == {"_hia_terminal", "job_id"}
            and observed["job_id"] == query["job_id"], "native terminal envelope has another identity or fields")
    envelope = observed["_hia_terminal"]
    require(type(envelope) is dict and set(envelope) == {"receipt", "confirmed", "witness"}
            and envelope["confirmed"] is False and type(envelope["receipt"]) is dict,
            "native terminal envelope is not a deferred modern receipt")
    deferred = envelope["witness"]
    require(type(deferred) is dict
            and set(deferred) == {"protocol", "request_nonce", "job", "nonce", "digest", "raw"},
            "native terminal witness fields changed")
    versions = deferred["protocol"]
    require(type(versions) is list and len(versions) == 3
            and all(type(version) is int and version == 1 for version in versions),
            "native terminal witness protocol is missing or unsupported")
    encoded = deferred["raw"]
    require(type(encoded) is str and 0 < len(encoded) <= 2 << 20
            and len(encoded) % 2 == 0 and re.fullmatch(r"[0-9a-f]+", encoded),
            "native terminal witness is not bounded complete lowercase hex")
    raw = bytes.fromhex(encoded)
    require(type(terminal_raw) is bytes and raw == terminal_raw,
            "native terminal witness differs from the actual original terminal bytes")
    terminal = read_json(raw)
    require(type(terminal) is dict, "native terminal receipt must be an object")
    def exact_json(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    require(exact_json(terminal) == exact_json(envelope["receipt"]),
            "native terminal parsed receipt differs from its witnessed raw bytes")
    request, witness = read_json(request_raw), read_json(witness_raw)
    require(type(request) is dict
            and all(type(request.get(key)) is str and request[key] == value
                    for key, value in query.items()),
            "native remote request differs from the original durable binding")
    require(type(witness) is dict
            and set(witness) == {"terminal_publication_protocol", "job_id", "launch_nonce", "exit_sha256"},
            "native terminal disk witness fields changed")
    terminal = public.validate_witness(request, terminal_raw, witness, query["job_id"])
    require(deferred["request_nonce"] == request["launch_nonce"]
            and deferred["job"] == query["job_id"] and deferred["nonce"] == request["launch_nonce"]
            and type(deferred["digest"]) is str and re.fullmatch(r"[0-9a-f]{64}", deferred["digest"])
            and deferred["digest"] == witness["exit_sha256"] == digest(raw),
            "native deferred witness is not bound to the original request and disk witness")
    require(type(streams) is dict and set(streams) == {"stdout", "stderr"}
            and all(type(value) is bytes for value in streams.values()),
            "native terminal must include both complete original output streams")
    public.validate_output_counts(terminal, streams)
    for field, expected in (("log_synced", True), ("log_truncated", False), ("log_errors", None)):
        values = terminal.get(field)
        require(type(values) is dict and set(values) == {"stdout", "stderr"}
                and all(value is expected for value in values.values()),
                "native terminal has incomplete, truncated or unsynced output: " + field)
    require(type(terminal.get("timed_out")) is bool and type(terminal.get("cancelled")) is bool,
            "native terminal timeout or cancellation is not typed")
    # These facts classify the independently read terminal; no native operation
    # is retried and no nonzero exit is converted to success.
    state = ("effect_unknown" if terminal.get("effect_outcome") == "unknown" else
             "timed_out" if terminal["timed_out"] else
             "cancelled" if terminal["cancelled"] else
             "succeeded" if terminal["exit_code"] == 0 else "failed")
    projected = {**terminal, "state": state, "terminal_publication_confirmed": True,
                 "automatic_retry": False}
    public.validate_observation(projected, query["job_id"])
    return projected, {
        "schema": "hepta.runtime.independent-native-terminal-verification.v1",
        "origin": "deferred-native-observation",
        "verification": "source-bound-acceptance-reader",
        "job_id": query["job_id"], "request": pin(request_raw), "terminal": pin(terminal_raw),
        "witness": pin(witness_raw), "streams": {name: pin(raw) for name, raw in streams.items()},
        "exit_code": terminal["exit_code"], "state": state, "automatic_retry": False,
    }


def verify_native_terminal_observation(observed, query, public):
    """Read only this original job's immutable terminal evidence, if deferred."""
    require(type(observed) is dict and observed.get("job_id") == query["job_id"],
            "native job control observed another identity")
    if "_hia_terminal" not in observed:
        return observed, None
    remote = Path(query["job_dir"])
    request_raw = public.ordinary(remote / "request.json", 4 << 20, mode=0o600)
    terminal_raw = public.ordinary(remote / "exit.json", 1 << 20, mode=0o600)
    witness_raw = public.ordinary(remote / "exit.witness.json", 4096, mode=0o600)
    # Same retained-output bounds as the native owner HIAJOB01 frame (+88/+96).
    streams = {name: public.ordinary(remote / (name + ".log"), limit, mode=0o600)
               for name, limit in (("stdout", 64 << 20), ("stderr", 16 << 20))}
    return project_native_terminal_observation(
        observed, query, request_raw, terminal_raw, witness_raw, streams, public)


def wait_native_terminal(query, observe):
    """Keep the original post-cancel bound across each native observation."""
    deadline = time.monotonic() + 30
    while True:
        require(time.monotonic() < deadline, "original job terminal remains unconfirmed")
        time.sleep(0.05)
        require(time.monotonic() < deadline, "original job terminal observation deadline elapsed")
        value = observe(query)
        # The native observer can return after its caller's remaining budget.
        # Its terminal witness remains evidence, but cannot satisfy this gate.
        require(time.monotonic() < deadline, "original job terminal exceeded its observation deadline")
        if value.get("terminal_publication_confirmed") is True:
            return value


def cancellation_frame(query, authority, writer):
    require(all(64 <= len(raw) <= 1048576 and raw[:7] == b"\x7fELF\x02\x01\x01"
                for raw in (authority, writer)), "native cancel requires the complete bound role images")
    parts = [query[name].encode() for name in ("job_dir", "job_id", "unit", "request_digest")]
    return (struct.pack("<8s9Q", b"HIAJCQ02", 1000000000, len(authority), len(writer),
                        0, *map(len, parts), 0) + b"".join(parts)
            + bytes.fromhex(digest(authority)) + bytes.fromhex(digest(writer)) + authority + writer)


# This program is part of the caller's admitted source buffer. Reopening
# __file__ here would reintroduce a source-replacement/bytecode-cache window.
_OWNED_COMMAND_PROGRAM = r'''
import ctypes
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _local_process_identity(pid):
    """Use the same Linux start identity as the repository's lifecycle probes."""
    raw = Path(f"/proc/{pid}/stat").read_bytes()
    fields = raw[raw.rfind(b")") + 2:].split()
    require(len(fields) >= 20, "incomplete owned process identity")
    return {"pid": pid, "parent_pid": int(fields[1]),
            "start_time_ticks": int(fields[19])}


def _owned_command_main(control_fd, receipt_fd, command):
    """A private subreaper owns only this invocation, including setsid orphans.

    The controller closes its cancellation pipe on timeout, interruption or
    death. Only identity-checked direct children of this dedicated subreaper
    can be signalled; newly orphaned descendants are adopted and handled next.
    ECHILD, after reaping the leader, proves that no local subtree remains.
    Remote durable jobs are never enumerated or signalled by this owner.
    """
    os.set_inheritable(control_fd, False)
    os.set_inheritable(receipt_fd, False)
    receipt = os.fdopen(receipt_fd, "w")
    result = {"schema": "hia.local-command-owner.v1",
              "owner": _local_process_identity(os.getpid()),
              "leader": None, "leader_exit_code": None,
              "pidfd_ready": False, "subreaper_enabled": False,
              "cancelled": False, "descendants_after_leader_exit": False,
              "owned_tree_empty": False, "closure_proof": None,
              "signals": [], "reaped_descendants": 0}
    leader = None
    error = None

    def reap():
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return True
            if pid == 0:
                return False
            if leader is not None and leader.returncode is None and pid == leader.pid:
                leader.returncode = os.waitstatus_to_exitcode(status)
                result["leader_exit_code"] = leader.returncode
            else:
                result["reaped_descendants"] += 1

    def signal_children(number, sent):
        # Prefer the kernel's direct-child lists. Some Linux sandboxes omit
        # them; the fallback admits only stat rows with this exact live PPID.
        children = set()
        try:
            for task in Path(f"/proc/{os.getpid()}/task").iterdir():
                children.update(map(int, (task / "children").read_text().split()))
        except FileNotFoundError:
            for entry in Path("/proc").iterdir():
                if not entry.name.isdecimal():
                    continue
                try:
                    identity = _local_process_identity(int(entry.name))
                except (FileNotFoundError, ProcessLookupError):
                    continue
                if identity["parent_pid"] == os.getpid():
                    children.add(identity["pid"])
        for pid in sorted(children):
            before = _local_process_identity(pid)
            require(before["parent_pid"] == os.getpid(), "local child ownership changed")
            key = (pid, before["start_time_ticks"], number)
            if key in sent:
                continue
            # No wait/reap occurs between this identity and pidfd admission:
            # even an exited direct child cannot have its PID recycled here.
            descriptor = os.pidfd_open(pid)
            try:
                require(_local_process_identity(pid) == before,
                        "owned child changed identity before pidfd admission")
                try:
                    signal.pidfd_send_signal(descriptor, number)
                except ProcessLookupError:
                    pass  # The next waitpid, not signal delivery, proves exit.
                sent.add(key)
                result["signals"].append({"identity": before, "signal": number,
                                          "delivery": "pidfd"})
            finally:
                os.close(descriptor)

    try:
        require(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"),
                "local command ownership requires Linux pidfds")
        # API names alone do not prove that the running kernel permits them.
        # Refuse before launching a command if safe cleanup is unavailable.
        probe = os.pidfd_open(os.getpid())
        try:
            signal.pidfd_send_signal(probe, 0)
        finally:
            os.close(probe)
        result["pidfd_ready"] = True
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        result["subreaper_enabled"] = True
        leader = subprocess.Popen(command, start_new_session=True)
        result["leader"] = _local_process_identity(leader.pid)
        # Only the command retains the input pipe. This preserves broken-pipe
        # and binary communicate semantics when it exits before consuming input.
        os.close(0)
        while True:
            empty = reap()
            if result["leader_exit_code"] is not None:
                result["descendants_after_leader_exit"] = not empty
                if empty:
                    result["owned_tree_empty"] = True
                break
            if select.select([control_fd], [], [], 0.02)[0]:
                os.read(control_fd, 1)
                result["cancelled"] = True
                break
    except BaseException as exc:
        error = exc
        result["error"] = {"type": type(exc).__name__, "message": str(exc)}
        if isinstance(exc, OSError):
            result["error"].update(errno=exc.errno, filename=exc.filename)
    finally:
        # Waiting for the leader alone would miss both term-ignoring children
        # and double-fork/setsid descendants. Reap and rescan adopted children
        # until the kernel reports ECHILD, including after every escalation.
        sent = set()
        try:
            for number in (signal.SIGTERM, signal.SIGKILL):
                deadline = time.monotonic() + 10
                while True:
                    if reap():
                        result["owned_tree_empty"] = True
                        break
                    signal_children(number, sent)
                    if time.monotonic() >= deadline:
                        break
                    time.sleep(0.01)
                if result["owned_tree_empty"]:
                    break
            if result["owned_tree_empty"]:
                result["closure_proof"] = "waitpid_echild"
            else:
                result["cleanup_error"] = "local command tree did not close within TERM/KILL budgets"
        except BaseException as exc:
            result["cleanup_error"] = type(exc).__name__ + ": " + str(exc)
        receipt.write(json.dumps(result, sort_keys=True) + "\n")
        receipt.close()
        os.close(control_fd)
    return 0 if result["owned_tree_empty"] and error is None else 1


if __name__ == "__main__":
    raise SystemExit(_owned_command_main(int(sys.argv[1]), int(sys.argv[2]), sys.argv[3:]))
'''


def capture_owned(command, output, label, *, cwd, env, timeout, packet=None):
    """Capture one invocation only after its private local owner has closed."""
    row = {"argv": list(map(str, command)), "timeout_seconds": timeout,
           "automatic_retry": False, "timed_out": False}
    started = time.monotonic_ns()
    out, err = output / (label + ".stdout"), output / (label + ".stderr")
    child = None
    caught = None
    control_read = control_write = None
    receipt = tempfile.TemporaryFile()
    try:
        with out.open("xb") as stdout, err.open("xb") as stderr:
            if packet is not None:
                (output / (label + ".stdin")).write_bytes(packet)
                row["stdin"] = pin(packet)
            control_read, control_write = os.pipe()
            child = subprocess.Popen([sys.executable, "-I", "-B", "-c", _OWNED_COMMAND_PROGRAM,
                str(control_read), str(receipt.fileno()), *row["argv"]],
                cwd=cwd, env=env, pass_fds=(control_read, receipt.fileno()),
                stdin=subprocess.PIPE if packet is not None else subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, start_new_session=True)
            row["owner_pid"] = child.pid
            os.close(control_read)
            control_read = None
            child.communicate(packet, timeout=timeout)
    except BaseException as exc:
        caught = exc
        if isinstance(exc, subprocess.TimeoutExpired):
            exc.cmd = row["argv"]
        row["error"] = {"type": type(exc).__name__, "message": str(exc)}
        row["timed_out"] = isinstance(exc, subprocess.TimeoutExpired)
    finally:
        for descriptor in (control_read, control_write):
            if descriptor is not None:
                os.close(descriptor)
        if child is not None:
            try:
                child.wait(timeout=22)
            except BaseException as exc:
                row["owner_cleanup_error"] = type(exc).__name__ + ": " + str(exc)
            if child.stdin is not None and not child.stdin.closed:
                child.stdin.close()
            row["owner_exit_code"] = child.returncode
            try:
                receipt.seek(0)
                owned = read_json(receipt.read())
                require(owned["schema"] == "hia.local-command-owner.v1"
                        and owned["owner"]["pid"] == child.pid,
                        "local command owner receipt identity differs")
                row["owner"] = owned
                if owned["leader"] is not None:
                    row["pid"] = owned["leader"]["pid"]
                row["exit_code"] = owned["leader_exit_code"]
            except BaseException as exc:
                row["owner_cleanup_error"] = type(exc).__name__ + ": " + str(exc)
        receipt.close()
        row["output_finalized"] = (row.get("owner_exit_code") is not None
            and row.get("owner", {}).get("owned_tree_empty") is True
            and row.get("owner", {}).get("closure_proof") == "waitpid_echild"
            and "owner_cleanup_error" not in row)
        row["elapsed_ns"] = time.monotonic_ns() - started
        for name, path in (("stdout", out), ("stderr", err)):
            if path.exists():
                row[name] = pin(path.read_bytes())
        (output / (label + ".command.json")).write_text(json.dumps(row, sort_keys=True, indent=2) + "\n")
    if caught is not None:
        raise caught
    owned = row.get("owner", {})
    if "error" in owned:
        error = owned["error"]
        if error.get("errno") is not None:
            raise OSError(error["errno"], error["message"], error.get("filename"))
        raise ValueError(error["message"])
    require(row["output_finalized"] and row["owner_exit_code"] == 0,
            label + " local command owner did not confirm complete closure")
    require(not owned.get("descendants_after_leader_exit") and not owned.get("cancelled"),
            label + " left local descendants after its leader exited; original captures are retained")
    require(row["exit_code"] == 0, label + " failed; original captures are retained")
    return row


def validate_default_report(report, source_head):
    require(type(report) is dict
            and report.get("schema") == "hepta.hia.native-default-pep517-install-qualification.v1"
            and report.get("scope") == "ACTUAL_PUBLIC_PEP517_DEFAULT_AND_FALSE_NATIVE_BUILDS"
            and report.get("source_head") == source_head and report.get("passed") is True
            and report.get("public_default_calls") == 2 and report.get("actual_native_builds") == 2
            and report.get("reference_build_called") is False
            and report.get("terminal_source_unchanged") is True,
            "both actual current-source public native builds are required")
    cases = report.get("cases")
    require(type(cases) is list and len(cases) == 2, "public native build cases are incomplete")
    for row, name, explicit in zip(cases, ("omitted", "explicit-false"), (False, True)):
        require(row.get("name") == name and row.get("config_settings_supplied") is explicit
                and row.get("config_settings") == ({"hia.reference-wheel": "false"} if explicit else None)
                and row.get("qualified_first_cold_reused") is explicit,
                "public invocation identity or declared cold reuse differs")
        calls = row.get("actual_native_adapter_calls")
        require(type(calls) is list and len(calls) == 1 and calls[0].get("returned") is True
                and row.get("observed_reference_calls") == [], "public default substituted another builder")
        installed = row.get("artifact_gate", {})
        require(installed.get("passed") is True
                and installed.get("scope") == "COMPLETE_NATIVE_WHEEL_PIP_INSTALL_AND_ORIGINAL_7_CLI"
                and installed.get("all_installed_native_members_identical") is True
                and installed.get("no_hosted_runtime_files") is True
                and installed.get("terminal_inputs_unchanged") is True
                and installed.get("original_cli_cases") == 7
                and type(installed.get("cli")) is list and len(installed["cli"]) == 7
                and all(item.get("equal") is True for item in installed["cli"]),
                "complete native pip installation or original seven CLI cases did not pass")
        require(row.get("ordinary_installation", {}).get("returncode") == 0
                and row["ordinary_installation"].get("stderr", {}).get("bytes") == 0,
                "ordinary native installation did not terminate successfully")
    require(content(cases[0]["actual_cold"]) == content(cases[1]["actual_cold"])
            and content(cases[0]["actual_compiler"]) == content(cases[1]["actual_compiler"]),
            "explicit false did not re-admit the same complete cold inputs")
    return cases


def validate_distribution_receipt(value, source, root):
    require(type(value) is dict and value.get("schema") == "hepta.hia.native-distribution-build.v1"
            and value.get("passed") is True and value.get("scope") == "distribution"
            and value.get("source") == str(source) and value.get("output") == str(root)
            and value.get("cold_fresh") is False
            and value.get("native_distribution_qualified") is True
            and value.get("source_and_inputs_unchanged") is True
            and value.get("installed_rebuild_equal") is True
            and value.get("installed_verify_passed") is True
            and value.get("whole_worker_or_public_qualification_claimed") is False,
            "native owner omitted the matching complete distribution/install/rebuild scope")
    stages = value.get("stages")
    require(type(stages) is list and len(stages) == len(NATIVE_STAGES), "native stage inventory differs")
    for actual, (name, seconds) in zip(stages, NATIVE_STAGES):
        require(actual.get("name") == name and actual.get("wall_limit_seconds") == seconds
                and actual.get("cleanup_wall_limit_seconds") == 3
                and actual.get("executed") is (name != "cold"),
                "native stage identity, original budget or cold reuse changed: " + name)
    return stages


def validate_audit(history, archive, usage):
    rows = []
    identifiers = set()
    hot_rows = []
    for name, pages in (("request_history", history), ("request_archive", archive)):
        cursor = None
        selected = []
        local_ids = set()
        for number, page in enumerate(pages):
            require(type(page) is dict and page.get("automatic_operation_retry") is False
                    and page.get("history_is_live") is True and type(page.get("requests")) is list
                    and len(page["requests"]) <= 32, "invalid bounded native metadata page: " + name)
            if name == "request_archive":
                require(page.get("contains_parameters_or_output") is False
                        and page.get("archive_retention") == "no_automatic_metadata_eviction",
                        "archive lost its metadata-only retention contract")
            else:
                require(page.get("cross_session_resume") is False
                        and page.get("session_scope") == "native_mcp_session_only",
                        "history crossed its native session boundary")
            for row in page["requests"]:
                require(type(row) is dict and set(row) == {
                    "accepted_unix_ms", "elapsed_ms", "request_id", "state", "tool_name"}
                    and type(row["request_id"]) is str and row["request_id"] not in local_ids
                    and row["state"] in {"accepted", "completed", "failed", "unknown"}
                    and type(row["accepted_unix_ms"]) is int and row["accepted_unix_ms"] >= 0
                    and type(row["tool_name"]) is str,
                    "metadata row repeats an identity or exposes non-metadata content")
                local_ids.add(row["request_id"])
                selected.append(row)
            following = page.get("next_after_id")
            require(following is None or (page["requests"] and following == page["requests"][-1]["request_id"]
                    and following != cursor), "native metadata cursor is not advancing")
            require((number == len(pages) - 1) is (following is None), "metadata pagination is incomplete")
            cursor = following
        require(pages, "metadata route did not execute")
        if name == "request_archive":
            rows, identifiers = selected, local_ids
            require(all(page.get("total") == len(rows) for page in pages), "archive total differs from complete pages")
        else:
            hot_rows = selected
    archived = {row["request_id"]: row for row in rows}
    require(all(archived.get(row["request_id"]) == row for row in hot_rows),
            "native hot history differs from the same complete archive read")
    counts = Counter(row["state"] for row in rows)
    require(type(usage) is dict and usage.get("schema") == "hepta-private-usage-v1"
            and usage.get("contains_parameters_or_output") is False
            and usage.get("scope") == "same_verified_credential_or_native_session"
            and usage.get("total_requests") == len(rows)
            and usage.get("tool_counts") == dict(Counter(row["tool_name"] for row in rows))
            and all(type(usage.get(name)) is int and usage[name] == counts[state]
                for name, state in (("active", "accepted"), ("completed", "completed"),
                                    ("failed", "failed"), ("unknown", "unknown")))
            and usage.get("first_accepted_unix_ms") == min((row["accepted_unix_ms"] for row in rows), default=None)
            and usage.get("last_accepted_unix_ms") == max((row["accepted_unix_ms"] for row in rows), default=None),
            "native usage differs from the complete independent archive page read")
    require(rows and identifiers, "native business campaign left no retained dispatch metadata")
    return {"retained_requests": len(rows), "tool_counts": dict(Counter(row["tool_name"] for row in rows))}


def load_runtime(root, name):
    path = root / "tests" / name
    expected = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                       "show", "HEAD:tests/" + name])
    require(path.read_bytes() == expected, "consumer dependency differs from exact Runtime source: " + name)
    spec = importlib.util.spec_from_file_location(name.replace(".py", ""), path)
    module = importlib.util.module_from_spec(spec)
    # -B still reads a timestamp-valid cache. Execute the bytes just admitted
    # against Git, without reopening a pathname that may now name other bytes.
    exec(compile(expected, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--expected-hepta-source", required=True)
    parser.add_argument("--workspace-inputs", type=Path,
        help="Explicit committed baseline/candidate/workload manifest for an additional installed workspace case")
    connection = parser.add_mutually_exclusive_group(required=True)
    connection.add_argument("--ssh-target")
    connection.add_argument("--allow-disposable-sshd", action="store_true")
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "current native acceptance requires Python -I -B with assertions enabled")
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "current native acceptance requires a non-root Linux x86-64 operator")
    if args.allow_disposable_sshd:
        require(os.environ.get("GITHUB_ACTIONS") == "true"
                and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
                "disposable sshd is restricted to the selected GitHub-hosted runner")
    else:
        require(args.ssh_target and not args.ssh_target.startswith("-")
                and not any(ord(ch) < 32 for ch in args.ssh_target), "invalid existing SSH endpoint")
    os.umask(0o077)
    runtime, source, output = (path.resolve() for path in (args.runtime_source, args.hepta, args.output))
    require(not output.is_relative_to(runtime) and not output.is_relative_to(source),
            "acceptance output must not modify either source tree")
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-native-installed-consumer.v2", "status": "HOLD",
              "profile": "committed_seven_roots_and_derived_native_frontend",
              "checks": {}, "transport_sessions": [], "commands": [],
              "required_scope": {"actual_public_default_and_false_builds": True,
                  "native_worker_installation": True, "native_hia_and_metadata_routes": True},
              "claims": {
                  "legacy_F_D_profile_qualified": False, "historical_1146_protocol_qualified": False,
                  "general_runtime_136_handlers_replaced": False, "whole_worker_qualified": False,
                  "production_activated": False}}
    started = time.monotonic_ns()
    common = public = transport = ssh = config = installation = binding = None
    target = None
    native_control_sequence = 0
    workspace_calls = []
    cleanup_errors = []
    journal = (output / "calls.jsonl").open("xb")

    def save():
        report["elapsed_ns"] = time.monotonic_ns() - started
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")

    def unchanged():
        for root, expected in ((runtime, args.expected_runtime_source), (source, args.expected_hepta_source)):
            require(common.source_identity(root, expected) == report["sources"]["runtime" if root == runtime else "hepta"],
                    "selected source identity changed during execution")
        require([common.source_import_inventory(root) for root in (source, runtime)] == report["source_imports"],
                "qualification Python imports changed during execution")

    def run(label, command, timeout, *, env=None):
        unchanged()
        try:
            return capture_owned(command, output, label, cwd=source,
                                 env=environment if env is None else env, timeout=timeout)
        finally:
            retained = output / (label + ".command.json")
            if retained.exists():
                report["commands"].append(read_json(retained.read_bytes()))
            save()
            unchanged()

    def close_transport():
        nonlocal transport
        if transport is not None:
            selected = transport
            transport = None
            session = {"initialize": selected.initialized, "protocol": selected.protocol_records}
            descriptor = os.dup(selected.stderr_file.fileno())
            try:
                selected.close()
                extent = os.fstat(descriptor).st_size
                require(extent <= 64 << 20, "native MCP stderr exceeded its capture bound")
                raw = os.pread(descriptor, extent + 1, 0)
                require(len(raw) == extent, "native MCP stderr capture was incomplete")
                session["stderr"] = raw.decode("utf-8", errors="replace")
                session["stderr_identity"] = pin(raw)
                session["returncode"] = selected.process.returncode
            finally:
                os.close(descriptor)
                report["transport_sessions"].append(session)
                save()
            require(session["returncode"] == 0 and session["stderr_identity"]["bytes"] == 0,
                    "native MCP process did not close successfully")

    def native_control(role, query, *, cancelling=False):
        nonlocal native_control_sequence
        directory = Path(binding["controller_directory"])
        binary = directory / role
        raw = public.ordinary(binary, 2 << 20)
        require(pin(raw) == binding["roles"][role], "native control role changed before use")
        packet = observation_frame(query)
        if cancelling:
            images = []
            for name in ("hia-worker-prepare", "hia-job-receipt"):
                image = public.ordinary(directory / name, 1 << 20)
                require(pin(image) == binding["roles"][name], "cancel authority or writer changed")
                images.append(image)
            packet = cancellation_frame(query, *images)
        native_control_sequence += 1
        label = "native-control-" + str(native_control_sequence)
        row = capture_owned([binary], output, label, cwd=private,
            env={**environment, "PATH": "", "LANG": "C", "LC_ALL": "C"}, timeout=15, packet=packet)
        report.setdefault("native_job_controls", []).append({"role": role, "query": query, "command": row})
        require(row["stderr"]["bytes"] == 0, "native job control emitted stderr")
        value = read_json(public.ordinary(output / (label + ".stdout"), 8 << 20))
        value, verification = verify_native_terminal_observation(value, query, public)
        if verification is not None:
            report["native_job_controls"][-1]["independent_terminal_verification"] = verification
        save()
        return value

    def job_records():
        folder = Path(config["state_dir"]) / "jobs"
        if not folder.exists():
            return {}
        require(folder.is_dir() and not folder.is_symlink(), "native owner changed its durable job namespace")
        files = sorted(folder.glob("*.json"))
        require(len(files) <= 4096, "fresh campaign exceeded the complete native job inventory bound")
        records = {}
        for path in files:
            raw = public.ordinary(path, 4 << 20, mode=0o600)
            value = read_json(raw)
            query = job_query(value, config, installation, target)
            require(path.name == query["job_id"] + ".json", "durable file name differs from its job")
            records[path.name] = {"pin": pin(raw), "record": value, "query": query}
        return records

    def reconcile_jobs(*, cancel_unconfirmed):
        records = job_records()
        for name, row in records.items():
            try:
                query = row["query"]
                try:
                    observed = native_control("hia-job-observation", query)
                except Exception as exc:
                    if not cancel_unconfirmed:
                        raise
                    row["initial_observation_error"] = str(exc)
                    observed = {}
                if observed.get("terminal_publication_confirmed") is not True and cancel_unconfirmed:
                    row["cancellation"] = native_control("hia-job-cancel", query, cancelling=True)
                    observed = wait_native_terminal(
                        query, lambda original: native_control("hia-job-observation", original))
                public.validate_observation(observed, query["job_id"])
                remote = Path(query["job_dir"])
                request = read_json(public.ordinary(remote / "request.json", 4 << 20, mode=0o600))
                require(all(request.get(key) == value for key, value in query.items()),
                        "native remote request differs from the original durable binding")
                terminal_raw = public.ordinary(remote / "exit.json", 4 << 20, mode=0o600)
                witness = read_json(public.ordinary(remote / "exit.witness.json", 4 << 20, mode=0o600))
                terminal = public.validate_witness(request, terminal_raw, witness, query["job_id"])
                require(terminal["exit_code"] == observed["exit_code"], "native observation and witnessed exit differ")
                row.update(observed=observed, terminal=pin(terminal_raw), witness=witness)
            except BaseException as exc:
                row["error"] = {"type": type(exc).__name__, "message": str(exc)}
                if not cancel_unconfirmed:
                    raise
                cleanup_errors.append("original native job " + name + ": " + str(exc))
            finally:
                report["original_native_jobs"] = records
                save()
        return records

    try:
        save()
        common = load_runtime(runtime, "hia_native_helper_mcp_integration.py")
        public = load_runtime(runtime, "hia_installed_public_jobs_integration.py")
        mode8 = load_runtime(runtime, "hia_current_native_installation.py")
        own_consumer = types.SimpleNamespace(content=content, validate_default_report=validate_default_report, HOST=HOST)
        require(Path(__file__).resolve() == runtime / "tests/hia_current_native_acceptance.py"
                and Path(__file__).read_bytes() == subprocess.check_output([
                    "git", "--no-replace-objects", "-C", str(runtime), "show",
                    args.expected_runtime_source + ":tests/hia_current_native_acceptance.py"]),
                "current acceptance driver is not from the exact Runtime source")
        report["sources"] = {"runtime": common.source_identity(runtime, args.expected_runtime_source),
                             "hepta": common.source_identity(source, args.expected_hepta_source)}
        report["source_imports"] = common.prepare_source_imports(
            [source, runtime], private / "qualification-import-cache")
        sys.path.insert(0, str(source))
        from tools import build_hia_native_distribution as adapter
        from tools import qualify_hia_native_default_distribution as defaults
        from tools.hia_cold_compiler import read_cold_build_inputs
        from tools.hia_native_cold_chain import collection_members
        from tools.hia_agent_native_qualification import ToolClient, Session, scripted_loop, campaign_binding
        from tools.hia_agent_native_transport import MCPStdio
        require(tuple(adapter.NATIVE_STAGES) == NATIVE_STAGES, "current native stage budgets changed")
        frontend_inputs = {}
        frontend = adapter._frontend_inputs(source, source / adapter.NATIVE_BOOTSTRAP,
            source / adapter.NATIVE_FRONTEND, args.expected_hepta_source, frontend_inputs)
        report["native_profile_admission"] = {"frontend_manifest": frontend,
            "seven_original_roots": list(adapter.NATIVE_ROOT_NAMES),
            "physical_inputs": {path: content(row) for path, row in frontend_inputs.items()},
            "construction_is_not_cold_or_distribution_qualification": True}
        environment = {key: value for key, value in common.clean_environment().items()
                       if not key.startswith(("HIA_LOCAL_MCP_", "HEPTA_RUNTIME_WORKER_", "HEPTA_EFFECT_OWNER_"))}
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        current = output / "default-distribution"
        # These are the existing observer bounds for one fresh cold and two
        # provided-cold distribution calls, plus the original install/CLI calls.
        default_deadline = (adapter.native_distribution_observer_timeout(cold_only=True)
            + 2 * adapter.native_distribution_observer_timeout(reuse_cold=True) + 2 * (60 + 60 + 14 * 60))
        run("public-default-and-false", isolated_module_command(source,
            "tools.qualify_hia_native_default_distribution", private / "default-import-cache",
            ["--source", source, "--output", current, "--build-default", "--reuse-cold-for-false"]),
            default_deadline)
        report["public_default_report"] = pin((current / "result.json").read_bytes())
        cases = validate_default_report(read_json((current / "result.json").read_bytes()), args.expected_hepta_source)
        physical = []
        for case in cases:
            folder = current / case["name"]
            construction = folder / "work-0/release"
            receipt = read_json((construction / "distribution.json").read_bytes())
            stages = validate_distribution_receipt(receipt, source, construction)
            require(pin(public.ordinary(construction / "build.json", 64 << 20))
                    == content(case["native_build_report"]), "public native builder report changed")
            for row in stages:
                if row["executed"]:
                    for field in ("stdout", "stderr", "receipt"):
                        path = Path(row[field]["path"])
                        require(path.is_relative_to(construction) and pin(public.ordinary(path, 512 << 20)) == content(row[field]),
                                "native stage capture changed or escaped its invocation")
                    require(row["stderr"]["bytes"] == 0, "native stage emitted stderr")
            cold = current / "omitted/work-0/cold.json"
            inputs = read_cold_build_inputs(cold)
            require(inputs.source_head == args.expected_hepta_source, "public cold belongs to another source")
            wheel = Path(case["actual_native_adapter_calls"][0]["wheel"])
            producer_path = construction / "wheel/build.json"
            require(pin(public.ordinary(producer_path, 64 << 20)) == content(case["native_wheel_report"]),
                    "public wheel producer report changed")
            producer, dispatch, archive, _ = defaults.producer_inputs(
                source, wheel, producer_path, inputs.compiler, cold)
            require(archive["wheel"] == content(case["actual_native_adapter_calls"][0]["wheel_pin"]),
                    "public builder returned another complete wheel")
            require(pin(cold.read_bytes()) == content(case["actual_cold"])
                    and pin(inputs.compiler.read_bytes()) == content(case["actual_compiler"]),
                    "public build cold/compiler identity differs from its physical inputs")
            package = Path(receipt["package"]["path"])
            require(package == construction / "release/store.hiapack", "native package path differs")
            raw = common.ordinary_bytes(package, 512 << 20, single_link=False)
            require(pin(raw) == content(receipt["package"]) == content(producer["package"]),
                    "complete Store package differs from native distribution and wheel")
            members, _ = collection_members(raw, digest(raw))
            depot = folder / "ordinary-depot" / digest(raw)
            require({path.name for path in depot.iterdir()} == set(members), "ordinary installed inventory differs")
            for name, row in members.items():
                installed = public.ordinary(depot / name, 512 << 20, mode=row["mode"])
                require(pin(installed) == content(row), "ordinary installed member changed: " + name)
            rebuilt = construction / "installed-rebuild/store.hiapack"
            require(common.ordinary_bytes(rebuilt, 512 << 20, single_link=False) == raw,
                    "installed-source rebuild bytes differ")
            inputs.unchanged()
            physical.append({"depot": str(depot), "package": str(package), "package_sha256": digest(raw),
                "compiler": str(inputs.compiler), "cold_report": str(cold),
                "native_receipt": pin((construction / "distribution.json").read_bytes()),
                "wheel": archive["wheel"], "members": {name: content(row) for name, row in members.items()}})
        report["distribution_inputs"] = physical
        report["checks"]["both_public_builds_installs_and_full_source_rebuilds"] = True
        save()

        selected = physical[0]
        depot = Path(selected["depot"])
        native_installer, service = depot / "hia-worker-install", depot / "hia-mcp-service"
        for executable in (native_installer, service):
            require(public.ordinary(executable, 64 << 20, mode=0o500)[:7] == b"\x7fELF\x02\x01\x01",
                    "installed current entry is not a native ELF")
        if args.allow_disposable_sshd:
            ssh = common.DisposableSSH(private, output, environment)
            ssh.start()
            target, environment = ssh.target, ssh.env
        else:
            target = args.ssh_target
        sentinel = private / "same-host-sentinel"
        sentinel.write_bytes(os.urandom(32))
        info = sentinel.stat()
        probe = run("same-host", ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", target,
            "/usr/bin/stat -c '%d:%i:%u:%a' -- " + shlex.quote(str(sentinel))], 15)
        require((output / "same-host.stdout").read_bytes().strip() ==
                f"{info.st_dev}:{info.st_ino}:{os.geteuid()}:600".encode(), "SSH is not the selected same-host filesystem")
        run("same-kernel", ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", target,
            "/usr/bin/cat -- /proc/sys/kernel/random/boot_id " + shlex.quote(str(sentinel))], 15)
        require((output / "same-kernel.stdout").read_bytes() ==
                Path("/proc/sys/kernel/random/boot_id").read_bytes() + sentinel.read_bytes(), "SSH kernel/nonce differs")
        inputs = private / "inputs"
        inputs.mkdir(mode=0o700)
        installation = private / "native-installation"
        base = {"state_dir": str(private / "controller-state"), "controller_workspace_roots": [str(output)],
            "hosts": {HOST: {"execution_mode": "operator", "ssh_target": target, "platform": "linux",
                "remote_state_dir": str(private / "owner-state"), "allow_execute": True, "allow_write": True,
                "allow_job_network": True, "allow_detached_fallback": False, "allowed_cwd_prefixes": [str(private)],
                "allowed_read_path_prefixes": [str(private), str(source), "/usr/bin", "/bin"],
                "allowed_write_path_prefixes": [str(private)]}},
            "hia_worker": {"host": HOST, "python_executable": "/unbound/native-worker",
                "working_directory": str(installation), "state_root": str(private / "worker-state"),
                "artifact_roots": [str(inputs)], "worker_sha256": "0" * 64, "backend_sha256": "0" * 64,
                "catalog_sha256": "0" * 64, "native_helpers_sha256": "0" * 64,
                "native_helpers_manifest": "/unbound/worker.json", "timeout_seconds": 120,
                "memory_max_bytes": 1073741824}}
        base_path = private / "input-runtime-config.json"
        public.write_json(base_path, base)
        run("native-worker-install", ["/usr/bin/strace", "-f", "-qq", "-s", "4096", "-e",
            "trace=execve,execveat", "-o", output / "native-worker-install.exec.trace", native_installer,
            "--source", source, "--output", installation, "--compiler", selected["compiler"],
            "--cold-report", selected["cold_report"], "--package", selected["package"],
            "--package-sha256", selected["package_sha256"], "--runtime-config", base_path,
            "--artifact-root", inputs, "--timeout-seconds", "3600"], 3630,
            env={"PATH": "", "LANG": "C", "LC_ALL": "C"})
        admission = mode8.admit_installation(acceptance=report, acceptance_output=output,
            runtime=runtime, source=source, public=public, common=common, consumer=own_consumer)
        report["worker_installation_admission"] = admission
        report["worker_install_receipt"] = admission["native_record"]
        report["worker_install_trace"] = admission["native_trace"]["execution"]
        report["frozen_worker_install_reader"] = admission["frozen_reader_observation"]
        catalog = public.ordinary(source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 1 << 20)
        config_path, config, manifest_path, binding = public.installed_binding(installation, base, catalog)
        report["installed_binding"] = binding
        report["native_catalog_sha256"] = digest(catalog)
        report["legacy_runtime_catalog_sha256"] = digest((runtime / "src/mcp/hia_tool_catalog.json").read_bytes())
        report["legacy_runtime_catalog_identical"] = report["native_catalog_sha256"] == report["legacy_runtime_catalog_sha256"]
        report["checks"]["ordinary_native_worker_install_and_nineteen_roles"] = True
        command = [str(service), str(config_path), binding["runtime_config_sha256"],
                   str(manifest_path), binding["controller_manifest_sha256"]]

        def open_transport():
            unchanged()
            require(public.installed_binding(installation, base, catalog)[3] == binding,
                    "installed native identity drifted before service launch")
            return MCPStdio(command, cwd=source, env=environment, timeout=180)

        transport = open_transport()
        listing = transport.list_tools()
        tool_names = {row["name"] for row in listing}
        expected_hia = {row["name"] for row in read_json(catalog)["tools"]}
        require(len(expected_hia) == 11 and expected_hia | AUDIT_TOOLS <= tool_names,
                "current native service omitted its HIA or metadata routes")
        report["tools_list"] = listing
        client = ToolClient(transport.call, catalog_path=source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
                            journal=lambda row: common.record(journal, row))
        campaign = campaign_binding("current-native-" + args.expected_runtime_source[:12] + "-" + args.expected_hepta_source[:12])
        report["campaign"] = campaign
        scenario = scripted_loop(Session(client, prefix=campaign["request_prefix"]), target_slot=campaign["target_slot"])
        report["scenario"], report["calls"] = scenario, client.records
        require({row["tool"] for row in client.records} == expected_hia, "scripted campaign did not execute all eleven tools")

        if args.workspace_inputs is not None:
            workspace = load_runtime(runtime, "hia_current_native_workspace.py")
            unchanged()
            with workspace.disabled_host_workspace() as disabled:
                selected_inputs, workspace_build = workspace.compile_installed(
                    runtime=runtime, source=source, installation=installation, selected=selected,
                    manifest=args.workspace_inputs, output=output / "workspace-build", capture_owned=capture_owned)
                report["workspace_build"] = {**workspace_build, "disabled_host_paths": disabled}
                report["checks"]["installed_workspace_original_native_refusals"] = True
                workspace_campaign = campaign_binding("current-workspace-" + args.expected_runtime_source[:12]
                                                     + "-" + args.expected_hepta_source[:12])
                first = len(client.records)
                save()
                result = scripted_loop(Session(client, prefix=workspace_campaign["request_prefix"]),
                    target_slot=workspace_campaign["target_slot"], **selected_inputs)
                workspace_calls = client.records[first:]
                require({row["tool"] for row in workspace_calls} == expected_hia,
                        "installed workspace did not execute all original eleven tools")
                texts = [selected_inputs[name] for name in ("baseline_program", "candidate_program")]
                workspace.scenario_inputs(workspace_calls, texts, selected_inputs["workload"])
                report["workspace_scenario"] = {"campaign": workspace_campaign, "scenario": result,
                                                "calls": workspace_calls}
                report["checks"]["installed_workspace_original_eleven_tools_adopt_and_rollback"] = True
            unchanged()
            save()

        def pages(name):
            result, cursor, seen = [], None, set()
            while True:
                value = common.generic_call(transport, name, {"limit": 32, "after_id": cursor}, journal)
                result.append(value)
                following = value.get("next_after_id")
                if following is None:
                    return result
                require(type(following) is str and following not in seen, "native metadata cursor repeated")
                seen.add(following)
                cursor = following

        history, archive = pages("request_history"), pages("request_archive")
        usage = common.generic_call(transport, "usage_stats", {}, journal)
        report["metadata_routes"] = {"history": history, "archive": archive, "usage": usage,
                                      "readback": validate_audit(history, archive, usage)}
        report["checks"]["all_eleven_hia_tools_and_three_metadata_routes"] = True
        original = next(row for row in client.records
                        if row["tool"] == "hia_artifact" and row.get("response", {}).get("status") == "completed")
        before = {name: row["pin"] for name, row in reconcile_jobs(cancel_unconfirmed=False).items()}
        require(before, "native campaign retained no durable jobs")
        close_transport()
        transport = open_transport()
        replay = transport.call(original["tool"], original["arguments"])
        require(replay == original["response"]
                and {name: row["pin"] for name, row in job_records().items()} == before,
                "native restart replay changed original response or created/rewrote a durable job")
        report["restart_replay"] = {"original_call": original, "response": replay, "jobs_before_and_after": before}
        if workspace_calls:
            restored = []
            with workspace.disabled_host_workspace():
                for original_workspace in workspace_calls:
                    if "request_key" not in original_workspace["arguments"]:
                        continue
                    response = transport.call(original_workspace["tool"], original_workspace["arguments"])
                    require(response == original_workspace["response"],
                            "native workspace restart changed an original keyed response")
                    restored.append({"tool": original_workspace["tool"],
                        "request_key": original_workspace["arguments"]["request_key"],
                        "response": pin(json.dumps(response, sort_keys=True, separators=(",", ":"),
                                                   allow_nan=False).encode())})
            require(restored and {name: row["pin"] for name, row in job_records().items()} == before,
                    "workspace recovery created or rewrote an original durable job")
            report["workspace_restart_replay"] = {"original_keyed_responses": restored,
                                                  "jobs_before_and_after": before}
            report["checks"]["installed_workspace_restart_all_original_keys_without_new_job"] = True
        close_transport()
        report["checks"]["native_restart_exact_response_without_new_job"] = True
        owner = output / "native-owner-controls"
        run("native-owner-controls", isolated_module_command(source,
            "tools.qualify_hia_mcp_service_owner", private / "owner-import-cache",
            ["--service", service, "--config", config_path, "--manifest", manifest_path, "--output", owner]), 3600)
        owner_report = read_json((owner / "qualification.json").read_bytes())
        require(owner_report.get("passed") is True
                and owner_report.get("service_sha256") == selected["members"]["hia-mcp-service"]["sha256"]
                and {"pending-ping-and-cancellation", "concurrent-64-rejections-and-fd-release"}
                    <= {row["name"] for row in owner_report.get("cases", [])},
                "original native custody/cancellation/concurrency suite did not complete")
        report["owner_controls"] = owner_report
        report["checks"]["native_owner_original_custody_pending_cancel_and_descriptor_recovery"] = True
        require(public.installed_binding(installation, base, catalog)[3] == binding,
                "native installation changed during acceptance")
        unchanged()
        mode8.admit_installation(acceptance=report, acceptance_output=output, runtime=runtime,
            source=source, public=public, common=common, consumer=own_consumer, expected=admission)
        report["checks"]["current_mode8_and_complete_installed_profile_retained"] = True
        report["checks"]["final_source_and_installed_bytes_retained"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        try:
            close_transport()
        except BaseException as exc:
            cleanup_errors.append(str(exc))
        if report["status"] != "PASS" and binding is not None:
            try:
                reconcile_jobs(cancel_unconfirmed=True)
            except BaseException as exc:
                cleanup_errors.append("native job inventory reconciliation: " + str(exc))
        if ssh is not None:
            try:
                cleanup_errors.extend(ssh.close())
            except BaseException as exc:
                cleanup_errors.append(str(exc))
        report["cleanup_errors"] = cleanup_errors
        if cleanup_errors:
            report["status"] = "HOLD"
        journal.close()
        save()
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
