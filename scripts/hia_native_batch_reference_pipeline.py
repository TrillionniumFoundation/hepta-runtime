"""Bind the unchanged Batch input pipeline to an explicit original source view.

The Runtime source stays current. The complete relation admits the reference
view, and a separate process loads the unchanged capture owner from that view.
Every native and original process keeps its source-owned 180 second deadline.
"""
from __future__ import annotations

import copy
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import json
import math
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time

import hia_native_batch_original_source as source
import hia_native_batch_plan_input_pipeline as original

KEY = original.KEY
FIELD = "batch_plan_input_source_view"
DIRECTORY = "batch-plan-input-source"
ADAPTER = "scripts/hia_native_batch_reference_pipeline.py"
WORKER = "scripts/hia_native_batch_reference_worker.py"
AUTHORITY = ("scripts/hia_native_batch_original_source.py", ADAPTER, WORKER)
SCHEMA = "hepta.runtime.batch-reference-binding.v1"


def need(value, message):
    if not value:
        raise ValueError("Batch reference pipeline: " + message)


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()



_READS = ContextVar("batch_reference_retained_reads", default=None)


def _metadata(path, expected, *, directory=False):
    path = Path(path).absolute()
    need(path.resolve(strict=True) == path, "retained path was redirected at terminal fence")
    before = path.lstat()
    need((stat.S_ISDIR(before.st_mode) if directory else stat.S_ISREG(before.st_mode)),
         "terminal input type differs")
    flags = os.O_RDONLY | os.O_NOFOLLOW | (os.O_DIRECTORY if directory else 0)
    descriptor = os.open(path, flags)
    try:
        need(source.full_identity(before) == source.full_identity(os.fstat(descriptor)) ==
             source.full_identity(path.lstat()) == expected,
             "input identity changed before the terminal fence: " + str(path))
    finally:
        os.close(descriptor)


def _source_fence(root, view, proof, authority):
    """Check all admitted identities after the last source-authority payload read."""
    root, view = Path(root), Path(view)
    for parent, names in ((root, proof["source_identities"]),
                          (view, proof["view_identities"])):
        for name, identity in names.items():
            _metadata(parent / name, identity)
    for name, item in authority.items():
        _metadata(root / name, item["identity"])
    for parent, names in ((root, proof["source_directories"]),
                          (view, proof["view_directories"])):
        for name, identity in names.items():
            _metadata(parent if name == "." else parent / name, identity, directory=True)


class _RetainedReads:
    def __init__(self, output):
        self.output = Path(output).absolute()
        self.files = {}
        self.directories = {}
        base = self.output / DIRECTORY
        self.immutable_phase_roots = (base / "native", base / "original")

    def observe(self, path, identity):
        path = Path(path).absolute()
        need(path not in self.files or self.files[path] == identity,
             "retained input changed between complete reads")
        self.files[path] = identity
        for root in self.immutable_phase_roots:
            if path.is_relative_to(root):
                parent = path.parent
                while True:
                    current = source.full_identity(parent.lstat())
                    _metadata(parent, current, directory=True)
                    need(parent not in self.directories or
                         self.directories[parent] == current,
                         "immutable worker directory changed between reads")
                    self.directories[parent] = current
                    if parent == root:
                        break
                    parent = parent.parent

    def verify(self):
        for path, identity in self.files.items():
            _metadata(path, identity)
        for path, identity in self.directories.items():
            _metadata(path, identity, directory=True)


@contextmanager
def _retained_reads(output):
    current = _READS.get()
    if current is not None:
        need(current.output == Path(output).absolute(), "nested evidence output changed")
        yield current
        return
    current = _RetainedReads(output)
    token = _READS.set(current)
    try:
        yield current
    finally:
        _READS.reset(token)


def read(path):
    path = Path(path).absolute()
    need(path.resolve(strict=True) == path, "redirected retained input")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
         "retained binding must be an ordinary single-link file")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        need(source.full_identity(os.fstat(descriptor)) == source.full_identity(before),
             "retained binding changed at open")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read()
        after = source.full_identity(os.fstat(descriptor))
    finally:
        os.close(descriptor)
    need(source.full_identity(before) == after == source.full_identity(path.lstat())
         and len(raw) == before.st_size, "retained binding changed during complete read")
    retained = _READS.get()
    if retained is not None:
        retained.observe(path, after)
    return raw


def pin(path):
    raw = read(path)
    return {"bytes": len(raw), "sha256": digest(raw)}


def write(path, value):
    path = Path(path)
    raw = canonical(value)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    need(read(path) == raw, "retained binding write differs")
    return {"bytes": len(raw), "sha256": digest(raw)}


def sources(root):
    raw, _, _ = source.regular(Path(root) / source.RELATION)
    need(digest(raw) == source.RELATION_SHA256, "fixed source relation differs")
    relation = source.decode(raw)
    return tuple(sorted(set(relation["current_sources"]) |
                        {source.RELATION, source.REFERENCE, *AUTHORITY}))


def _authority(root):
    result = {}
    for name in AUTHORITY:
        raw, descriptor, identity = source.regular(Path(root) / name)
        result[name] = {"identity": identity, "file": descriptor}
    return result


def _paths(output):
    base = Path(output) / DIRECTORY
    return base, base / "source", base / "before.json"


def _source_pins(proof, authority):
    result = dict(proof["source_sha256"])
    result[source.RELATION] = source.RELATION_SHA256
    result[source.REFERENCE] = source.REFERENCE_SHA256
    result.update({name: value["file"]["sha256"] for name, value in authority.items()})
    return dict(sorted(result.items()))


def _captured(report, expected):
    need({name: report.get("source_sha256", {}).get(name) for name in expected} == expected,
         "main report did not capture the complete current source domain")


def prepare(root, output, report):
    root, output = Path(root), Path(output)
    base, view, before_path = _paths(output)
    need(FIELD not in report and not base.exists(), "source view must be fresh")
    authority = _authority(root)
    base.mkdir(mode=0o700)
    proof = source.materialize(root, view)
    need(_authority(root) == authority, "source authority changed during materialization")
    _captured(report, _source_pins(proof, authority))
    before = {"schema": SCHEMA, "proof": proof, "authority": authority}
    observed = write(before_path, before)
    report[FIELD] = {
        "schema": SCHEMA, "before": str(before_path.relative_to(output)), **observed,
        "view": str(view.relative_to(output)),
        "relation_sha256": source.RELATION_SHA256,
    }
    return view


def _state(root, output, report, *, execution=False):
    root, output = Path(root).absolute(), Path(output).absolute()
    base, view, before_path = _paths(output)
    binding = report.get(FIELD)
    raw = read(before_path)
    need(binding == {
        "schema": SCHEMA, "before": str(before_path.relative_to(output)),
        "bytes": len(raw), "sha256": digest(raw),
        "view": str(view.relative_to(output)), "relation_sha256": source.RELATION_SHA256,
    }, "retained source view binding differs")
    before = source.decode(raw)
    need(set(before) == {"schema", "proof", "authority"} and before["schema"] == SCHEMA,
         "source view preimage fields differ")
    same_location = (before["proof"]["source_root"] == str(root) and
                     before["proof"]["view_root"] == str(view))
    if execution:
        need(same_location, "execution cannot silently relocate an admitted source view")
    proof = source.verify_view(root, view, before=before["proof"] if same_location else None)
    authority = _authority(root)
    if same_location:
        need(authority == before["authority"], "source authority changed during execution")
    else:
        need({name: value["file"] for name, value in authority.items()} ==
             {name: value["file"] for name, value in before["authority"].items()},
             "relocated authority is not the complete original code")
        for name in ("source_sha256", "view_sha256", "relation_sha256",
                     "complete_source_count", "only_projected_source"):
            need(proof[name] == before["proof"][name], "relocated source view differs")
    _captured(report, _source_pins(proof, authority))
    _source_fence(root, view, proof, authority)
    return view, before, proof, authority


def view_root(root, output, report):
    return _state(root, output, report)[0]


def environment(root, output, report):
    view = view_root(root, output, report)
    return original.environment(view, output, report)


def test_commands(root, output, report):
    view = view_root(root, output, report)
    return {original.NATIVE_TEST: [sys.executable, "-I", "-B",
            str(view / "tests/hia_native" / original.NATIVE_TEST)]}


def _project(report, proof):
    projected = copy.deepcopy(report)
    projected["source_sha256"].update(proof["view_sha256"])
    native = report.get("batch_plan_input_evidence")
    if native is not None:
        need(native.get("schema") == "hepta.runtime.batch-reference-native.v1",
             "native evidence is not bound to the current source view")
        projected["batch_plan_input_evidence"] = native["reference"]
    if KEY in projected.get("original_rust_comparisons", {}):
        bound = projected["original_rust_comparisons"][KEY]
        need(bound.get("schema") == "hepta.runtime.batch-reference-original.v1",
             "original evidence is not bound to the current source view")
        projected["original_rust_comparisons"][KEY] = bound["reference"]
    return projected


def _after(output, phase, before, proof, authority, *, create):
    base, _, _ = _paths(output)
    path = base / ("after-" + phase + ".json")
    value = {"schema": SCHEMA, "phase": phase, "proof": proof, "authority": authority}
    if create:
        need(proof == before["proof"] and authority == before["authority"],
             "source view changed before phase sealing")
        write(path, value)
    raw = read(path)
    retained = source.decode(raw)
    need(set(retained) == {"schema", "phase", "proof", "authority"} and
         retained["schema"] == SCHEMA and retained["phase"] == phase and
         retained["proof"] == before["proof"] and retained["authority"] == before["authority"],
         "phase did not retain unchanged complete source identities")
    return {str(path.relative_to(output)): digest(raw)}


def _worker_files(output, report, phase, before, proof):
    base, view, _ = _paths(output)
    folder = base / phase
    paths = {name: folder / name for name in
             ("request.json", "stdout", "stderr", "process.json", "report.json", "terminal.json")}
    raw = {name: read(path) for name, path in paths.items()}
    rows = {name: source.decode(value) for name, value in raw.items()
            if name.endswith(".json")}
    process, request, captured, terminal = [rows[name] for name in
        ("process.json", "request.json", "report.json", "terminal.json")]
    expected_process_pin = {"path": str(paths["process.json"].relative_to(output)),
                            "bytes": len(raw["process.json"]), "sha256": digest(raw["process.json"])}
    need(report.get("batch_reference_processes", {}).get(phase) == expected_process_pin,
         "main report lost the actual reference process")
    origin = Path(before["proof"]["view_root"])
    origin_output = origin.parent.parent
    origin_root = Path(before["proof"]["source_root"])
    request_pin = {"bytes": len(raw["request.json"]), "sha256": digest(raw["request.json"])}
    expected_names = ([original.NATIVE_TEST] if phase == "native"
                      else [original.ORIGINAL_CHECK, original.CONTROLS_TEST])
    prefix = request["report"]["checks"]
    need(captured.get("checks", [])[:len(prefix)] == prefix,
         "retained worker changed previous actual checks")
    appended = captured["checks"][len(prefix):]
    need([row.get("name") for row in appended] == expected_names,
         "retained worker omitted or duplicated an original process")
    for check in captured["checks"]:
        same = [row for row in report["checks"] if row["name"] == check["name"]]
        need(same == [check], "retained worker and main actual process records differ")
    interpreter = appended[0]["command"][0]
    expected_command = [interpreter, "-I", "-B", str(origin_root / WORKER),
                        "--request", str(origin_output / DIRECTORY / phase / "request.json"),
                        "--request-sha256", request_pin["sha256"]]
    need(process.get("schema") == "hepta.runtime.batch-reference-process.v1" and
         process.get("phase") == phase and process.get("command") == expected_command and
         process.get("cwd") == str(origin) and type(process.get("pid")) is int and
         process["pid"] > 0 and process.get("exit_code") == 0 and
         process.get("request") == request_pin and
         process.get("original_process_timeout_seconds") == 180 and
         process.get("additional_process_deadline") is None and
         not process.get("start_or_wait_error") and not process.get("cleanup_incomplete"),
         "reference worker process was not a completed original invocation")
    elapsed = process.get("elapsed_seconds")
    need(type(elapsed) in (int, float) and math.isfinite(elapsed) and elapsed > 0,
         "reference worker duration is invalid")
    for name in ("stdout", "stderr"):
        need(process[name] == {"bytes": len(raw[name]), "sha256": digest(raw[name])},
             "complete reference worker stream differs")
    need(raw["stderr"] == b"" and source.decode(raw["stdout"]) == terminal,
         "reference worker did not retain its complete successful terminal")
    need(terminal.get("schema") == "hepta.runtime.batch-reference-worker-terminal.v1" and
         terminal.get("status") == "PASS" and terminal.get("phase") == phase and
         terminal.get("pid") == process["pid"] and terminal.get("view") == str(origin) and
         terminal.get("output") == str(origin_output) and
         terminal.get("request_sha256") == request_pin["sha256"] and
         terminal.get("applied_child_umask") == "0022" and
         terminal.get("original_process_timeout_seconds") == 180 and
         terminal.get("actual_report") ==
         {"bytes": len(raw["report.json"]), "sha256": digest(raw["report.json"])},
         "retained worker terminal differs from its actual owner")
    need(set(request) == {"schema", "phase", "view", "output", "report", "environment",
                          "rustc", "capture_inputs", "phase_directory"} and
         request["schema"] == "hepta.runtime.batch-reference-worker-request.v1" and
         request["phase"] == phase and request["view"] == str(origin) and
         request["output"] == str(origin_output) and
         request["phase_directory"] == str(origin_output / DIRECTORY / phase),
         "retained worker request escaped its original source view")
    for captured_report in (request["report"], captured):
        need({name: captured_report["source_sha256"].get(name)
              for name in proof["view_sha256"]} == proof["view_sha256"],
             "worker report did not bind the complete executed source view")
    inputs = {}
    for name in ("scripts/qualify_hia_runtime_native.py",
                 "scripts/hia_native_batch_plan_input_pipeline.py"):
        value, _, _ = source.regular(view / name)
        inputs[name] = {"bytes": len(value), "sha256": digest(value)}
    need(request["capture_inputs"] == inputs, "worker changed the original capture inputs")
    environment = request["environment"]
    need(set(environment) == {"bytes", "sha256", "controlled"} and
         type(environment["bytes"]) is int and environment["bytes"] > 0 and
         type(environment["sha256"]) is str and len(environment["sha256"]) == 64 and
         all(c in "0123456789abcdef" for c in environment["sha256"]),
         "original environment delivery receipt is incomplete")
    expected_environment = ({
        "HIA_BATCH_PLAN_INPUT_MEMBERS": str(origin_output / original.MANIFEST),
        "HIA_BATCH_PLAN_INPUT_CAPTURE_DIR": str(origin_output / original.FOLDER / "native"),
    } if phase == "native" else {})
    need(environment["controlled"] == expected_environment,
         "retained native controlled environment differs")
    if phase == "native":
        need(request["rustc"] is None, "native-first worker executed Rust")
    else:
        need(request["rustc"] == report["rust_compiler"]["resolved_path"],
             "worker used a different selected Rust compiler")
    return {str(paths[name].relative_to(output)): digest(value) for name, value in raw.items()}


def _invoke(root, output, report, phase, env, *, rustc=None):
    root, output = Path(root).absolute(), Path(output).absolute()
    view, before, proof, authority = _state(root, output, report, execution=True)
    base, _, _ = _paths(output)
    folder = base / phase
    folder.mkdir(mode=0o700)
    projected = _project(report, proof)
    prefix = copy.deepcopy(projected["checks"])
    inputs = {}
    for name in ("scripts/qualify_hia_runtime_native.py",
                 "scripts/hia_native_batch_plan_input_pipeline.py"):
        raw, _, _ = source.regular(view / name)
        inputs[name] = {"bytes": len(raw), "sha256": digest(raw)}
    environment_raw = canonical(env)
    controlled = (original.environment(view, output, projected) if phase == "native" else {})
    need({name: env.get(name) for name in controlled} == controlled,
         "original native environment differs before dispatch")
    request = {
        "schema": "hepta.runtime.batch-reference-worker-request.v1",
        "phase": phase, "view": str(view), "output": str(output), "report": projected,
        "environment": {"bytes": len(environment_raw), "sha256": digest(environment_raw),
                        "controlled": controlled},
        "rustc": None if rustc is None else str(Path(rustc).resolve()),
        "capture_inputs": inputs, "phase_directory": str(folder),
    }
    request_path = folder / "request.json"
    request_pin = write(request_path, request)
    command = [sys.executable, "-I", "-B", str(root / WORKER),
               "--request", str(request_path), "--request-sha256", request_pin["sha256"]]
    began = time.monotonic()
    process = None
    receipt = {"schema": "hepta.runtime.batch-reference-process.v1", "phase": phase,
               "command": command, "cwd": str(view), "pid": None, "exit_code": None,
               "original_process_timeout_seconds": 180,
               "request": request_pin, "additional_process_deadline": None}
    failure = None
    try:
        with (folder / "stdout").open("xb") as out, (folder / "stderr").open("xb") as err:
            process = subprocess.Popen(command, cwd=view, env=env, stdin=subprocess.PIPE,
                                       stdout=out, stderr=err, start_new_session=True)
            receipt["pid"] = process.pid
            process.communicate(input=environment_raw)
            receipt["exit_code"] = process.returncode
    except BaseException as error:
        failure = error
        receipt["start_or_wait_error"] = {"type": type(error).__name__, "message": str(error)}
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                receipt["exit_code"] = process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                receipt["cleanup_incomplete"] = True
    finally:
        receipt["elapsed_seconds"] = time.monotonic() - began
        for name in ("stdout", "stderr"):
            if (folder / name).exists():
                receipt[name] = pin(folder / name)
        write(folder / "process.json", receipt)
        report.setdefault("batch_reference_processes", {})[phase] = {
            "path": str((folder / "process.json").relative_to(output)),
            **pin(folder / "process.json"),
        }
    report_path = folder / "report.json"
    if report_path.exists():
        captured = source.decode(read(report_path))
        need(captured.get("checks", [])[:len(prefix)] == prefix,
             "worker rewrote previous actual checks")
        appended = captured["checks"][len(prefix):]
        expected = ([original.NATIVE_TEST] if phase == "native"
                    else [original.ORIGINAL_CHECK, original.CONTROLS_TEST])
        names = [row.get("name") for row in appended]
        need(names == expected[:len(names)] and len(names) <= len(expected),
             "worker added an undeclared or reordered check")
        need(not set(names) & {row["name"] for row in report["checks"]},
             "actual original checks were duplicated")
        report["checks"].extend(appended)
    else:
        captured = None
    if failure is not None:
        raise failure
    need(receipt["exit_code"] == 0 and captured is not None,
         "original reference worker failed; complete output was retained")
    terminal = source.decode(read(folder / "terminal.json"))
    need(terminal.get("status") == "PASS" and terminal.get("phase") == phase and
         terminal.get("pid") == receipt["pid"] and terminal.get("view") == str(view) and
         terminal.get("output") == str(output) and
         terminal.get("request_sha256") == request_pin["sha256"] and
         terminal.get("actual_report") == pin(report_path) and
         terminal.get("applied_child_umask") == "0022" and
         terminal.get("original_process_timeout_seconds") == 180,
         "worker terminal does not bind the actual original processes")
    need([row.get("name") for row in appended] == expected,
         "successful worker omitted an original check")
    _state(root, output, report, execution=True)
    return captured


def record_native(root, output, report, *, command, timeout, env):
    need(timeout == 180 and command == test_commands(root, output, report)[original.NATIVE_TEST],
         "native source-owned command or deadline changed")
    return _invoke(root, output, report, "native", env)


def _artifacts(output, report, before, proof, phase, after):
    base, view, before_path = _paths(output)
    result = {str(before_path.relative_to(output)): pin(before_path)["sha256"]}
    result.update({str((view / name).relative_to(output)): value
                   for name, value in proof["view_sha256"].items()})
    result.update(_worker_files(output, report, "native", before, proof))
    result.update(after)
    if phase == "original":
        result.update(_worker_files(output, report, "original", before, proof))
        prior = base / "after-native.json"
        result[str(prior.relative_to(output))] = pin(prior)["sha256"]
    return result


def native_evidence(root, output, report, completed=None, *, create=False):
    with _retained_reads(output) as retained:
        root, output = Path(root), Path(output)
        view, before, proof, authority = _state(root, output, report, execution=create)
        reference = original.native_evidence(view, output, _project(report, proof),
                                             completed, create=create)
        view, before, proof, authority = _state(root, output, report, execution=create)
        after = _after(output, "native", before, proof, authority, create=create)
        artifacts = dict(reference["artifact_sha256"])
        artifacts.update(_artifacts(output, report, before, proof, "native", after))
        result = {
            "schema": "hepta.runtime.batch-reference-native.v1", "status": "PASS",
            "reference": reference, "source_view": report[FIELD],
            "source_sha256": _source_pins(proof, authority),
            "artifact_sha256": dict(sorted(artifacts.items())),
            "fresh_original_comparison_complete": False, "public_route_replaced": False,
            "whole_runtime_replaced": False,
        }
        _state(root, output, report, execution=create)
        retained.verify()
        return result


def retained_original(root, output, report, completed=None):
    with _retained_reads(output) as retained:
        root, output = Path(root), Path(output)
        view, before, proof, authority = _state(root, output, report)
        native = native_evidence(root, output, report, completed)
        need(native == report.get("batch_plan_input_evidence"), "sealed native binding changed")
        reference = original.retained_original(view, output, _project(report, proof), completed)
        view, before, proof, authority = _state(root, output, report)
        after = _after(output, "original", before, proof, authority, create=False)
        artifacts = dict(reference["artifact_sha256"])
        artifacts.update(native["artifact_sha256"])
        artifacts.update(_artifacts(output, report, before, proof, "original", after))
        result = {
            "schema": "hepta.runtime.batch-reference-original.v1", "status": "PASS",
            "reference": reference, "source_view": report[FIELD],
            "source_sha256": _source_pins(proof, authority),
            "artifact_sha256": dict(sorted(artifacts.items())),
            "actual_original_processes": reference["actual_original_processes"],
            "semantic_inputs": reference["semantic_inputs"],
            "semantic_records": reference["semantic_records"],
            "refusal_controls": reference["refusal_controls"],
            "actual_reader_relocations": reference["actual_reader_relocations"],
            "original_batch_handler_executed": False, "effects_executed": False,
            "public_route_replaced": False, "whole_runtime_replaced": False,
        }
        _state(root, output, report, execution=False)
        retained.verify()
        return result


def execute_original(root, output, report, rustc, *, record_check, completed, qualification_env):
    native = native_evidence(root, output, report, completed)
    need(native == report.get("batch_plan_input_evidence"), "native source binding changed")
    _invoke(root, output, report, "original", qualification_env(), rustc=rustc)
    _, before, proof, authority = _state(root, output, report, execution=True)
    _after(Path(output), "original", before, proof, authority, create=True)
    return retained_original(root, output, report, completed)
