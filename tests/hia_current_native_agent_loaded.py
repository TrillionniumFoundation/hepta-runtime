#!/usr/bin/env python3
"""Observe the original fresh Agent's supplied ELF and actual executable bytes.

The product Runtime remains the parent's exact checkout. This additional
observer has its own source identity. It obtains a NEW installed native proof,
then independently checks the same immutable inputs with the selected Hepta
source audit component. The native command wheel contains no Python checker.
No candidate is re-emitted, adopted, or produced by another model turn here.
"""
from __future__ import annotations

import argparse
import copy
import ctypes
import _ctypes
import fcntl
from hashlib import sha256
import importlib.util
import json
import math
import os
from pathlib import Path
import platform
import re
import selectors
import signal
import stat
import struct
import subprocess
import sys
import time
import traceback
import types

SCHEMA = "hepta.runtime.current-native-agent-loaded.v1"
CHILD_SCHEMA = "hepta.runtime.current-native-agent-loaded-child.v1"
AGENT_SCHEMA = "hepta.runtime.current-native-fresh-agent.v1"
MAX_ARTIFACT = 8 << 20
SOLVER_TIMEOUT_MS = 15000
NATIVE_WALL_SECONDS = 10
CHILD_WALL_SECONDS = SOLVER_TIMEOUT_MS / 1000 + NATIVE_WALL_SECONDS
OBSERVER_RPC_SECONDS = 180
CLEANUP_SECONDS = 3
MEMORY_BYTES = 512 << 20


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def strict_json(raw):
    def unique(rows):
        result = {}
        for key, value in rows:
            require(key not in result, "duplicate JSON field")
            result[key] = value
        return result
    def nonfinite(_value):
        raise ValueError("nonfinite JSON value")
    def finite_float(value):
        number = float(value)
        require(math.isfinite(number), "nonfinite JSON value")
        return number
    return json.loads(raw, object_pairs_hook=unique, parse_constant=nonfinite, parse_float=finite_float)


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def ordinary(path, maximum=MAX_ARTIFACT):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and 0 <= before.st_size <= maximum, "unsafe or oversized input: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(len(raw) == before.st_size and all(getattr(before, k) == getattr(after, k) for k in fields),
            "input changed while being read: " + str(path))
    return raw


def file_pin(path, maximum=2 << 30):
    """Rehash large captured package/provider files without retaining them twice."""
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and 0 <= before.st_size <= maximum, "unsafe or oversized captured input")
    digest, count = sha256(), 0
    with path.open("rb") as stream:
        while chunk := stream.read(1 << 20):
            count += len(chunk)
            require(count <= maximum, "captured input grew")
            digest.update(chunk)
        opened = os.fstat(stream.fileno())
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(count == before.st_size and all(getattr(before, k) == getattr(after, k)
            == getattr(opened, k) for k in fields), "captured input changed during hashing")
    return {"bytes": count, "sha256": digest.hexdigest()}


def save(path, value):
    with Path(path).open("wb") as stream:
        stream.write(encoded(value) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())


def load_runtime(root, filename, expected):
    path = root / "tests" / filename
    raw = ordinary(path, 4 << 20)
    require(raw == subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
            "show", expected + ":tests/" + filename]), "product observer dependency differs from Git")
    module = types.ModuleType("loaded_" + path.stem)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def validate_agent_parent(parent, sources):
    require(parent.get("schema") == AGENT_SCHEMA and parent.get("status") == "PASS"
            and parent.get("cleanup_errors") == [] and parent.get("sources") == sources
            and "error" not in parent,
            "fresh Agent parent is incomplete or belongs to another product tuple")
    claims = parent.get("claims", {})
    require(claims.get("real_fresh_agent") is True
            and claims.get("agent_candidate_reexecutes_after_service_restart") is True,
            "parent lacks the actual fresh Agent and post-restart execution")
    require(parent.get("provider", {}).get("version") == "codex-cli 0.144.1"
            and parent.get("provider_process", {}).get("status") == "exited"
            and parent["provider_process"].get("returncode") == 0,
            "parent has no completed real provider process")
    require(parent.get("restart_execution", {}).get("actor") == "observer"
            and parent["restart_execution"].get("second_model_turn") is False,
            "parent changed the cold observer's declared actor")
    require(type(parent.get("captured_inputs")) is dict and parent["captured_inputs"],
            "parent lacks its complete captured inputs")
    return parent


def validate_source_admission(admission, parent, sources, contract_raw):
    """Require the Agent and observer to use the sole current installed tuple."""
    selected = admission.get("hepta_source", {})
    require(admission.get("schema") == "hepta.runtime.current-native-source-admission.v1"
            and admission.get("status") == "ADMITTED"
            and admission.get("qualification_executed") is False
            and admission.get("runtime_source") == sources["runtime"]
            and selected.get("commit") == sources["hepta"]["commit"]
            and selected.get("tree") == sources["hepta"]["tree"]
            and admission.get("contract") == pin(contract_raw)
            and parent.get("source_admission") == admission,
            "loaded observer changed the Agent's single original source admission")
    return selected


def proof_request(calls, scenario, task_binding, descriptor, request_key):
    rows = [row for row in calls if row["tool"] == "hia_verify"
            and row["response"].get("status") == "completed"
            and row["arguments"].get("candidate") == scenario["candidate"]
            and row["arguments"].get("subject", {}).get("native_artifact")
                == scenario["build"]["native_artifact"]
            and row["arguments"]["subject"].get("build_receipt") == scenario["build"]["build_receipt"]
            and "encoding_check" in row["arguments"].get("claims", [])]
    require(rows, "original Agent lacks the exact emitted-artifact verification request")
    original = rows[0]
    args = copy.deepcopy(original["arguments"])
    require(args["context"] == task_binding["context"]
            and args["subject"]["kind"] == "native_artifact"
            and args["subject"]["backend_profile"] == scenario["build"]["backend_profile"],
            "original machine proof request changed its context or backend")
    require(type(request_key) is str and request_key.startswith(descriptor["request_prefix"])
            and len(request_key) <= 192
            and request_key not in {row["arguments"].get("request_key") for row in calls},
            "new installed proof requires one unused key in the original private namespace")
    args["request_key"] = request_key
    # encoding_check re-derives machine code. This observer requests only the
    # supplied-byte semantic checker and never invokes an emission path.
    args["claims"] = ["lowering_refinement"]
    checks = original["response"]["result"]["checks"]
    selections = {row["checker"]["native_selection_sha256"] for row in checks}
    require(len(selections) == 1 and all("native" in row["checker"] for row in checks),
            "original Agent machine check was not the selected installed native checker")
    return args, next(iter(selections))


def validate_native_proof(response, arguments, installation, target, selection, prover_sha):
    require(response.get("status") == "completed", "new installed machine proof did not complete")
    result = response["result"]
    require(result.get("candidate") == arguments["candidate"]
            and result.get("subject") == arguments["subject"]
            and result.get("adopted") is False and len(result.get("checks", [])) == 1,
            "new proof response selected another candidate, subject or claim set")
    check = result["checks"][0]
    subject = {**arguments["subject"], "context": arguments["context"],
               "candidate": arguments["candidate"], "candidate_core_sha256": arguments["candidate"]["sha256"],
               "target_profile": target, "base_program": arguments["base_program"],
               "base_core_sha256": None if arguments["base_program"] is None
                   else arguments["base_program"]["sha256"]}
    checker = check.get("checker", {})
    require(check.get("claim") == "lowering_refinement" and check.get("status") == "proved"
            and check.get("subject") == subject and check.get("profile") == arguments["validation_profile"]
            and check.get("property", {}).get("id") == "lowering_refinement",
            "new installed checker did not prove the exact retained machine subject")
    require(checker.get("method") == "checked_supplied_machine_bytes"
            and checker.get("installation") == installation
            and checker.get("native_selection_sha256") == selection
            and checker.get("native", {}).get("image_sha256") == prover_sha
            and "python" not in checker and checker.get("solver") is None
            and checker.get("auxiliary_checker_sha256") is None,
            "new proof checker differs from the same installed native prover")
    require(check.get("global_safety_proved") is False
            and check.get("execution_authority_granted") is False
            and bool(check.get("assumptions")) and bool(check.get("unproved_obligations")),
            "machine proof erased its explicit scope or limitations")
    return check


def validate_build(build, scenario, context, installation, core_raw, object_raw, final_raw):
    require(build.get("schema") == "hepta.hia.agent.build.v1"
            and build.get("candidate") == scenario["candidate"] and build.get("context") == context
            and build.get("native_artifact") == scenario["build"]["native_artifact"]
            and build.get("backend_profile") == scenario["build"]["backend_profile"]
            and build.get("target_profile") == scenario["build"]["target_profile"]
            and build.get("installation") == installation and build.get("output_kind") == "shared"
            and build.get("foreign_buffer_exports") == [], "retained build has another authority or ABI")
    core_sha, object_sha, final_sha = (pin(value)["sha256"] for value in (core_raw, object_raw, final_raw))
    require(core_sha == scenario["candidate"]["sha256"] == build.get("core_sha256")
            and object_sha == build.get("object_sha256") == build.get("object_artifact", {}).get("sha256")
            and final_sha == build["native_artifact"]["sha256"], "retained Core/object/final bytes differ")
    facts = build.get("native_build", {})
    require(facts.get("core_sha256") == core_sha and facts.get("object_sha256") == object_sha
            and facts.get("artifact_sha256") == final_sha and facts.get("artifact_bytes") == len(final_raw)
            and facts.get("foreign_buffer_exports") == [], "physical build facts differ from read artifacts")
    require(object_raw[:7] == final_raw[:7] == b"\x7fELF\x02\x01\x01",
            "original build did not retain actual ELF object and final image")


def validate_workload(core, workload):
    require(type(core) is dict and len(core.get("functions", [])) == 1,
            "loaded observer accepts the registered single scalar function only")
    fn = core["functions"][0]
    require(fn.get("name") == "transform" and len(fn.get("params", [])) == 1
            and fn["params"][0].get("type") == "u8"
            and fn.get("returns") == ["u8"] and fn.get("effects") == [],
            "candidate changed the registered scalar u8 ABI")
    cases = workload.get("cases", [])
    require(workload.get("schema") == "hepta.hia.agent.workload.v1" and len(cases) == 256
            and workload.get("warmup_iterations") == 0 and workload.get("repetitions") == 1,
            "registered workload is incomplete or has changed repetitions")
    for value, case in enumerate(cases):
        require(case == {"function": "transform", "arguments": [value],
                "expected": {"status": "returned", "values": [(value + 17) & 255]}},
                "registered exhaustive input/expected result differs")
    return fn["name"], cases


def validate_audit(validation, core_raw, object_raw, final_raw):
    require(validation.get("schema") == "hepta.hia.safe-core-machine-validation.v1"
            and validation.get("status") == "smt_validated" and validation.get("ok") is True
            and validation.get("complete") is True
            and validation.get("validation_mode") == "independent_supplied_bytes"
            and validation.get("checker", {}).get("producer_reemission_used") is False,
            "fresh independent supplied-byte audit did not complete")
    subject = validation.get("subject", {})
    require(subject.get("core_sha256") == pin(core_raw)["sha256"]
            and subject.get("object_sha256") == pin(object_raw)["sha256"]
            and subject.get("final_image_sha256") == pin(final_raw)["sha256"]
            and subject.get("entry_symbol") == "transform" and subject.get("foreign_buffer_exports") == [],
            "fresh source audit names different original input bytes")
    expected = (("caller_contract_nonvacuous", "sat"), ("machine_memory_access_bounds", "unsat"),
                ("sysv_stack_alignment_and_preservation", "unsat"),
                ("all_inputs_reach_a_terminal_model_outcome", "unsat"),
                ("core_to_final_image_return_abort_and_caller_bytes", "unsat"))
    require(tuple((row.get("name"), row.get("result")) for row in validation.get("obligations", [])) == expected
            and all(row.get("expected") == row.get("result") for row in validation["obligations"]),
            "fresh source audit omitted or failed an original proof obligation")


def seal_image(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_ARTIFACT, "invalid final ELF extent")
    fd = os.memfd_create("hia-agent-original-final", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        offset = 0
        while offset < len(raw):
            count = os.write(fd, raw[offset:])
            require(count > 0, "sealed original image write stalled")
            offset += count
        fcntl.fcntl(fd, getattr(fcntl, "F_ADD_SEALS", 1033), 15)
        require(fcntl.fcntl(fd, getattr(fcntl, "F_GET_SEALS", 1034)) & 15 == 15
                and os.fstat(fd).st_size == len(raw) and os.pread(fd, len(raw), 0) == raw,
                "kernel did not seal the exact original final image")
        return fd
    except BaseException:
        os.close(fd)
        raise


class OwnedSelfMemory:
    """Open our own read-only kernel memory capability before no-dump admission.

PR_SET_DUMPABLE(0) changes /proc/PID/mem's ordinary file ownership. Keeping an
already opened self descriptor preserves actual memory access without removing
the original no-dump policy. No caller can select a memory file or target PID.
"""
    def __init__(self):
        self.pid = os.getpid()
        self.fd = os.open("/proc/self/mem", os.O_RDONLY | os.O_CLOEXEC)
        self.identity = os.fstat(self.fd)
        try:
            self.check()
        except BaseException:
            os.close(self.fd)
            raise

    def check(self):
        actual = os.fstat(self.fd)
        require(os.getpid() == self.pid
                and os.readlink("/proc/self/fd/" + str(self.fd)) == "/proc/" + str(self.pid) + "/mem"
                and (actual.st_dev, actual.st_ino) == (self.identity.st_dev, self.identity.st_ino)
                and fcntl.fcntl(self.fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY,
                "owned memory capability is no longer this exact process's read-only kernel memory")

    def read(self, address, size):
        self.check()
        raw = os.pread(self.fd, size, address)
        self.check()
        require(len(raw) == size, "actual executable memory read was incomplete")
        return raw

    def close(self):
        os.close(self.fd)


def bind_loaded_image(object_raw, final_raw, export, fd, entry, memory):
    """D4 file/ELF/entry/RX checks, using the preopened owned self-memory FD.

This is the independent observer's explicit adapter, not a changed installed
checker or a monkeypatch of D4. D4 owns ELF parsing, file identity and full RX
range interpretation. The only changed transport is when our mem FD opens.
"""
    from hepta.hia_safe_core_elf import _ELF, bind_final_artifact
    from hepta.hia_safe_core_loaded import _executable_ranges
    from hepta.native_mapping_identity import verify_loaded_symbols
    require(type(memory) is OwnedSelfMemory, "an original owned self-memory capability is required")
    expected = bind_final_artifact(object_raw, final_raw, export)["binding"]
    mapping = verify_loaded_symbols(fd, {export: entry})
    require(mapping["file_bytes"] == len(final_raw), "sealed image extent differs")
    offset = 0
    while offset < len(final_raw):
        chunk = os.pread(fd, min(1 << 20, len(final_raw) - offset), offset)
        require(chunk and chunk == final_raw[offset:offset + len(chunk)], "sealed image bytes differ")
        offset += len(chunk)
    entry_offset = expected["linked_text_file_offset"] + expected["entry_offset"]
    require(mapping["symbols"][export]["file_offset"] == entry_offset,
            "resolved symbol is not the checked ELF entry offset")
    elf = _ELF(final_raw, 3)
    segments = [row for row in elf.segments if row["type"] == 1 and row["flags"] & 1]
    require(len(segments) == 1, "expected one checked executable segment")
    segment = segments[0]
    require(0 < segment["filesz"] <= 65536 + 32, "executable byte range exceeds Safe Core")
    address = ctypes.cast(entry, ctypes.c_void_p).value
    bias = address - expected["linked_text_vaddr"] - expected["entry_offset"]
    start = bias + segment["addr"]
    ranges = _executable_ranges(start, segment["filesz"], segment["offset"], mapping)
    loaded = memory.read(start, segment["filesz"])
    require(loaded == final_raw[segment["offset"]:segment["offset"] + segment["filesz"]],
            "actual executable mapping bytes differ from the checked final image")
    require(mapping == verify_loaded_symbols(fd, {export: entry})
            and ranges == _executable_ranges(start, segment["filesz"], segment["offset"], mapping),
            "loaded mapping changed during observation")
    return {"schema": "hepta.runtime.agent-owned-memory-binding.v1", "image_binding": expected,
        "loaded_mapping": mapping, "executable_ranges": ranges,
        "loaded_executable_sha256": sha256(loaded).hexdigest(), "loaded_executable_bytes": len(loaded),
        "entry_file_offset": entry_offset, "exact_sealed_file_bytes_observed": True,
        "exact_live_executable_bytes_observed": True, "semantic_validation_performed": False,
        "native_function_invoked": False, "whole_language_soundness_proved": False,
        "serialized_evidence_is_authority": False, "memory_opened_before_original_no_dump_policy": True,
        "binding_components": ["hepta.hia_safe_core_elf.bind_final_artifact",
                               "hepta.native_mapping_identity.verify_loaded_symbols",
                               "hepta.hia_safe_core_loaded._executable_ranges"]}


def observe_image(core, object_raw, final_raw, workload, validation):
    """Caller just ran the fresh semantic audit in this same owned process."""
    from hepta.hia_native_differential import _WORKER
    export, cases = validate_workload(core, workload)
    started = time.monotonic()
    fd, memory, library = None, None, None
    report = {"native_wall_limit_seconds": NATIVE_WALL_SECONDS,
              "producer_reemission_used": False, "results": []}
    try:
        fd, memory = seal_image(final_raw), OwnedSelfMemory()
        # Reuse the original reviewed D4 kernel policy unchanged, including
        # no writable opens, process creation, networks or process escape.
        marker = "lib, symbol, word, packed = sys.argv[1:]"
        require(_WORKER.count(marker) == 1, "original native kernel-policy boundary changed")
        prelude = _WORKER.split(marker, 1)[0]
        report["kernel_policy"] = {**pin(prelude.encode()), "source": "hepta/hia_native_differential.py",
                                   "original_policy_unmodified": True}
        exec(compile(prelude, "<D4 original native child policy>", "exec"), {})
        library = ctypes.CDLL("/proc/self/fd/" + str(fd), mode=os.RTLD_LOCAL | os.RTLD_NOW)
        function = getattr(library, export)
        function.argtypes, function.restype = [ctypes.c_uint8], ctypes.c_uint8
        before = bind_loaded_image(object_raw, final_raw, export, fd, function, memory)
        require(before["image_binding"] == validation["image_binding"],
                "fresh semantic checker and actual loaded image differ")
        report["loaded_before"] = before
        for case in cases:
            require(time.monotonic() - started < NATIVE_WALL_SECONDS, "original native wall budget expired")
            observed = {"status": "returned", "values": [int(function(*case["arguments"]))]}
            report["results"].append({"function": export, "arguments": case["arguments"], "observed": observed})
            require(observed == case["expected"], "actual original Agent machine result differs")
        after = bind_loaded_image(object_raw, final_raw, export, fd, function, memory)
        require(before == after, "actual loaded bytes, mapping or entry changed across native calls")
        report["loaded_after"] = after
        report["native_calls"] = len(cases)
        report["complete_registered_workload_observed"] = True
        report["elapsed_seconds"] = time.monotonic() - started
        require(report["elapsed_seconds"] <= NATIVE_WALL_SECONDS, "native observer exceeded original bound")
    finally:
        try:
            if library is not None:
                _ctypes.dlclose(library._handle)
        finally:
            try:
                if fd is not None:
                    os.close(fd)
            finally:
                if memory is not None:
                    memory.close()
    report["library_unloaded_and_owned_fd_closed"] = True
    return report


def audit_child(descriptor_path, descriptor_sha):
    """Fresh proof and native invocation happen only inside this owned child."""
    raw = ordinary(descriptor_path, 4 << 20)
    require(pin(raw)["sha256"] == descriptor_sha, "child descriptor changed")
    descriptor = strict_json(raw)
    require(descriptor.get("observer", {}).get("path") == str(Path(__file__).resolve())
            and pin(ordinary(Path(__file__).resolve(), 4 << 20)) == descriptor["observer"]["pin"],
            "audit child executable changed after independent observer admission")
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True
            and platform.system() == "Linux" and platform.machine() == "x86_64",
            "audit child requires isolated Linux x86-64 Python")
    require(not any(key.startswith(("HEPTA_HIA_", "HIA_TRANSPORT_")) for key in os.environ)
            and not any(key in os.environ for key in ("LD_PRELOAD", "LD_AUDIT", "PYTHONPATH", "PYTHONHOME")),
            "audit child inherited an unbound helper, loader or Python selection")
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    require(type(descriptor.get("proof_profile")) is int and 1 <= descriptor["proof_profile"] <= 6,
            "independent audit must use the actual installed native proof's supported profile")
    source, runtime = Path(descriptor["hepta"]), Path(descriptor["runtime"])
    common = load_runtime(runtime, "hia_native_helper_mcp_integration.py", descriptor["product_runtime"])
    require(subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime),
                "rev-parse", "HEAD"], text=True).strip() == descriptor["product_runtime"],
            "audit child selected another product Runtime checkout")
    require(common.source_identity(source, descriptor["product_hepta"]) == descriptor["hepta_identity"],
            "audit child selected another Hepta source")
    inventory = common.prepare_source_imports([source], Path(descriptor["cache"]))
    # Git's metadata admission may use one lstat thread per host CPU. Apply the
    # original 512 MiB computation cap before checker import and all proof or
    # native work, after the separately identified read-only Git admission.
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_BYTES, MEMORY_BYTES))
    sys.path.insert(0, str(source))
    from hepta.hia_program import verify_program
    from hepta.hia_safe_core import validate_safe_core_artifact
    report = {"schema": CHILD_SCHEMA, "status": "HOLD", "source_imports": inventory,
              "component": "source-bound-independent-audit", "python_checker_in_native_wheel": False,
              "product_hepta": descriptor["product_hepta"], "solver_timeout_ms": SOLVER_TIMEOUT_MS,
              "product_runtime": descriptor["product_runtime"], "observer": descriptor["observer"],
              "proof_profile": descriptor["proof_profile"], "memory_limit_bytes": MEMORY_BYTES,
              "python": {"implementation": platform.python_implementation(), "version": platform.python_version(),
                         "executable": file_pin(Path(sys.executable).resolve(), 512 << 20)},
              "native_wall_seconds": NATIVE_WALL_SECONDS, "producer_reemission_used": False,
              "whole_language_soundness_proved": False, "second_model_turn": False}
    try:
        inputs = {}
        for name, row in descriptor["inputs"].items():
            data = ordinary(row["path"], MAX_ARTIFACT)
            require(pin(data) == row["pin"], "child original artifact bytes changed")
            inputs[name] = data
        core = verify_program(inputs["core"])
        require(core.canonical_bytes == inputs["core"], "issued candidate was not exact canonical Core")
        workload = strict_json(inputs["workload"])
        validate_workload(core.as_dict(), workload)
        validation = validate_safe_core_artifact(core, inputs["object"], inputs["final"],
            timeout_ms=SOLVER_TIMEOUT_MS, query_directory=Path(descriptor["queries"]),
            profile_version=descriptor["proof_profile"])
        validate_audit(validation, inputs["core"], inputs["object"], inputs["final"])
        report["fresh_semantic_validation"] = validation
        report["query_files"] = {path.name: file_pin(path, 16 << 20)
            for path in sorted(Path(descriptor["queries"]).iterdir())}
        report["loaded_execution"] = observe_image(core.as_dict(), inputs["object"], inputs["final"],
                                                   workload, validation)
        report["status"] = "PASS"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    # The original seccomp policy permits stdout, but no writable filesystem
    # opens. The parent owns persistent logs and the resulting evidence file.
    print(encoded(report).decode(), flush=True)
    return 0 if report["status"] == "PASS" else 1


def run_child(command, output, *, cwd, env, wall_seconds=CHILD_WALL_SECONDS, input_bytes=None,
              cleanup_deadline=None):
    """Bound output and own one process group, with a single three-second cleanup."""
    output.mkdir(mode=0o700)
    record = {"argv": list(map(str, command)), "cwd": str(cwd), "wall_limit_seconds": wall_seconds,
              "cleanup_limit_seconds": CLEANUP_SECONDS, "automatic_retry": False, "status": "HOLD"}
    process, input_stream, selector = None, None, selectors.DefaultSelector()
    files = {name: (output / (name + ".raw")).open("xb") for name in ("stdout", "stderr")}
    extents, active = {"stdout": 0, "stderr": 0}, {}
    started = time.monotonic()
    work_deadline = started + wall_seconds
    if cleanup_deadline is not None:
        remaining = max(0, cleanup_deadline - started)
        work_deadline = min(work_deadline, cleanup_deadline - min(0.25, remaining / 2))
        record["shared_cleanup_deadline"] = cleanup_deadline
    try:
        require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL, "child reaping authority is not exclusive")
        if input_bytes is not None:
            (output / "stdin.raw").write_bytes(input_bytes)
            input_stream = (output / "stdin.raw").open("rb")
            record["stdin"] = pin(input_bytes)
        require(time.monotonic() < work_deadline, "audit child original wall deadline expired before launch")
        process = subprocess.Popen(record["argv"], cwd=cwd, env=env,
            stdin=input_stream if input_stream is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        record["pid"] = process.pid
        for name, pipe in (("stdout", process.stdout), ("stderr", process.stderr)):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, name)
            active[name] = pipe
        while True:
            require(time.monotonic() <= work_deadline, "audit child original wall deadline expired")
            for key, _ in selector.select(min(0.02, max(0, work_deadline - time.monotonic()))):
                name = key.data
                data = os.read(key.fileobj.fileno(), 65536)
                if not data:
                    selector.unregister(key.fileobj)
                    active.pop(name)
                    continue
                extents[name] += len(data)
                require(extents[name] <= 4 << 20, "audit child output exceeded bound")
                files[name].write(data)
            terminal = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if terminal is not None and not active:
                record["status"] = "exited"
                break
    except BaseException as exc:
        record["error"] = {"type": type(exc).__name__, "message": str(exc)}
    finally:
        cleanup_started = time.monotonic()
        reap_deadline = cleanup_started + CLEANUP_SECONDS
        if cleanup_deadline is not None:
            reap_deadline = min(reap_deadline, cleanup_deadline)
        record["work_elapsed_seconds"] = cleanup_started - started
        record["cleanup_confirmed"] = process is None
        if process is not None:
            try:
                # WNOWAIT retains the exact child's PID through the one group
                # signal. Never look up and signal a reaped/reused identity.
                os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                    record["group_signal"] = "SIGKILL-before-reap"
                except ProcessLookupError:
                    record["group_signal"] = "group-absent-before-reap"
                record["returncode"] = process.wait(timeout=max(0, reap_deadline - time.monotonic()))
                record["leader_reaped"] = True
                try:
                    os.waitpid(process.pid, os.WNOHANG)
                except ChildProcessError:
                    record["exact_child_echild"] = True
                else:
                    raise ValueError("audit child retained a waitable owner")
                record["cleanup_confirmed"] = True
            except BaseException as exc:
                record["cleanup_error"] = str(exc)
        selector.close()
        if input_stream is not None:
            input_stream.close()
        for pipe in active.values():
            pipe.close()
        if process is not None:
            for stream in (process.stdout, process.stderr):
                if stream is not None and not stream.closed:
                    stream.close()
        for stream in files.values():
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
        record["cleanup_elapsed_seconds"] = time.monotonic() - cleanup_started
        record["streams_complete"] = not active
        record["files"] = {name: file_pin(output / (name + ".raw"), 4 << 20) for name in files}
        save(output / "process.json", record)
    require(record.get("status") == "exited" and record.get("returncode") == 0
            and record.get("cleanup_confirmed") is True and record.get("exact_child_echild") is True
            and record.get("streams_complete") is True and record["files"]["stderr"]["bytes"] == 0
            and record["cleanup_elapsed_seconds"] <= CLEANUP_SECONDS
            and (cleanup_deadline is None or time.monotonic() <= cleanup_deadline),
            "owned audit child did not finish cleanly")
    return record


def observer_call(transport, tool, arguments, schema, records, deadline, persist, domain_result):
    from jsonschema import Draft202012Validator
    require(tool in ("hia_verify", "hia_read"), "loaded observer cannot mutate or emit candidates")
    original = encoded(arguments)
    Draft202012Validator(schema["inputSchema"]).validate(arguments)
    row = {"tool": tool, "arguments": copy.deepcopy(arguments), "responses": []}
    records.append(row)
    persist()  # Retain exact new-key body before its first dispatch.
    operation, old_timeout = None, transport.timeout
    try:
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "loaded observer shared RPC deadline expired")
            transport.timeout = min(old_timeout, remaining)
            response = domain_result(transport.rpc("tools/call", {"name": tool, "arguments": strict_json(original)}))
            row["responses"].append(copy.deepcopy(response))
            persist()
            Draft202012Validator(schema["outputSchema"]).validate(response)
            require(encoded(arguments) == original, "loaded observer changed its original request")
            if response["status"] == "accepted":
                selected = {name: response["operation"][name] for name in ("host", "job_id", "request_sha256")}
                require(operation is None or operation == selected, "same-key replay selected another native job")
                operation = selected
                row["operation"] = selected
                time.sleep(min(0.05, max(0, deadline - time.monotonic())))
                continue
            require(response["status"] == "completed" and time.monotonic() <= deadline,
                    "loaded observer retained a non-completed or late original response")
            return response
    finally:
        transport.timeout = old_timeout


def validate_certificate(raw, evidence, core_raw, object_raw, final_raw):
    require(464 < len(raw) <= 2 << 20 and raw[:8] == b"HIAPRR01",
            "installed prover certificate has another format or extent")
    status, profile, arguments, paths, count = struct.unpack_from("<5Q", raw, 8)
    require(status == 1 and 1 <= profile <= 6 and profile == evidence.get("profile")
            and arguments == 1 and 1 <= paths <= 1024 and count == 5
            and evidence.get("obligations_observed") == 5, "installed prover did not complete five obligations")
    require(raw[80:112] == sha256(core_raw).digest() and raw[112:144] == sha256(object_raw).digest()
            and raw[144:176] == sha256(final_raw).digest(), "installed certificate names different original inputs")
    name_length = struct.unpack_from("<Q", raw, 64)[0]
    require(name_length == 9 and raw[208:217] == b"transform", "installed prover selected another entry")
    cursor = 464
    rows = []
    for _ in range(5):
        require(cursor + 8 <= len(raw), "truncated native obligation extent")
        size = struct.unpack_from("<Q", raw, cursor)[0]
        cursor += 8
        require(80 <= size <= len(raw) - cursor, "truncated native obligation body")
        rows.append(pin(raw[cursor:cursor + size]))
        cursor += size
    require(cursor == len(raw), "native certificate has unconsumed trailing bytes")
    return {"format": "HIAPRR01", "profile": profile, "obligations": rows,
            "input_hashes_rechecked": True, "native_semantic_verdict_source": "new installed hia_verify",
            "observer_does_not_treat_serialized_certificate_as_execution_authority": True}


def close_mcp(transport):
    started = time.monotonic()
    deadline = min(started + CLEANUP_SECONDS, getattr(transport, "cleanup_deadline", started + CLEANUP_SECONDS))
    remaining = max(0, deadline - started)
    grace_deadline = min(started + 1, deadline - min(0.25, remaining / 2))
    row = {"initialize": transport.initialized if hasattr(transport, "initialized") else None,
           "protocol": transport.protocol_records, "cleanup_limit_seconds": CLEANUP_SECONDS,
           "shared_cleanup_deadline": deadline, "status": "HOLD"}
    process = transport.process
    selector = selectors.DefaultSelector()
    tail = bytearray()
    output_eof, tail_truncated, owned = False, False, False
    pending = getattr(transport, "pending_bytes", b"")

    def drain(wait):
        nonlocal output_eof, tail_truncated
        if output_eof:
            time.sleep(min(wait, 0.01))
            return
        for key, _ in selector.select(wait):
            try:
                raw = os.read(key.fd, 65536)
            except BlockingIOError:
                continue
            if not raw:
                selector.unregister(key.fileobj)
                output_eof = True
                return
            room = (4 << 20) - len(tail)
            tail.extend(raw[:room])
            if len(raw) > room:
                tail_truncated = True
                raise ValueError("MCP close tail exceeds original frame capture bound")

    def reap_owned():
        # WNOWAIT keeps the exact direct child owned until its group is
        # signalled. A pipe/capture exception must not skip this cleanup.
        os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        try:
            os.killpg(process.pid, signal.SIGKILL)
            row["group_signal"] = "SIGKILL-before-reap"
        except ProcessLookupError:
            row["group_signal"] = "group-absent-before-reap"
        row["returncode"] = process.wait(timeout=max(0, deadline - time.monotonic()))
        try:
            os.waitpid(process.pid, os.WNOHANG)
        except ChildProcessError:
            row["exact_child_echild"] = True

    try:
        # Establish exact unreaped ownership before any fallible pipe cleanup.
        os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        owned = True
        try:
            require(type(pending) is bytes and len(pending) <= 4 << 20,
                    "bounded original pending MCP bytes required")
            require(process.stdout is not None, "actual MCP stdout pipe is required")
            os.set_blocking(process.stdout.fileno(), False)
            selector.register(process.stdout, selectors.EVENT_READ)
            if process.stdin is not None and not process.stdin.closed:
                try:
                    process.stdin.close()
                except OSError as exc:
                    row["stdin_close_error"] = str(exc)
            while time.monotonic() < grace_deadline:
                drain(min(0.02, max(0, grace_deadline - time.monotonic())))
                if os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                    break
        finally:
            reap_owned()
        while not output_eof and time.monotonic() < deadline:
            drain(min(0.02, max(0, deadline - time.monotonic())))
        extent = os.fstat(transport.stderr_file.fileno()).st_size
        require(extent <= 1 << 20, "MCP stderr exceeds bound")
        raw = os.pread(transport.stderr_file.fileno(), extent + 1, 0)
        require(len(raw) == extent, "MCP stderr read is incomplete")
        row["stderr"] = pin(raw)
        if raw:
            import base64
            row["stderr_base64"] = base64.b64encode(raw).decode("ascii")
        require(row.get("returncode") == 0 and row.get("exact_child_echild") is True
                and row["stderr"]["bytes"] == 0 and time.monotonic() <= deadline,
                "original MCP service did not terminate cleanly in its cleanup budget")
        require(output_eof and not tail and not tail_truncated and not pending.strip(),
                "unconsumed or incomplete MCP output remains; original outcome is unresolved")
        row["status"] = "PASS"
    except BaseException as exc:
        row["error"] = {"type": type(exc).__name__, "message": str(exc)}
    finally:
        if owned and process.returncode is None:
            try:
                reap_owned()
            except BaseException as exc:
                row["reap_error"] = {"type": type(exc).__name__, "message": str(exc)}
                row["status"] = "HOLD"
        selector.close()
        row["output_eof"] = output_eof
        row["stdout_tail"] = pin(bytes(tail))
        row["stdout_tail_truncated"] = tail_truncated
        row["pending_protocol_bytes"] = len(pending) if type(pending) is bytes else None
        if tail or (type(pending) is bytes and pending):
            import base64
            if tail:
                row["stdout_tail_base64"] = base64.b64encode(tail).decode("ascii")
            if type(pending) is bytes and pending:
                row["pending_stdout_base64"] = base64.b64encode(pending).decode("ascii")
        try:
            if process.stdout is not None:
                process.stdout.close()
        except OSError as exc:
            row["stdout_close_error"] = str(exc)
            row["status"] = "HOLD"
        try:
            transport.stderr_file.close()
        except OSError as exc:
            row["stderr_close_error"] = str(exc)
            row["status"] = "HOLD"
    row["elapsed_seconds"] = time.monotonic() - started
    return row


class NativeJobs:
    def __init__(self, config, installation, binding, consumer, public, output, environment, deadline):
        self.config, self.installation, self.binding = config, installation, binding
        self.consumer, self.public, self.output, self.environment = consumer, public, output, environment
        self.target = config["hosts"][consumer.HOST]["ssh_target"]
        self.deadline, self.sequence = deadline, 0
        self.cleanup_deadline = None
        self.before = self.inventory()
        self.commands, self.observations = [], {}

    def inventory(self, *, deadline=None):
        deadline = self.deadline if deadline is None else deadline
        require(time.monotonic() < deadline, "native job inventory deadline expired")
        directory = Path(self.config["state_dir"]) / "jobs"
        require(directory.is_dir() and not directory.is_symlink(), "original job namespace is unavailable")
        paths = sorted(directory.iterdir())
        require(len(paths) <= 4096 and all(path.suffix == ".json" for path in paths),
                "original native job inventory is incomplete")
        result = {}
        for path in paths:
            require(time.monotonic() < deadline, "native job inventory deadline expired")
            raw = ordinary(path, 4 << 20)
            row = strict_json(raw)
            query = self.consumer.job_query(row, self.config, self.installation, self.target)
            require(path.name == query["job_id"] + ".json", "native job filename differs")
            result[path.name] = {"pin": pin(raw), "record": row, "query": query}
        require(time.monotonic() < deadline, "native job inventory deadline expired")
        return result

    def control(self, role, query, *, cancel=False, cleanup=False):
        deadline = self.cleanup_deadline if cleanup else self.deadline
        require(deadline is not None and time.monotonic() < deadline,
                "loaded observer job observation deadline expired")
        directory = Path(self.binding["controller_directory"])
        require(file_pin(directory / role, 2 << 20) == self.binding["roles"][role],
                "installed job-control image changed")
        frame = self.consumer.observation_frame(query)
        if cancel:
            images = [ordinary(directory / name, 1 << 20) for name in ("hia-worker-prepare", "hia-job-receipt")]
            require(all(pin(raw) == self.binding["roles"][name] for name, raw in
                        zip(("hia-worker-prepare", "hia-job-receipt"), images)), "job cancellation authority changed")
            frame = self.consumer.cancellation_frame(query, *images)
        remaining = min(15, deadline - time.monotonic())
        require(remaining > 0, "loaded observer job observation deadline expired")
        self.sequence += 1
        folder = self.output / ("native-control-" + str(self.sequence))
        try:
            run_child([directory / role], folder, cwd=self.output,
                env={**self.environment, "PATH": "", "LANG": "C", "LC_ALL": "C"},
                wall_seconds=remaining, input_bytes=frame, cleanup_deadline=deadline)
        finally:
            # A timed-out/cancelled attempt remains part of the original cost
            # and custody record, even when no successful value was returned.
            if (folder / "process.json").is_file():
                self.commands.append(strict_json(ordinary(folder / "process.json", 4 << 20)))
        value = strict_json(ordinary(folder / "stdout.raw", 4 << 20))
        require(value.get("job_id") == query["job_id"], "installed control observed another native job")
        return value

    def reconcile(self, arguments, operation=None):
        after = self.inventory()
        require(all(name in after and after[name]["pin"] == row["pin"] for name, row in self.before.items()),
                "loaded observer changed or removed an original Agent job")
        selected_key = "hia-agent-" + pin(encoded({"tool": "hia_verify", "key": arguments["request_key"]}))["sha256"]
        proofs = []
        for name in sorted(set(after) - set(self.before)):
            row = after[name]
            query = row["query"]
            observed = self.control("hia-job-observation", query)
            self.public.validate_observation(observed, query["job_id"])
            remote = Path(query["job_dir"])
            request = strict_json(ordinary(remote / "request.json", 4 << 20))
            require(all(request.get(key) == value for key, value in query.items()), "new job request binding differs")
            terminal_raw = ordinary(remote / "exit.json", 4 << 20)
            witness = strict_json(ordinary(remote / "exit.witness.json", 4 << 20))
            terminal = self.public.validate_witness(request, terminal_raw, witness, query["job_id"])
            require(terminal["exit_code"] == observed["exit_code"] == 0
                    and observed.get("automatic_retry") is False, "new installed observer job did not finish successfully")
            row.update(observed=observed, terminal=pin(terminal_raw), witness=witness)
            self.observations[name] = row
            if row["record"]["idempotency_key"] == selected_key:
                proofs.append(row)
        require(len(proofs) == 1, "new-key proof did not create exactly one distinct native job")
        proof = proofs[0]
        if operation is not None:
            require(operation == {"host": proof["record"]["host"], "job_id": proof["query"]["job_id"],
                    "request_sha256": proof["record"]["request_digest"]}, "accepted proof selected another job")
        return proof

    def cancel_owned_pending(self, records, *, deadline):
        # Only explicitly returned accepted operations are cancellation owners.
        # Never cancel an unrelated historical or concurrently created job.
        owners = {row["operation"]["job_id"] for row in records if "operation" in row}
        self.cleanup_deadline = deadline if self.cleanup_deadline is None else min(self.cleanup_deadline, deadline)
        errors = []
        for name, row in self.inventory(deadline=self.cleanup_deadline).items():
            if name in self.before or row["query"]["job_id"] not in owners:
                continue
            try:
                value = self.control("hia-job-observation", row["query"], cleanup=True)
                if value.get("terminal_publication_confirmed") is not True:
                    value = self.control("hia-job-cancel", row["query"], cancel=True, cleanup=True)
                require(value.get("terminal_publication_confirmed") is True,
                        "owned new native job still lacks its terminal")
            except BaseException as exc:
                errors.append(name + ": " + str(exc))
        return errors


def consume(args):
    os.umask(0o077)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True and os.geteuid() != 0
            and platform.system() == "Linux" and platform.machine() == "x86_64",
            "loaded observer requires non-root Linux x86-64 Python -I -B")
    runtime, source, parent_path = (path.resolve(strict=True) for path in
                                  (args.runtime_source, args.hepta, args.agent_report))
    observer = Path(__file__).resolve().parents[1]
    output = args.output.absolute()
    require(not output.exists() and all(not output.is_relative_to(root)
            for root in (runtime, source, observer, parent_path.parent)),
            "loaded observer output must be fresh and outside source and parent evidence")
    output.mkdir(parents=True, mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    started, deadline = time.monotonic(), time.monotonic() + OBSERVER_RPC_SECONDS
    report = {"schema": SCHEMA, "status": "HOLD", "checks": {}, "rpc_calls": [], "artifacts": {},
              "cleanup_errors": [], "actor": "observer", "second_model_turn": False,
              "product_runtime": args.expected_runtime_source, "product_hepta": args.expected_hepta_source,
              "observer_source": args.expected_observer_source,
              "budget": {"observer_work_seconds": OBSERVER_RPC_SECONDS, "solver_timeout_ms": SOLVER_TIMEOUT_MS,
                         "native_wall_seconds": NATIVE_WALL_SECONDS, "owned_cleanup_seconds": CLEANUP_SECONDS},
              "claims": {"agent_candidate_live_loaded_memory_bytes_proved": False,
                         "whole_language_soundness_proved": False, "held_out_maintenance_qualified": False,
                         "ndu_advantage_qualified": False, "python_checker_in_native_wheel": False,
                         "new_model_turn": False, "candidate_reemitted": False}}
    captured, transport, jobs, binding, parent = {}, None, None, None, None
    def persist():
        report["elapsed_seconds"] = time.monotonic() - started
        save(output / "report.json", report)
    def keep(path, maximum=64 << 20):
        path = Path(path)
        raw = ordinary(path, maximum)
        identity = pin(raw)
        require(str(path) not in captured or captured[str(path)] == identity, "previously captured input changed")
        captured[str(path)] = identity
        return raw
    def unchanged():
        for path, expected in {**(parent or {}).get("captured_inputs", {}), **captured}.items():
            require(file_pin(path) == expected, "original captured input changed: " + path)
        require(common.source_identity(runtime, args.expected_runtime_source) == report["sources"]["runtime"]
                and common.source_identity(source, args.expected_hepta_source) == report["sources"]["hepta"],
                "original product source identity changed")
        require(subprocess.check_output(["git", "--no-replace-objects", "-C", str(observer),
                    "rev-parse", "HEAD"], text=True).strip() == args.expected_observer_source,
                "independent observer checkout changed")
    def close_transport(*, cleanup_deadline=None):
        nonlocal transport
        if transport is not None:
            current, transport = transport, None
            current.cleanup_deadline = deadline if cleanup_deadline is None else cleanup_deadline
            report["transport"] = current.close()
            persist()
            require(report["transport"]["status"] == "PASS", "original MCP service cleanup remains unresolved")
    def interrupted(_number, _frame):
        raise InterruptedError("loaded observer interrupted")
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, interrupted)
    try:
        persist()
        own = keep(Path(__file__).resolve(), 4 << 20)
        require(re.fullmatch(r"[0-9a-f]{40}", args.expected_observer_source) is not None
                and subprocess.check_output(["git", "--no-replace-objects", "-C", str(observer),
                    "rev-parse", "HEAD"], text=True).strip() == args.expected_observer_source
                and own == subprocess.check_output(["git", "--no-replace-objects", "-C", str(observer),
                    "show", args.expected_observer_source + ":tests/hia_current_native_agent_loaded.py"]),
                "independent observer executable differs from its separately selected commit")
        report["observer"] = {"root": str(observer), "commit": args.expected_observer_source,
            "tree": subprocess.check_output(["git", "--no-replace-objects", "-C", str(observer),
                        "rev-parse", "HEAD^{tree}"], text=True).strip(), "executable": pin(own)}
        common = load_runtime(runtime, "hia_native_helper_mcp_integration.py", args.expected_runtime_source)
        fresh = load_runtime(runtime, "hia_current_native_agent.py", args.expected_runtime_source)
        consumer = load_runtime(runtime, "hia_current_native_acceptance.py", args.expected_runtime_source)
        public = load_runtime(runtime, "hia_installed_public_jobs_integration.py", args.expected_runtime_source)
        campaign = load_runtime(runtime, "hia_current_native_campaign.py", args.expected_runtime_source)
        lifecycle = load_runtime(runtime, "hia_current_native_lifecycle.py", args.expected_runtime_source)
        report["sources"] = {"runtime": common.source_identity(runtime, args.expected_runtime_source),
                             "hepta": common.source_identity(source, args.expected_hepta_source)}
        report["source_imports"] = common.prepare_source_imports([source, runtime], private / "import-cache")
        sys.path.insert(0, str(source))
        from tools.hia_agent_native_transport import MCPStdio
        from jsonschema import Draft202012Validator
        class OwnedMCP(MCPStdio):
            def close(self):
                if not hasattr(self, "loaded_close_record"):
                    self.loaded_close_record = close_mcp(self)
                    report.setdefault("transport_sessions", []).append(self.loaded_close_record)
                    persist()
                return self.loaded_close_record
        parent_raw = keep(parent_path, 64 << 20)
        require(pin(parent_raw)["sha256"] == args.agent_report_sha256, "actual Agent parent digest differs")
        parent = validate_agent_parent(strict_json(parent_raw), report["sources"])
        report["parent"] = {"path": str(parent_path), **pin(parent_raw)}
        unchanged()
        descriptor_raw = keep(parent_path.parent / "private/proxy-descriptor.json", 1 << 20)
        descriptor = strict_json(descriptor_raw)
        require(descriptor == parent["descriptor"], "Agent's actual service descriptor differs")
        task_raw = keep(parent_path.parent / "task.json", 4 << 20)
        require(pin(task_raw) == parent["task"], "original complete registered task changed")
        task = strict_json(task_raw)
        require(task["budget"]["max_native_wall_ms"] == NATIVE_WALL_SECONDS * 1000
                and task["budget"]["max_memory_bytes"] == str(MEMORY_BYTES), "original native bounds differ")
        calls = fresh.wire_calls(keep(parent_path.parent / "proxy/client.raw", fresh.WIRE_LIMIT),
                                keep(parent_path.parent / "proxy/native.raw", fresh.WIRE_LIMIT), descriptor)
        from collections import Counter
        require(Counter(encoded(row) for row in calls) == Counter(encoded(row) for row in parent["agent"]["calls"]),
                "parent model events differ from the original native wire")
        catalog_raw = keep(source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 1 << 20)
        catalog_sha = pin(catalog_raw)["sha256"]
        require(descriptor["catalog_sha256"] == task["catalog_sha256"] == catalog_sha,
                "original Agent selected another catalog")
        tools = {row["name"]: row for row in strict_json(catalog_raw)["tools"]}
        for row in calls:
            Draft202012Validator(tools[row["tool"]]["inputSchema"]).validate(row["arguments"])
            Draft202012Validator(tools[row["tool"]]["outputSchema"]).validate(row["response"])
        scenario = fresh.verify_scenario(calls, descriptor)
        task_binding = fresh.verify_task_binding(calls, task, scenario)
        require(scenario == parent["scenario"] and task_binding == parent["task_binding"],
                "reconstructed original Agent scenario differs")
        report["scenario"], report["task_binding"] = scenario, task_binding
        acceptance_path = Path(parent["parent"]["path"])
        acceptance_raw = keep(acceptance_path)
        require(pin(acceptance_raw) == {key: parent["parent"][key] for key in ("bytes", "sha256")},
                "original installed acceptance report changed")
        acceptance = lifecycle.validate_parent(strict_json(acceptance_raw),
                                                args.expected_runtime_source, args.expected_hepta_source)
        campaign.acceptance_parent(acceptance, report["sources"], catalog_sha)
        source_admission = campaign.select_source(runtime, args.expected_runtime_source)
        selected_pin = validate_source_admission(source_admission, parent, report["sources"],
            keep(runtime / campaign.CONTRACT, 1 << 20))
        report["source_admission"] = source_admission
        report["catalogs"] = campaign.catalogs(selected_pin, catalog_raw,
            keep(runtime / "src/mcp/hia_tool_catalog.json", 1 << 20),
            keep(runtime / "deploy/contracts/hepta-hia-agent-native-v1.json", 1 << 20))
        installation = acceptance_path.parent / "private/native-installation"
        base = strict_json(keep(acceptance_path.parent / "private/input-runtime-config.json", 1 << 20))
        _, original_config, manifest, binding = public.installed_binding(installation, base, catalog_raw)
        require(binding == parent["installed_binding"] == acceptance["installed_binding"],
                "Agent installation differs from original physical installed roles")
        report["installed_binding"] = binding
        config_path = parent_path.parent / "private/runtime-config.json"
        config_raw = keep(config_path, 1 << 20)
        config = strict_json(config_raw)
        require({key: value for key, value in config.items() if key != "state_dir"}
                == {key: value for key, value in original_config.items() if key != "state_dir"}
                and config["state_dir"] == str(parent_path.parent / "private/controller-state")
                and config["hia_worker"]["timeout_seconds"] == 120,
                "original Agent changed installed authority or original worker deadline")
        selected = acceptance["distribution_inputs"][0]
        depot = Path(selected["depot"])
        service = depot / "hia-mcp-service"
        command = [str(service), str(config_path), pin(config_raw)["sha256"],
                   str(manifest), binding["controller_manifest_sha256"]]
        require(descriptor["command"] == command and descriptor["cwd"] == str(source)
                and descriptor["service"] == pin(keep(service))
                and descriptor["bound_inputs"] == {str(config_path): pin(config_raw),
                    str(manifest): pin(keep(manifest, 1 << 20))}, "new observer selected another actual service")
        require(file_pin(selected["package"]) == {"bytes": parent["captured_inputs"][selected["package"]]["bytes"],
                "sha256": selected["package_sha256"]}, "same installed package bytes changed")
        for name, expected in selected["members"].items():
            require(file_pin(depot / name) == expected, "same installed package member changed: " + name)
        require({path.name for path in depot.iterdir()} == set(selected["members"]), "native depot inventory changed")
        prover = pin(keep(depot / "hia-safe-core-prove"))
        require(prover == selected["members"]["hia-safe-core-prove"], "installed independent prover changed")
        installed = {name: config["hia_worker"][name] for name in
                     ("worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_sha256")}
        arguments, selection = proof_request(calls, scenario, task_binding, descriptor,
            descriptor["request_prefix"] + "observer-loaded-proof-" + os.urandom(12).hex())
        report["installed_proof"] = {"request": arguments, "prover": prover, "actor": "observer",
                                     "same_context_and_remaining_budget": True}
        environment = descriptor["environment"]
        jobs = NativeJobs(config, installation, binding, consumer, public, output, environment, deadline)
        report["original_jobs"] = {name: row["pin"] for name, row in jobs.before.items()}
        persist()
        transport = OwnedMCP(command, cwd=source, env=environment,
                             timeout=max(0.01, deadline - time.monotonic()))
        def call(tool, value):
            return observer_call(transport, tool, value, tools[tool], report["rpc_calls"],
                                 deadline, persist, fresh.domain_result)
        response = call("hia_verify", arguments)
        report["installed_proof"]["response"] = response
        check = validate_native_proof(response, arguments, installed, scenario["build"]["target_profile"],
                                      selection, prover["sha256"])
        def read(name, reference):
            raw = fresh.observer_read_artifact(call, reference, catalog_sha)
            path = output / name
            with path.open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            report["artifacts"][name] = {"reference": reference, **pin(raw)}
            keep(path)
            persist()
            return raw
        core_raw = read("candidate.core.json", scenario["candidate"])
        build_raw = read("build.json", scenario["build"]["build_receipt"])
        build = strict_json(build_raw)
        object_raw = read("candidate.o", build["object_artifact"])
        final_raw = read("candidate.so", scenario["build"]["native_artifact"])
        validate_build(build, scenario, task_binding["context"], installed, core_raw, object_raw, final_raw)
        validate_workload(strict_json(core_raw), task["workload"])
        require(build.get("signatures") == {"transform": {"params": ["u8"], "returns": ["u8"]}},
                "actual original build signature differs from registered ABI")
        receipt = strict_json(read("fresh-verification.json", response["result"]["verification_receipt"]))
        require(receipt.get("schema") == "hepta.hia.agent.verification.v1"
                and receipt.get("checks") == response["result"]["checks"]
                and receipt.get("candidate") == scenario["candidate"] and receipt.get("subject") == arguments["subject"]
                and receipt.get("context") == arguments["context"] and receipt.get("installation") == installed
                and receipt.get("validation_profile") == arguments["validation_profile"], "new proof receipt binding differs")
        evidence = strict_json(read("fresh-machine-evidence.json", check["evidence_artifact"]))
        require(evidence.get("method") == "checked_supplied_machine_bytes"
                and evidence.get("core_sha256") == pin(core_raw)["sha256"]
                and evidence.get("object_sha256") == pin(object_raw)["sha256"]
                and evidence.get("final_sha256") == pin(final_raw)["sha256"],
                "new installed machine evidence belongs to another input triple")
        certificate = read("fresh-machine-certificate.bin", evidence["certificate"])
        report["installed_proof"]["certificate"] = validate_certificate(certificate, evidence,
                                                                       core_raw, object_raw, final_raw)
        read("fresh-machine-assumptions.json", check["assumptions_artifact"])
        close_transport()
        report["installed_proof"]["native_job"] = jobs.reconcile(arguments,
            report["rpc_calls"][0].get("operation"))
        report["checks"]["new_installed_native_proof_of_same_original_artifacts"] = True
        workload_path = output / "complete-workload.json"
        save(workload_path, task["workload"])
        child_descriptor = {"hepta": str(source), "runtime": str(runtime),
            "product_runtime": args.expected_runtime_source, "product_hepta": args.expected_hepta_source,
            "hepta_identity": report["sources"]["hepta"], "cache": str(private / "child-import-cache"),
            "queries": str(output / "independent-queries"), "proof_profile": evidence["profile"],
            "observer": {"path": str(Path(__file__).resolve()), "pin": pin(own),
                         "commit": args.expected_observer_source},
            "inputs": {name: {"path": str(path), "pin": pin(keep(path))} for name, path in
                       (("core", output / "candidate.core.json"), ("object", output / "candidate.o"),
                        ("final", output / "candidate.so"), ("workload", workload_path))}}
        child_path = private / "child.json"
        save(child_path, child_descriptor)
        child_raw = keep(child_path)
        child_environment = {key: value for key, value in common.clean_environment().items()
            if key not in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH")
            and not key.startswith(("HIA_LOCAL_MCP_", "HEPTA_RUNTIME_WORKER_", "HEPTA_EFFECT_OWNER_"))}
        remaining = min(CHILD_WALL_SECONDS, deadline - time.monotonic())
        require(remaining > 0, "loaded observer has no original time left for native observation")
        child_process = run_child([sys.executable, "-I", "-B", Path(__file__).resolve(), "--audit-child",
            child_path, pin(child_raw)["sha256"]], output / "audit-process", cwd=private,
            env=child_environment, wall_seconds=remaining)
        report["audit_process"] = child_process
        child = strict_json(ordinary(output / "audit-process/stdout.raw", 4 << 20))
        require(child.get("schema") == CHILD_SCHEMA and child.get("status") == "PASS"
                and child.get("product_hepta") == args.expected_hepta_source
                and child.get("product_runtime") == args.expected_runtime_source
                and child.get("observer") == child_descriptor["observer"]
                and child.get("proof_profile") == evidence["profile"]
                and child.get("producer_reemission_used") is False
                and child.get("python_checker_in_native_wheel") is False,
                "independent source audit or actual loaded observation did not complete")
        validate_audit(child["fresh_semantic_validation"], core_raw, object_raw, final_raw)
        queries = child.get("query_files", {})
        query_directory = output / "independent-queries"
        require(type(queries) is dict and queries and {path.name for path in query_directory.iterdir()} == set(queries),
                "source audit's complete retained query inventory differs")
        for name, expected in queries.items():
            require(Path(name).name == name and file_pin(query_directory / name, 16 << 20) == expected,
                    "source audit's retained query/result bytes differ")
            keep(query_directory / name, 16 << 20)
        for row in child["fresh_semantic_validation"]["obligations"]:
            require(row["query_file"] in queries and queries[row["query_file"]]["sha256"] == row["query_sha256"],
                    "source audit obligation names another retained query")
        loaded = child["loaded_execution"]
        require(loaded["native_calls"] == 256 and loaded["complete_registered_workload_observed"] is True
                and loaded["loaded_before"] == loaded["loaded_after"]
                and loaded["loaded_before"]["exact_live_executable_bytes_observed"] is True
                and loaded["loaded_before"]["exact_sealed_file_bytes_observed"] is True
                and loaded["loaded_before"]["image_binding"] == child["fresh_semantic_validation"]["image_binding"]
                and loaded["library_unloaded_and_owned_fd_closed"] is True,
                "original candidate has no complete live-byte custody across all 256 calls")
        require(loaded["results"] == [{"function": row["function"], "arguments": row["arguments"],
                "observed": row["expected"]} for row in task["workload"]["cases"]], "actual loaded result set differs")
        report["independent_audit"] = child
        require(public.installed_binding(installation, base, catalog_raw)[3] == binding,
                "original installed roles changed during loaded observation")
        unchanged()
        require(time.monotonic() <= deadline, "loaded observer original complete work deadline expired")
        report["checks"].update(fresh_source_bound_semantic_audit=True,
            complete_actual_rx_bytes_observed_before_and_after=True,
            all_256_registered_inputs_executed_on_original_agent_image=True,
            product_runtime_and_observer_source_authorities_separate=True)
        report["claims"]["agent_candidate_live_loaded_memory_bytes_proved"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        cleanup_started = time.monotonic()
        cleanup_deadline = min(deadline + CLEANUP_SECONDS, cleanup_started + CLEANUP_SECONDS)
        for number in (signal.SIGTERM, signal.SIGINT):
            signal.signal(number, signal.SIG_IGN)
        try:
            close_transport(cleanup_deadline=cleanup_deadline)
        except BaseException as exc:
            report["cleanup_errors"].append("MCP service: " + str(exc))
        if jobs is not None:
            if report["status"] != "PASS":
                try:
                    report["cleanup_errors"].extend(jobs.cancel_owned_pending(report["rpc_calls"],
                                                                              deadline=cleanup_deadline))
                except BaseException as exc:
                    report["cleanup_errors"].append("new native jobs: " + str(exc))
            report["native_jobs"] = jobs.observations
            report["native_control_commands"] = jobs.commands
        report["cleanup"] = {"limit_seconds": CLEANUP_SECONDS,
            "shared_deadline": cleanup_deadline, "elapsed_seconds": time.monotonic() - cleanup_started}
        if time.monotonic() > cleanup_deadline:
            report["cleanup_errors"].append("shared original cleanup deadline expired")
        if report["cleanup_errors"]:
            report["status"] = "HOLD"
            report["claims"]["agent_candidate_live_loaded_memory_bytes_proved"] = False
        report["captured_inputs"] = captured
        report["cost_accounting"] = {"actor": "observer", "model_turns": 0,
            "wall_seconds": time.monotonic() - started, "rpc_attempts": sum(len(row["responses"])
                for row in report["rpc_calls"]), "native_control_invocations": 0 if jobs is None else len(jobs.commands),
            "monetary_cost": None, "cost_not_added_to_model_usage": True}
        persist()
    print(encoded({"status": report["status"], "report": str(output / "report.json"),
                   "checks": report["checks"]}).decode())
    return 0 if report["status"] == "PASS" else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-source", type=Path, required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--expected-hepta-source", required=True)
    parser.add_argument("--expected-observer-source", required=True)
    parser.add_argument("--agent-report", type=Path, required=True)
    parser.add_argument("--agent-report-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    return consume(args)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--audit-child":
        raise SystemExit(audit_child(sys.argv[2], sys.argv[3]))
    raise SystemExit(main())
