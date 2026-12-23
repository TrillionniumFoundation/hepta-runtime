# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Unregistered, single-use host adapter for the fixed v412 HIA image.

This is host code, not HIA semantics or a new Runtime supervisor. An authorized
Runtime process job owns this process and its one child. Only a fresh event/
directory is written. No checkpoint path is opened for writing. The native
program checks saved outputs and restores an owned buffer; it evaluates no model.
"""
from pathlib import Path
import builtins
import hashlib
import json
import os
import platform
import resource
import stat
import struct
import subprocess
import sys
import time
import traceback
import types

PROFILE = "hepta.weight.saved-output-owned.v1"
REQUEST_SCHEMA = "hepta.weight.saved-output-host-request.v1"
BUNDLE_SCHEMA = "hepta.weight.saved-output-host-bundle.v1"
CONTEXT_SCHEMA = "hepta.weight.saved-output-host-context.v1"
CUSTODY_SCHEMA = "hepta.weight.saved-output-packet-custody.v1"
PREFIX = "qualification/weight_saved_output_v1/"
KERNEL_PATH = "src/mcp/weight_saved_output/w3a_saved_output_transaction_v1.hepta"
ABI_PATH = "src/mcp/weight_saved_output/ABI.v1.json"
SOURCE_BYTES, OUTPUT_BYTES, WORKSPACE_BYTES = 28800, 30220, 9988
IMAGE = {"bytes": 28475, "sha256": "92d0a1cff44b0e1e03b7f023c7311b9c19276f807d4de9fc279531b315ae5f74"}
FIXED_ORIGINALS = {
    KERNEL_PATH: (35464, "9f0488e204838c4703f738a7e79068cc834faf82b76e116a194d09ae058f9799"),
    PREFIX + "native_observer.py": (12894, "30631a94ca7b951d61bb9993172e63efe85b47bab5394f35473a51b3ebd225d8"),
    PREFIX + "qualified_v412.image.bin": (28475, IMAGE["sha256"]),
    PREFIX + "reference.py": (4912, "19fa6a8a66d44350e2307ff30a2009d37a6f4a58b5ab6ce26526c8c993f4d370"),
    PREFIX + "verify_buffers.py": (5766, "1ac22c17f3fc5a6053a48f176e4c8f64eb04f923e7fb55a953c2d934fbfc037a"),
}
BUNDLE_FILES = set(FIXED_ORIGINALS) | {ABI_PATH, PREFIX + "bridge_once.py", PREFIX + "contract.py"}
IDENTITY = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
            "st_size", "st_mtime_ns", "st_ctime_ns")
MAX_JSON = 4 << 20
MAX_CONTEXT_FILES = 4096
MAX_CONTEXT_BYTES = 2 << 30
MAX_CONTEXT_FILE = 512 << 20
CHILD_WALL_SECONDS = 20
EVENT_LIMITS = {"cpu_seconds": 120, "address_bytes": 768 << 20,
                "stack_bytes": 8 << 20, "file_bytes": 16 << 20, "open_files": 64,
                "cpu_affinity_count": 1, "child_wall_seconds": CHILD_WALL_SECONDS}


def need(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def valid_sha(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))


def identity(value):
    return {key: int(getattr(value, key)) for key in IDENTITY}


def canonical(path):
    path = Path(path)
    need(path.is_absolute() and path == path.resolve(strict=True), "ABSOLUTE_CANONICAL_PATH")
    for item in (path, *path.parents):
        need(not stat.S_ISLNK(item.lstat().st_mode), "NO_SYMLINK_COMPONENT")
    return path


def read_stable(path, cap, *, keep=True, single=True):
    path = canonical(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and (not single or before.st_nlink == 1)
         and 0 <= before.st_size <= cap, "REGULAR_BOUNDED_FILE")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    digest = hashlib.sha256()
    parts, count = [], 0
    try:
        need(identity(os.fstat(fd)) == identity(before), "OPEN_IDENTITY")
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            count += len(block)
            need(count <= cap, "READ_LIMIT")
            digest.update(block)
            if keep:
                parts.append(block)
        need(count == before.st_size and identity(before) == identity(os.fstat(fd))
             == identity(path.lstat()), "FILE_CHANGED_DURING_READ")
    finally:
        os.close(fd)
    return (b"".join(parts) if keep else None), {
        "path": str(path), "bytes": count, "sha256": digest.hexdigest(), "identity": identity(before)}


def pin_matches(actual, expected):
    need(type(expected) is dict and type(expected.get("bytes")) is int
         and valid_sha(expected.get("sha256")), "EXACT_PIN_FIELDS")
    need(actual["bytes"] == expected["bytes"] and actual["sha256"] == expected["sha256"],
         "COMPLETE_BYTES_AND_SHA")


def save(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        remaining = memoryview(raw)
        while remaining:
            count = os.write(fd, remaining)
            need(count > 0, "SHORT_WRITE")
            remaining = remaining[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    reread, pin = read_stable(path, max(1, len(raw)))
    need(reread == raw, "COMPLETE_WRITE_READBACK")
    return pin


def save_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    need(len(raw) <= MAX_JSON, "JSON_OUTPUT_LIMIT")
    return save(path, raw)


def load_bundle(expected_sha):
    script = canonical(Path(__file__))
    root = script.parents[2]
    need(script == root / PREFIX / "bridge_once.py", "REPOSITORY_PLACEMENT")
    raw, receipt = read_stable(root / PREFIX / "BUNDLE.json", 65536)
    need(sha(raw) == expected_sha, "BUNDLE_EXPECTED_SHA")
    bundle = parse(raw)
    need(type(bundle) is dict and set(bundle) == {"schema", "profile", "files"}
         and bundle["schema"] == BUNDLE_SCHEMA and bundle["profile"] == PROFILE
         and type(bundle["files"]) is dict and set(bundle["files"]) == BUNDLE_FILES,
         "EXACT_BUNDLE")
    data, pins = {}, {}
    for name in sorted(BUNDLE_FILES):
        expected = bundle["files"][name]
        need(set(expected) == {"bytes", "sha256"}, "EXACT_BUNDLE_PIN")
        raw_file, observed = read_stable(root / name, 128 << 10)
        pin_matches(observed, expected)
        if name in FIXED_ORIGINALS:
            size, digest = FIXED_ORIGINALS[name]
            need((len(raw_file), sha(raw_file)) == (size, digest), "FIXED_HISTORICAL_IMPLEMENTATION")
        data[name], pins[name] = raw_file, observed
    abi = parse(data[ABI_PATH])
    need(abi["profile"] == PROFILE and abi["abi_version"] == 1
         and abi["execution"]["registered_mcp_execution"] is False
         and abi["scope"]["full_quality_established"] is False
         and abi["scope"]["automatic_adoption"] is False, "FIXED_SCOPE")
    return root, data, {"manifest": receipt, "files": pins}


def load_helpers(data, root):
    """Execute only pinned host-source bytes, with an exact local contract import."""
    contract = types.ModuleType("contract")
    cpath = root / PREFIX / "contract.py"
    exec(compile(data[PREFIX + "contract.py"], str(cpath), "exec"), contract.__dict__)
    original_import = builtins.__import__

    def imports(name, globals=None, locals=None, fromlist=(), level=0):
        need(level == 0 and name in ("contract", "struct", "hashlib"), "HOST_HELPER_IMPORT")
        if name == "contract":
            return contract
        return original_import(name, globals, locals, fromlist, level)

    result = []
    for name in ("reference.py", "verify_buffers.py"):
        module = types.ModuleType("saved_output_" + name[:-3])
        module.__dict__["__builtins__"] = dict(vars(builtins), __import__=imports)
        path = root / PREFIX / name
        exec(compile(data[PREFIX + name], str(path), "exec"), module.__dict__)
        result.append(module)
    return tuple(result)


def read_declared(root, value, name, cap):
    need(type(value) is dict and set(value) == {"name", "bytes", "sha256"}
         and value["name"] == name, "FIXED_DECLARED_INPUT_NAME")
    raw, pin = read_stable(root / name, cap)
    pin_matches(pin, value)
    return raw, pin


def observe_context(raw):
    context = parse(raw)
    need(type(context) is dict and set(context) == {"schema", "python", "allowed_files"}
         and context["schema"] == CONTEXT_SCHEMA, "HOST_CONTEXT_SCHEMA")
    need(platform.system() == "Linux" and platform.machine() == "x86_64"
         and sys.byteorder == "little" and struct.calcsize("P") == 8, "FIXED_LINUX_X86_64_ABI")
    entries = context["allowed_files"]
    need(type(entries) is list and 1 <= len(entries) <= MAX_CONTEXT_FILES, "CONTEXT_COUNT")
    result, total = {}, 0
    for row in entries:
        need(type(row) is dict and set(row) == {"path", "bytes", "sha256"}
             and type(row["path"]) is str and row["path"] not in result,
             "EXACT_UNIQUE_CONTEXT_FILE")
        _, observed = read_stable(row["path"], MAX_CONTEXT_FILE, keep=False, single=False)
        pin_matches(observed, row)
        total += observed["bytes"]
        need(total <= MAX_CONTEXT_BYTES, "CONTEXT_TOTAL_BYTES")
        result[row["path"]] = observed
    expected_python = context["python"]
    need(type(expected_python) is dict and set(expected_python) == {"path", "bytes", "sha256"},
         "PYTHON_PIN_SCHEMA")
    interpreter = str(Path(sys.executable).resolve(strict=True))
    need(expected_python["path"] == interpreter and interpreter in result, "RUNNING_PYTHON_IDENTITY")
    pin_matches(result[interpreter], expected_python)
    return result


def set_limits():
    allowed = sorted(os.sched_getaffinity(0))
    need(allowed, "OWNER_CPU_SET_EMPTY")
    # Only narrow the owner's permitted CPUs; quota alone need not pin affinity.
    selected = {allowed[0]}
    os.sched_setaffinity(0, selected)
    need(os.sched_getaffinity(0) == selected, "ONE_INHERITED_ALLOWED_CPU")
    pairs = ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, 120),
             (resource.RLIMIT_AS, 768 << 20), (resource.RLIMIT_STACK, 8 << 20),
             (resource.RLIMIT_FSIZE, 16 << 20), (resource.RLIMIT_NOFILE, 64))
    child_minimum = {resource.RLIMIT_CORE: 0, resource.RLIMIT_CPU: 10,
                     resource.RLIMIT_AS: 256 << 20, resource.RLIMIT_STACK: 8 << 20,
                     resource.RLIMIT_FSIZE: 16 << 20, resource.RLIMIT_NOFILE: 32}
    records = []
    for which, target in pairs:
        soft, hard = resource.getrlimit(which)
        finite = [value for value in (target, soft, hard) if value != resource.RLIM_INFINITY]
        cap = min(finite)
        need(cap >= child_minimum[which], "INHERITED_LIMIT_CANNOT_HOST_UNCHANGED_OBSERVER")
        resource.setrlimit(which, (cap, cap))
        need(resource.getrlimit(which) == (cap, cap), "ACTUAL_PARENT_RLIMIT")
        records.append({"resource": which, "before": [soft, hard], "after": [cap, cap]})
    return {"cpu_affinity_before": allowed, "cpu_affinity_after": sorted(selected),
            "rlimits": records, "inherited_limits_widened": False}


def validate_custody(raw, packet):
    value = parse(raw)
    names = {"schema", "kind", "packet_sha256", "original_adapter_sha256", "candidate_adapter_sha256",
             "upstream_output_receipt_sha256", "original_labels_receipt_sha256", "original_masks_receipt_sha256"}
    need(type(value) is dict and set(value) == names and value["schema"] == CUSTODY_SCHEMA
         and value["kind"] in ("SAVED_MODEL_OUTPUTS", "SYNTHETIC_CONTROL"), "CUSTODY_SCHEMA")
    need(all(valid_sha(value[name]) for name in names - {"schema", "kind"}), "CUSTODY_DECLARED_IDENTITIES")
    need(value["packet_sha256"] == sha(packet)
         and value["original_adapter_sha256"] == sha(packet[:9988])
         and value["candidate_adapter_sha256"] == sha(packet[9988:19976]), "PACKET_AND_ADAPTER_IDENTITIES")
    return {"declared": value, "packet_and_adapter_bytes_bound": True,
            "external_output_label_mask_custody_authenticated_here": False}


def validate_observation(event, observed, packet, source_pins, context, expected, decoder):
    need(type(observed) is dict and observed.get("status") == "returned"
         and observed.get("return_encoding") == "zero-extended-u32"
         and type(observed.get("result_u64")) is int
         and observed["result_u64"] == expected[0]["status"]
         and observed.get("abi_status") == 0 and observed.get("core_u32") == observed["result_u64"],
         "EXACT_RETURN_AND_REFERENCE_STATUS")
    need(observed.get("hosted_observer") is True and observed.get("observer_self_hosted") is False
         and observed.get("observer_version") == "wcr1-guarded-v390"
         and observed.get("forbidden_compiler_modules_loaded") == []
         and observed.get("complete_before_after_bytes_retained") is True
         and observed.get("all_owned_allocations_disjoint") is True
         and observed.get("source_unchanged") is True
         and observed.get("sealed_seed") is None, "FIXED_OBSERVER_CONTRACT")
    need(observed["source_sha256"] == sha(packet) and observed["image_sha256"] == IMAGE["sha256"],
         "OBSERVED_IMAGE_AND_PACKET")
    for key, name in (("observer_source", "native_observer.py"), ("request", "call.request.json"),
                      ("image_file", "qualified_v412.image.bin"), ("source_file", "packet.bin")):
        need(observed[key] == source_pins[name], "COMPLETE_CHILD_INPUT_RECEIPT:" + key)
    need(observed["mapped_system_files_before"] == observed["mapped_system_files_after"],
         "CHILD_MAPPINGS_STABLE")
    for path, pin in observed["mapped_system_files_before"].items():
        need(path in context and pin == context[path], "CHILD_MAPPING_NOT_BOUND:" + path)
    allocations = observed["allocations"]
    need(type(allocations) is dict and set(allocations) == {"source", "output", "workspace"},
         "EXACT_THREE_ALLOCATIONS")
    payloads = {"source": packet, "output": b"\xa5" * OUTPUT_BYTES, "workspace": b"\x6d" * WORKSPACE_BYTES}
    guard_pairs = {"source": (0x13, 0x31), "output": (0x27, 0x72), "workspace": (0x49, 0x94)}
    captures, intervals = {}, []
    for name, payload in payloads.items():
        row = allocations[name]
        lo, hi = guard_pairs[name]
        need(type(row["base_address"]) is int and type(row["payload_address"]) is int
             and 0 < row["base_address"] < (1 << 64) - len(payload) - 128
             and row["payload_address"] == row["base_address"] + 64
             and row["payload_offset"] == 64 and row["payload_bytes"] == len(payload)
             and row["storage_bytes"] == len(payload) and row["allocation_bytes"] == len(payload) + 128
             and row["prefix_byte"] == lo and row["suffix_byte"] == hi, "COMPLETE_OWNED_ALLOCATION")
        captures[name] = {}
        for stage in ("before", "after"):
            path = event / ("call." + name + ".allocation." + stage + ".bin")
            raw, actual = read_stable(path, len(payload) + 128)
            need(actual == row[stage], "ALLOCATION_FILE_IDENTITY")
            captures[name][stage] = raw
        before, after = captures[name]["before"], captures[name]["after"]
        need(before == bytes([lo]) * 64 + payload + bytes([hi]) * 64
             and len(after) == len(before) and before[:64] == after[:64] and before[-64:] == after[-64:]
             and row["guards_unchanged"] is True
             and type(row["entire_allocation_unchanged"]) is bool
             and row["entire_allocation_unchanged"] == (before == after), "ALL_FULL_BUFFERS_AND_GUARDS")
        intervals.append((row["base_address"], row["base_address"] + len(before)))
    intervals.sort()
    need(all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])), "DISJOINT_COMPLETE_ADDRESSES")
    output, workspace, allocation_review = decoder.verify_saved_allocations(
        packet, payloads["output"], payloads["workspace"], captures)
    need(output == expected[1] and workspace == expected[2], "ALL_EXPECTED_OUTPUT_AND_WORKSPACE_BYTES")
    raw_output, output_pin = read_stable(event / "call.output.bin", OUTPUT_BYTES)
    need(raw_output == output and output_pin == observed["output_file"]
         and sha(output) == observed["output_sha256"], "FULL_OUTPUT_EQUALS_ALLOCATION")
    decoded = decoder.decode_saved_quality(packet, payloads["output"], payloads["workspace"],
                                           output, workspace, observed["result_u64"])
    need(decoded["full_quality_established"] is False and decoded["automatic_adoption"] is False
         and decoded["positive_retain_reachable"] is False, "NO_QUALITY_OR_ADOPTION_UPGRADE")
    return {"decoded": decoded, "allocations": allocation_review,
            "all_reference_output_workspace_bytes_equal": True,
            "original_output_record": output_pin, "actual_full_address_ranges_disjoint": True}


def main():
    wall_start, cpu_start = time.monotonic_ns(), time.process_time_ns()
    child_start = resource.getrusage(resource.RUSAGE_CHILDREN)
    need(len(sys.argv) == 5 and sys.argv[1] == "--request"
         and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "ISOLATED_ARGV")
    request_path, expected_request_sha, expected_bundle_sha = Path(sys.argv[2]), sys.argv[3], sys.argv[4]
    need(valid_sha(expected_request_sha) and valid_sha(expected_bundle_sha), "EXTERNAL_EXACT_SHA_ARGUMENTS")
    request_path = canonical(request_path)
    job_root = request_path.parent
    need(request_path.name == "REQUEST.json" and Path.cwd() == job_root
         and job_root.stat().st_uid == os.geteuid() and job_root.stat().st_mode & 0o077 == 0,
         "OWNED_PRIVATE_REQUEST_DIRECTORY")
    request_raw, request_pin = read_stable(request_path, 65536)
    need(sha(request_raw) == expected_request_sha, "EXPECTED_REQUEST_BYTES")
    request = parse(request_raw)
    need(type(request) is dict and set(request) == {"schema", "profile", "execute", "packet", "custody", "host_context"}
         and request["schema"] == REQUEST_SCHEMA and request["profile"] == PROFILE
         and request["execute"] is True, "EXPLICIT_ONCE_EXECUTION_REQUEST")
    # A reused event is refused, including a previous failure; no cleanup or retry.
    event = job_root / "event"
    event.mkdir(mode=0o700, exist_ok=False)
    error, review, inputs, bundle_receipt, context = None, None, {}, None, None
    actual_limits = None
    process = {"attempted": 0, "spawned": 0, "normal_returned": 0,
               "observer_reported_native_returns": 0, "verified_records": 0, "accepted_records": 0,
               "native_calls_on_abnormal_child": None, "automatic_retries": 0}
    phase, stage_pins = "preflight", {}
    try:
        actual_limits = set_limits()
        root, data, bundle_receipt = load_bundle(expected_bundle_sha)
        packet, inputs["packet"] = read_declared(job_root, request["packet"], "packet.bin", SOURCE_BYTES)
        need(len(packet) == SOURCE_BYTES, "EXACT_SOURCE_PAYLOAD_SIZE")
        custody_raw, inputs["custody"] = read_declared(job_root, request["custody"], "PACKET_CUSTODY.json", 65536)
        custody = validate_custody(custody_raw, packet)
        context_raw, inputs["context"] = read_declared(job_root, request["host_context"], "HOST_CONTEXT.json", MAX_JSON)
        context = observe_context(context_raw)
        reference, decoder = load_helpers(data, root)
        expected = reference.expected_buffers(packet)
        save_json(event / "EXPECTED.json", expected[0])
        save(event / "EXPECTED.output.bin", expected[1])
        save(event / "EXPECTED.workspace.bin", expected[2])
        save_json(event / "BUNDLE_BEFORE.json", bundle_receipt)
        save_json(event / "HOST_CONTEXT_BEFORE.json", context)
        save_json(event / "INPUTS_BEFORE.json", {"request": request_pin, "inputs": inputs, "custody_review": custody})
        for name, raw in (("native_observer.py", data[PREFIX + "native_observer.py"]),
                          ("qualified_v412.image.bin", data[PREFIX + "qualified_v412.image.bin"]),
                          ("packet.bin", packet)):
            stage_pins[name] = save(event / name, raw)
        child_request = {"format": "flat-x86-64", "image": str(event / "qualified_v412.image.bin"),
                         "image_sha256": IMAGE["sha256"], "source": str(event / "packet.bin"),
                         "source_sha256": sha(packet), "capacity": OUTPUT_BYTES,
                         "workspace_size": WORKSPACE_BYTES, "workspace_fill": 0x6d,
                         "output": str(event / "call.output.bin")}
        stage_pins["call.request.json"] = save_json(event / "call.request.json", child_request)
        argv = [str(Path(sys.executable).resolve(strict=True)), "-I", "-S", "-B",
                str(event / "native_observer.py"), str(event / "call.request.json")]
        save_json(event / "STARTED.json", {"schema": "hepta.weight.saved-output-host-started.v1",
                  "argv": argv, "limits": EVENT_LIMITS, "actual_parent_limits": actual_limits, "automatic_retry": False,
                  "native_entry_call_cap": 1, "new_compilations": 0})
        phase = "one-original-observer-child"
        # Files preserve complete streams even on a timeout. The child stays in
        # the Runtime job's process group/cgroup; no new session is created.
        with (event / "CHILD.stdout.bin").open("xb") as stdout, (event / "CHILD.stderr.bin").open("xb") as stderr:
            process["attempted"] = 1
            launched = time.monotonic_ns()
            child = subprocess.Popen(argv, cwd=event, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                     env={"LANG": "C", "LC_ALL": "C"}, close_fds=True)
            process.update(spawned=1, pid=child.pid, timed_out=False)
            try:
                code = child.wait(timeout=CHILD_WALL_SECONDS)
            except subprocess.TimeoutExpired:
                child.kill()
                code = child.wait()
                process.update(timed_out=True, returncode=code, wall_ns=time.monotonic_ns() - launched)
                raise RuntimeError("NATIVE_CHILD_TIMEOUT_OUTCOME_UNKNOWN_NO_RETRY")
            except BaseException:
                if child.poll() is None:
                    child.kill()
                code = child.wait()
                process.update(interrupted=True, returncode=code, wall_ns=time.monotonic_ns() - launched)
                raise
            process.update(returncode=code, wall_ns=time.monotonic_ns() - launched,
                           normal_returned=int(code == 0))
        out_raw, process["stdout"] = read_stable(event / "CHILD.stdout.bin", MAX_JSON)
        err_raw, process["stderr"] = read_stable(event / "CHILD.stderr.bin", MAX_JSON)
        need(code == 0 and not err_raw, "NORMAL_ORIGINAL_OBSERVER_STDOUT_REQUIRED")
        observed = parse(out_raw)
        if type(observed) is dict and observed.get("status") == "returned" and type(observed.get("result_u64")) is int:
            process["observer_reported_native_returns"] = 1
        if type(observed) is dict and type(observed.get("native_elapsed_ns")) is int:
            process["reported_native_elapsed_ns"] = observed["native_elapsed_ns"]
        phase = "complete-allocation-and-reference-review"
        review = validate_observation(event, observed, packet, stage_pins, context, expected, decoder)
        process["verified_records"] = 1
        phase = "postflight"
        for pin in [request_pin, *inputs.values(), *stage_pins.values()]:
            need(read_stable(pin["path"], max(1, pin["bytes"]))[1] == pin, "INPUT_OR_STAGED_FILE_CHANGED")
        _, _, after_bundle = load_bundle(expected_bundle_sha)
        need(after_bundle == bundle_receipt, "COMPLETE_BUNDLE_UNCHANGED")
        need(observe_context(context_raw) == context, "COMPLETE_DECLARED_CONTEXT_UNCHANGED")
        save_json(event / "HOST_CONTEXT_AFTER.json", context)
        save_json(event / "BUNDLE_AFTER.json", after_bundle)
        process["accepted_records"] = 1
        phase = "record-verified"
    except BaseException as exc:
        error = {"phase": phase, "type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        # Preserve available full streams on every path, without relaunching.
        for which in ("stdout", "stderr"):
            path = event / ("CHILD." + which + ".bin")
            if path.exists() and which not in process:
                try:
                    process[which] = read_stable(path, 16 << 20, keep=False)[1]
                except BaseException as exc:
                    process[which + "_readback_error"] = repr(exc)
        children = resource.getrusage(resource.RUSAGE_CHILDREN)
        result = {"schema": "hepta.weight.saved-output-host-result.v1", "profile": PROFILE,
                  "status": "RECORD_VERIFIED_PENDING_OWNER_JOIN" if error is None else "FAILED_OUTCOME_NOT_ADMITTED",
                  "complete": error is None, "error": error, "request": request_pin,
                  "actual_parent_limits": actual_limits,
                  "bundle": bundle_receipt, "inputs": inputs, "process": process,
                  "review": review if error is None else None,
                  "partial_review_not_admitted": review if error is not None else None,
                  "full_quality_established": False, "automatic_adoption": False,
                  "retained_candidates": 0, "production_parameter_writes": 0,
                  "model_forwards": 0, "optimizer_steps": 0, "new_compilations": 0,
                  "host_bridge_is_hia_semantics": False, "current_hia_provider_invoked": False,
                  "current_mcp_execution_route_registered": False,
                  "stdlib_import_closure_verified": False,
                  "runtime_process_owner_and_final_status_verified_here": False,
                  "external_saved_output_label_mask_provenance_verified_here": False,
                  "cost_until_result_serialization": {"parent_cpu_ns": time.process_time_ns() - cpu_start,
                     "wall_ns": time.monotonic_ns() - wall_start,
                     "child_user_seconds": children.ru_utime - child_start.ru_utime,
                     "child_system_seconds": children.ru_stime - child_start.ru_stime,
                     "parent_maxrss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss},
                  "scope": "saved-output necessary gate and ephemeral owned-buffer transaction only; normal Runtime owner join still required"}
        result_pin = save_json(event / "RESULT.json", result)
        cost_pin = save_json(event / "COST_FINAL.json", {
            "schema": "hepta.weight.saved-output-host-cost.v1", "parent_cpu_ns": time.process_time_ns() - cpu_start,
            "wall_ns": time.monotonic_ns() - wall_start,
            "includes": "preflight, all declared file hashing, one child wait, original streams, full verification, postflight and RESULT write/readback",
            "excludes": "this final COST write and stdout summary; use Runtime whole-job cost for total process/transfer cost",
            "native_child_attempts": process["attempted"], "automatic_retries": 0})
        print(json.dumps({"result": result_pin, "cost": cost_pin, "complete": error is None,
                          "full_quality_established": False, "automatic_adoption": False}, sort_keys=True), flush=True)
    return 0 if error is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
