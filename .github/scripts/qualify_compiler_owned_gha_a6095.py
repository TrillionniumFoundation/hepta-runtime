"""Fixed original-f0 3 MiB qualification in an ordinary GitHub Actions job.

This independent method observes the supplied hosted Python before and after each
phase. It does not qualify a relocated/private runtime, auto-approve an executable
hash, or change any product builder, file-custody, owner or capacity guard. The
historical private-runtime method remains a separate immutable source.

The fresh bootstrap compiler follows the active source. The qualified f0 and
its full fixed input follow the separately pinned historical AFE fixture.
Both references are actual compilations by that same fresh active B3; its own
image is not substituted for the historical-input reference.
"""
from __future__ import annotations
import argparse
from contextlib import ExitStack
import copy
from hashlib import sha256, sha1
import json
from importlib import metadata
import os
from pathlib import Path
import re
import stat
import sys
import time

PRODUCT_COMMIT = "f633278170d7c82d09fd13548fdad017cc6827f7"
PRODUCT_TREE = "6e6ceeb64e309d2e4ae781abee7db44a5102e00e"
PYTHON_POLICY = {
    "environment_policy": "ordinary-github-actions-job.v1",
    "version": "3.14.10", "jsonschema_version": "4.26.0",
    "executable_preapproved": False, "private_runtime_qualification": False,
}
EXECUTION_ENABLED = True
HISTORICAL_SELFHOST = "tests/fixtures/hia_selfhost_original_afe63724.hepta"
SMALL = "examples/hia_bootstrap/bytesum.hepta"
HISTORICAL_SELFHOST_SHA = "afe63724c1df9cd8aeccdac8909c345ce2fd589815a8aea563cec45e96773b76"
HISTORICAL_SELFHOST_BYTES = 466227
ACTIVE_SELFHOST = "examples/hia_bootstrap/selfhost.hepta"
ACTIVE_SELFHOST_SHA = "510783fa234defb5ea27c19f48463ceee7c0664f04283ad12bfe6d61d56f8c8b"
ACTIVE_SELFHOST_BYTES = 469038
PER_REGION, AGGREGATE, IMAGE_LOAD_LIMIT = 1 << 20, 3 << 20, 1 << 20
NO_SPACE, INVALID = 0xfffffffe, 0xffffffff
COLD_SECONDS, BUILD_SECONDS, TARGET_SECONDS, CLEANUP_SECONDS = 180, 180, 2, 3
COMPILE_ACCEPTANCE_SECONDS, POST_SECONDS = 420, 30
AUTHORITY = "owned-compiler-rww-3mib.v1"
CODE_AUTHORITY = "owned-disjoint-resource-slots.v2"
PROFILE = "hia.compiler-owned-rww.v1-linux-x86_64"
ARGUMENT_ROLES = ("compiler_input", "compiler_output", "compiler_workspace")
ADAPTER = "tests/hia_compiler_owned_adapter.py"
ADAPTER_SOURCES = (
    "hepta/hia_json_preflight_native.py", "hepta/hia_borrowed_modules.py",
    "hepta/hia_resource_module_native_v2.py", "hepta/hia_resource_modules_v2.py",
    "tests/hia_borrowed_cfg_owned_adapter.py",
    "hepta/hia_compiler_owned_profile.py", "hepta/hia_compiler_owned_modules.py",
    "tools/hia_compiler_resource_workspace_v2.py", ADAPTER)
ROLES = (
    ("graph", "core-module-graph", "hepta.hia.core-module-graph-native.v1"),
    ("object", "resource-module-object-v2", "hepta.hia.resource-module-object-native.v2"),
    ("frontend", "resource-module-frontend-v2", "hepta.hia.resource-module-frontend-native.v2"),
    ("linker", "resource-module-linker-v2", "hepta.hia.resource-module-linker-native.v2"))
OWNER_SOURCES = {
    "graph": "examples/hia_bootstrap/core_module_graph.hepta",
    "object": "examples/hia_bootstrap/resource_module_object_v2.hepta",
    "frontend": "examples/hia_bootstrap/resource_module_frontend_v2.hepta",
    "linker": "examples/hia_bootstrap/resource_module_linker_v2.hepta"}
COUNTS = {"graph": 1, "module_frontend": 1, "module_object": 1, "resource_linker": 1}
CANARY_BEFORE, CANARY_AFTER = b"\xa7" * 16, b"\x7a" * 16

class Hold(RuntimeError):
    """A recorded limit/observation prevents qualification, without a retry."""

def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
            "git_blob": sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def wire(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()

def signature(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink, value.st_uid,
            value.st_gid, value.st_size, value.st_mtime_ns, value.st_ctime_ns)

def read_file(path, maximum, expected=None, *, private=True):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("canonical ordinary path required")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        owners = (os.geteuid(),) if private else (0, os.geteuid())
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_uid not in owners or before.st_mode & 0o022
                or not 0 <= before.st_size <= maximum):
            raise ValueError("file custody or extent differs")
        chunks, length = [], 0
        while True:
            part = os.read(fd, min(65536, maximum + 1 - length))
            if not part:
                break
            chunks.append(part)
            length += len(part)
            if length > maximum:
                raise ValueError("bounded read exceeded")
        raw = b"".join(chunks)
        after = os.fstat(fd)
        if (signature(before) != signature(after)
                or signature(os.stat(path, follow_symlinks=False)) != signature(after)
                or len(raw) != after.st_size or expected is not None and pin(raw) != expected):
            raise ValueError("file identity or bytes changed")
        identity = {key: getattr(after, "st_" + key) for key in
                    ("dev", "ino", "mode", "uid", "gid", "nlink", "size")}
        return raw, identity
    finally:
        os.close(fd)

def new_bytes(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        offset = 0
        while offset < len(raw):
            count = os.write(fd, raw[offset:])
            if count <= 0:
                raise OSError("short evidence write")
            offset += count
        os.fsync(fd)
    finally:
        os.close(fd)
    if read_file(Path(path), len(raw), pin(raw))[0] != raw:
        raise ValueError("new evidence readback differs")
    return pin(raw)

def new_json(path, value):
    return new_bytes(path, wire(value))

def check_time(deadline):
    if time.monotonic() >= deadline:
        raise Hold("fixed method admission deadline exceeded")

def finish_record(path, result, marker, deadline):
    check_time(deadline)
    new_json(path, result)
    check_time(deadline)
    print(json.dumps(marker, sort_keys=True), flush=True)
    check_time(deadline)

def require_no_compile_failure(task):
    path = task / "compile-failure.json"
    if path.exists() or path.is_symlink():
        raise Hold("a recorded compile failure cannot supply an owned qualification")

def require_owner(owned, seconds):
    if (type(owned) is not dict or owned.get("status") != "OWNED_PROCESS_COMPLETED"
            or type(owned.get("returncode")) is not int or owned["returncode"] != 0
            or type(owned.get("supervisor_returncode")) is not int or owned["supervisor_returncode"] != 0
            or owned.get("qualification_seconds") != seconds or owned.get("cleanup_seconds") != CLEANUP_SECONDS
            or owned.get("exit_observed_before_deadline") is not True
            or owned.get("timed_out") is not False or owned.get("event_overflow") is not False
            or owned.get("cleanup", {}).get("complete") is not True
            or owned["cleanup"].get("observed_echild") is not True):
        raise Hold("original owner did not confirm bounded completion and ECHILD")

def owner_evidence(receipt_path, owned, seconds, implementation_sha, expected_command=None):
    require_owner(owned, seconds)
    raw, _ = read_file(receipt_path, 4 << 20)
    request_raw, _ = read_file(Path(str(receipt_path) + ".request.json"), 1 << 20)
    receipt, request = json.loads(raw), json.loads(request_raw)
    expected_return = dict(receipt, supervisor_returncode=owned["supervisor_returncode"],
                           receipt_sha256=sha256(raw).hexdigest())
    if (owned != expected_return or receipt.get("request_sha256") != sha256(request_raw).hexdigest()
            or receipt.get("implementation_sha256") != implementation_sha
            or request.get("implementation_sha256") != implementation_sha
            or request.get("qualification_seconds") != seconds
            or request.get("cleanup_seconds") != CLEANUP_SECONDS
            or request.get("receipt_path") != str(receipt_path)
            or type(request.get("started_ns")) is not int
            or request.get("deadline_ns") != request["started_ns"] + int(seconds * 1e9)
            or expected_command is not None and request.get("command") != expected_command):
        raise ValueError("actual owner request/receipt/implementation identity join differs")
    retained = {"receipt": pin(raw), "request": pin(request_raw)}
    for key in ("stdout_path", "stderr_path"):
        path = Path(request[key])
        if path.parent != receipt_path.parent or path == receipt_path:
            raise ValueError("owner streams escaped their private phase folder")
        retained[key] = pin(read_file(path, 16 << 20)[0])
    for suffix in (".stdout.log", ".stderr.log"):
        retained["supervisor" + suffix] = pin(read_file(Path(str(receipt_path) + suffix), 1 << 20)[0])
    return retained

def observe_hosted_executable(path):
    """Same-FD observation of the ordinary runner executable, not a custody grant.

    Hosted file mode is recorded without changing it. The product read_file
    non-writable/single-link/UID contract is unchanged and is never routed here.
    Only the resolved current interpreter is accepted by runtime_identity.
    """
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("canonical hosted executable path required")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_uid not in (0, os.geteuid())
                or not 0 < before.st_size <= 16 << 20):
            raise ValueError("hosted interpreter type, ownership or extent differs")
        chunks, length = [], 0
        while True:
            part = os.read(fd, min(65536, (16 << 20) + 1 - length))
            if not part:
                break
            chunks.append(part)
            length += len(part)
            if length > 16 << 20:
                raise ValueError("hosted interpreter exceeds observation bound")
        raw = b"".join(chunks)
        after = os.fstat(fd)
        if (signature(before) != signature(after)
                or signature(path.stat(follow_symlinks=False)) != signature(after)
                or len(raw) != after.st_size):
            raise ValueError("hosted interpreter identity changed during complete read")
        return {"pin": pin(raw), "identity": dict(zip(
            ("dev", "ino", "mode", "nlink", "uid", "gid", "size", "mtime_ns", "ctime_ns"),
            signature(after), strict=True)),
            "path": str(path), "group_or_other_writable": bool(after.st_mode & 0o022),
            "preapproved_executable": False, "private_runtime_qualified": False}
    finally:
        os.close(fd)


def runtime_identity(plan):
    if type(plan.get("python")) is not dict or wire(plan["python"]) != wire(PYTHON_POLICY):
        raise ValueError("ordinary hosted environment policy differs")
    version = ".".join(map(str, sys.version_info[:3]))
    if (sys.platform != "linux" or os.uname().machine != "x86_64"
            or sys.maxsize != (1 << 63) - 1 or sys.byteorder != "little" or version != "3.14.10"
            or metadata.version("jsonschema") != "4.26.0"
            or sys.flags.isolated != 1 or not sys.dont_write_bytecode):
        raise ValueError("actual hosted Python, dependency, platform or isolation differs")
    executable = observe_hosted_executable(Path(sys.executable).resolve(strict=True))
    return {"environment_policy": PYTHON_POLICY["environment_policy"],
            "executable": executable, "python_version": version,
            "jsonschema_version": metadata.version("jsonschema"),
            "isolated": sys.flags.isolated, "dont_write_bytecode": sys.dont_write_bytecode,
            "runtime_qualification": False, "installed_or_relocated_runtime": False}

def resource_layout(input_size):
    if type(input_size) is not int or not 0 < input_size <= PER_REGION:
        raise ValueError("exact nonempty bounded compiler input required")
    output_size = min(PER_REGION, AGGREGATE - input_size - PER_REGION)
    if output_size <= 0:
        raise Hold("no output space under this compiler-owned aggregate bound")
    return (input_size, output_size, PER_REGION)  # Original f0: input/output/workspace.

def expected_result(reference_size, output_size):
    if (type(reference_size) is not int or not 0 < reference_size <= PER_REGION
            or type(output_size) is not int or not 0 < output_size <= PER_REGION):
        raise ValueError("bounded actual reference and output sizes required")
    return reference_size if reference_size <= output_size else NO_SPACE

def classify_result(actual, output, reference, output_size):
    if type(actual) is not int or not 0 <= actual <= 0xffffffff:
        raise ValueError("canonical logical u32 result required")
    if len(output) != output_size:
        raise ValueError("complete owned output extent differs")
    if actual == NO_SPACE:
        return {"status": "CAPACITY_HOLD", "actual_u32": actual,
                "output_capacity": output_size, "observed_reference_bytes": len(reference),
                "target_compilation_pass": False}
    if actual == INVALID:
        return {"status": "COMPILER_INVALID", "actual_u32": actual, "target_compilation_pass": False}
    if (not 0 < actual <= output_size or actual != len(reference)
            or output[:actual] != reference or output[actual:] != b"\xa5" * (output_size-actual)):
        raise ValueError("logical size, complete emitted bytes or unwritten suffix differ")
    return {"status": "FINITE_INPUT_COMPILATION_PASS", "actual_u32": actual,
            "output_capacity": output_size, "produced": pin(reference), "target_compilation_pass": True}

def require_plan(plan, *, execution=False):
    if (type(plan) is not dict or plan.get("schema") != "hepta.audit.compiler-owned-gha-public-plan.v1"
            or plan.get("product_commit") != PRODUCT_COMMIT or plan.get("product_tree") != PRODUCT_TREE
            or plan.get("profile") != PROFILE or plan.get("memory_authority") != AUTHORITY
            or type(plan.get("python")) is not dict
            or wire(plan["python"]) != wire(PYTHON_POLICY)
            or plan.get("bounds") != {
                "cold_qualification_seconds": 180, "owner_build_seconds": 180,
                "compiler_child_seconds": 20, "target_qualification_seconds": 2,
                "cleanup_seconds": 3, "per_region_bytes": 1048576,
                "aggregate_region_bytes": 3145728, "loadable_image_bytes": 1048576,
                "compile_phase_admission_seconds": 420, "post_readback_seconds": 30}
            or type(plan.get("execution_enabled")) is not bool):
        raise ValueError("fixed source, phase and capacity policy differs")
    if any(type(value) is not int for value in plan["bounds"].values()):
        raise ValueError("fixed policy bounds require exact integers")
    if execution and (plan["execution_enabled"] is not True or EXECUTION_ENABLED is not True):
        raise Hold("source-only plan: execution is disabled")

def source_binding(root, plan, map_path):
    raw, _ = read_file(map_path, 2 << 20, plan["source_map"], private=False)
    inventory = json.loads(raw)
    if (inventory.get("schema") != "hepta.audit.full-source-blob-map.v1"
            or inventory["file_count"] != 3394 or inventory["total_bytes"] != 92314097):
        raise ValueError("fixed full source map differs")
    actual = {}
    for row in inventory["files"]:
        path = row["path"]
        if (type(path) is not str or path.startswith("/") or "\\" in path
                or any(part in ("", ".", "..") for part in path.split("/")) or row["mode"] != "100644"):
            raise ValueError("source map path or mode differs")
        expected = {key: row[key] for key in ("bytes", "sha256", "git_blob")}
        data, info = read_file(root / path, row["bytes"], expected, private=False)
        if info["mode"] & 0o111:
            raise ValueError("tracked source mode differs")
        actual[path] = pin(data)
    if len(actual) != 3394:
        raise ValueError("source map paths are not unique")
    found = set()
    for directory, names, files in os.walk(root, followlinks=False):
        if Path(directory) == root:
            names[:] = [name for name in names if name != ".git"]
            files = [name for name in files if name != ".git"]
        for name in names:
            if (Path(directory) / name).is_symlink():
                raise ValueError("source export contains a symbolic-link directory")
        for name in files:
            found.add((Path(directory) / name).relative_to(root).as_posix())
    if found != set(actual):
        raise ValueError("source export contains missing or unlisted files")
    if any(actual.get(name) != value for name, value in plan["required_sources"].items()):
        raise ValueError("required method source identity differs")
    return actual

def attach_source(root):
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise ValueError("canonical source root required")
    if any(key.startswith("HEPTA_HIA_") for key in os.environ):
        raise ValueError("ambient HIA selection is forbidden")
    sys.path.insert(0, str(root))
    from tools.build_hia_json_preflight import current_sources
    from hepta.hia_native_helpers import native_helpers_scope_active
    if native_helpers_scope_active():
        raise ValueError("ambient native helper scope is forbidden")
    for name in ("tools.build_hia_json_preflight", "hepta.hia_native_helpers"):
        if Path(sys.modules[name].__file__).resolve() != root / (name.replace(".", "/") + ".py"):
            raise ValueError("product dependency resolved outside fixed source")
    return current_sources

def preserve_failure(path, phase, exc, state):
    return new_json(path, {"schema": "hepta.audit.compiler-owned-rww-public-failure.v1",
        "phase": phase, "status": "HOLD" if isinstance(exc, Hold) else "FAILED",
        "exception_type": type(exc).__name__, "message": str(exc), "completed": state,
        "native_qualification": False, "automatic_retry": False,
        "files_retained_in_place": True, "late_success_accepted": False})

def load_cold(root, task, bound_sources):
    from tools.build_hia_json_preflight import admit_cold_build, current_sources
    cold_raw, _ = read_file(task / "cold.json", 2 << 20)
    cold = json.loads(cold_raw)
    require_owner(cold["process_owner"], COLD_SECONDS)
    owner_evidence(task / "cold.cold" / "process-owner.json", cold["process_owner"], COLD_SECONDS,
                   bound_sources["tools/hia_selfhost_process_owner.py"])
    nested_path = task / "cold.cold" / "qualification.json"
    if Path(cold["nested_report"]) != nested_path:
        raise ValueError("cold nested report is not from this fresh task")
    nested_raw, _ = read_file(nested_path, 64 << 20)
    if sha256(nested_raw).hexdigest() != cold["nested_report_sha256"]:
        raise ValueError("cold nested report digest differs")
    nested = json.loads(nested_raw)
    if (nested.get("status") != "SELF_HOSTED_FIXED_CORE_PASS"
            or nested.get("source_manifest") != bound_sources
            or nested.get("source_sha256") != ACTIVE_SELFHOST_SHA or nested.get("source_bytes") != ACTIVE_SELFHOST_BYTES):
        raise ValueError("cold active-source/full compiler result differs")
    generations = nested["generations"]
    if type(generations) is not list or len(generations) != 3:
        raise ValueError("three original generations required")
    compiler = None
    for label, generation in zip(("B1", "B2", "B3"), generations, strict=True):
        expected_path = nested_path.with_suffix(".evidence") / (label + ".image.bin")
        if (generation.get("case") != label or Path(generation["produced_image"]) != expected_path
                or generation.get("status") != "returned"
                or type(generation.get("abi_status")) is not int or generation["abi_status"] != 0
                or generation.get("input_sha256") != ACTIVE_SELFHOST_SHA
                or generation.get("input_bytes") != ACTIVE_SELFHOST_BYTES
                or generation.get("source_unchanged") is not True):
            raise ValueError("cold generation does not bind the fixed active input")
        image, _ = read_file(expected_path, IMAGE_LOAD_LIMIT)
        if (type(generation.get("core_u32")) is not int or generation["core_u32"] != len(image)
                or generation.get("produced_bytes") != len(image)
                or generation.get("produced_sha256") != sha256(image).hexdigest()):
            raise ValueError("cold generation body differs from its original receipt")
        compiler = expected_path
    compiler_raw, _ = read_file(compiler, IMAGE_LOAD_LIMIT)
    sources = admit_cold_build(compiler_raw, cold_raw)
    if sources != bound_sources or current_sources() != bound_sources:
        raise ValueError("all current source/cold comparisons must match")
    return compiler, compiler_raw, cold_raw, nested_raw

def read_compilation(directory, label, compiler, expected_source):
    compiler_raw, _ = read_file(compiler, IMAGE_LOAD_LIMIT)
    receipt_raw, _ = read_file(directory / (label + ".receipt.json"), 2 << 20)
    request_raw, _ = read_file(directory / (label + ".request.json"), 65536)
    receipt, request = json.loads(receipt_raw), json.loads(request_raw)
    image_path = directory / (label + ".image.bin")
    image, _ = read_file(image_path, IMAGE_LOAD_LIMIT)
    source, _ = read_file(directory / (label + ".input.bin"), PER_REGION)
    output, _ = read_file(directory / (label + ".output.bin"), PER_REGION)
    if (source != expected_source or receipt.get("status") != "returned"
            or type(receipt.get("abi_status")) is not int or receipt["abi_status"] != 0
            or type(receipt.get("core_u32")) is not int or not 0 < receipt["core_u32"] <= PER_REGION
            or receipt["core_u32"] != len(image) or image != output[:len(image)]
            or len(output) != PER_REGION
            or receipt.get("output_sha256") != sha256(output).hexdigest()
            or receipt.get("case") != label
            or receipt.get("source_unchanged") is not True
            or receipt.get("forbidden_compiler_modules_loaded") != []
            or receipt.get("input_sha256") != sha256(source).hexdigest()
            or receipt.get("input_bytes") != len(source)
            or receipt.get("artifact_sha256") != sha256(compiler_raw).hexdigest()
            or receipt.get("produced_sha256") != sha256(image).hexdigest()
            or receipt.get("produced_bytes") != len(image)
            or receipt.get("produced_image") != str(image_path)
            or receipt.get("format") != "flat-x86-64"
            or request.get("format") != "flat-x86-64"
            or request.get("image") != str(compiler)
            or request.get("image_sha256") != sha256(compiler_raw).hexdigest()
            or request.get("source") != str(directory / (label + ".input.bin"))
            or request.get("source_sha256") != sha256(source).hexdigest()
            or request.get("output") != str(directory / (label + ".output.bin"))
            or request.get("capacity") != PER_REGION
            or request.get("workspace_size") != PER_REGION or request.get("workspace_fill") != 0):
        raise ValueError("complete public compiler input/request/output/receipt chain differs")
    stdout, _ = read_file(directory / (label + ".stdout.log"), 16 << 20)
    stderr, _ = read_file(directory / (label + ".stderr.log"), 16 << 20)
    child = json.loads(stdout)
    for key in ("status", "abi_status", "core_u32", "source_unchanged", "forbidden_compiler_modules_loaded", "output_sha256"):
        if child.get(key) != receipt[key]:
            raise ValueError("original compiler stdout and retained receipt disagree")
    return {"receipt": pin(receipt_raw), "request": pin(request_raw),
            "image": pin(image), "input": pin(source), "output_buffer": pin(output),
            "stdout": pin(stdout), "stderr": pin(stderr)}

def read_owner_bundles(root, task, compiler, cold_path, sources):
    result, records = {}, {}
    compiler_raw, _ = read_file(compiler, IMAGE_LOAD_LIMIT)
    cold_raw, _ = read_file(cold_path, 2 << 20)
    for role, candidate, schema in ROLES:
        folder = task / ("build-" + role)
        manifest = folder / "manifest.json"
        raw, _ = read_file(manifest, 65536)
        value = json.loads(raw)
        protocol = "core-module-graph" if role == "graph" else "resource-module-" + role
        expected_image = protocol + ".image.bin"
        source, _ = read_file(root / OWNER_SOURCES[role], PER_REGION, private=False)
        if (set(value) != {"schema", "source_sha256", "image_path", "image_sha256", "compiler_sha256"}
                or value["schema"] != schema or value["compiler_sha256"] != sha256(compiler_raw).hexdigest()
                or value["source_sha256"] != sources[OWNER_SOURCES[role]]
                or value["source_sha256"] != sha256(source).hexdigest()
                or value["image_path"] != expected_image):
            raise ValueError("public owner manifest role/source/compiler differs")
        chain = read_compilation(folder, protocol, compiler, source)
        if chain["image"]["sha256"] != value["image_sha256"]:
            raise ValueError("owner manifest differs from its full produced bytes")
        build_raw, _ = read_file(folder / "build.json", 2 << 20)
        record = json.loads(build_raw)
        receipt = json.loads(read_file(folder / (protocol + ".receipt.json"), 2 << 20)[0])
        if (record.get("schema") != "hepta.hia." + protocol + "-build.v1"
                or record.get("status") != "NATIVE_CANDIDATE_BUILT"
                or record.get("source_manifest") != sources or record.get("manifest") != value
                or record.get("cold_report_sha256") != sha256(cold_raw).hexdigest()
                or record.get("native_compile_receipt") != receipt
                or record.get("production_activated") is not False
                or record.get("all_input_equivalence_proved") is not False):
            raise ValueError("public owner build record differs from actual cold/native compiler chain")
        result[role + "_manifest"] = str(manifest)
        result[role + "_manifest_sha256"] = sha256(raw).hexdigest()
        records[role] = {"candidate": candidate, "manifest": pin(raw), "build": pin(build_raw),
                         "path": str(manifest), "compiler_sha256": value["compiler_sha256"], "compilation": chain}
    return result, records

def four_owner_options(root, task, compiler, cold_path, sources):
    from tools.build_hia_json_preflight import build, current_sources
    for role, candidate, _schema in ROLES:
        if current_sources() != sources:
            raise ValueError("source changed before public owner build")
        manifest = build(task / ("build-" + role), compiler, cold_path, candidate=candidate)
        if manifest != task / ("build-" + role) / "manifest.json" or current_sources() != sources:
            raise ValueError("public owner path or source changed")
    result, records = read_owner_bundles(root, task, compiler, cold_path, sources)
    if any(type(value) is not str for value in result.values()):
        raise TypeError("public selection requires explicit text")
    return result, records

def observe_public_entries():
    """Delegate to each actual checked pointer and restore it after observation."""
    import ctypes
    from unittest.mock import patch
    from hepta.hia_core_module_graph_native import NativeCoreModuleGraph
    from hepta.hia_scalar_module_object_native import ModuleImageSelection
    from hepta.hia_resource_module_native_v2 import (
        ResourceModuleImageSelection, NativeResourceModuleObject,
        NativeResourceModuleFrontend, NativeResourceModuleLinker)
    roles = {"graph": ("graph", NativeCoreModuleGraph),
             "resource-object-v2": ("module_object", NativeResourceModuleObject),
             "resource-module-frontend-v2": ("module_frontend", NativeResourceModuleFrontend),
             "resource-linker-v2": ("resource_linker", NativeResourceModuleLinker)}
    counts = {key: 0 for key in COUNTS}
    stack = ExitStack()
    def observe(original):
        def initialize(instance, role, *args, **kwargs):
            original(instance, role, *args, **kwargs)
            name, factory = roles[role]
            target = instance.native._entry
            if type(instance.native) is not factory or not isinstance(target, ctypes._CFuncPtr):
                raise ValueError("actual selected native owner required")
            def counted(*values):
                counts[name] += 1
                return target(*values)
            stack.callback(setattr, instance.native, "_entry", target)
            instance.native._entry = counted
        return initialize
    stack.enter_context(patch.object(ModuleImageSelection, "__init__", observe(ModuleImageSelection.__init__)))
    stack.enter_context(patch.object(ResourceModuleImageSelection, "__init__", observe(ResourceModuleImageSelection.__init__)))
    for name in ("_module_packet", "_render_assembly_document"):
        stack.enter_context(patch("hepta.hia_scalar_modules." + name,
                                  side_effect=AssertionError("host fallback reached")))
    return stack, counts

def normalize_linked_functions(core, graph):
    rows = graph.get("function_names")
    if (type(rows) is not list or len(rows) != len(core["functions"])
            or len({row["linked_name"] for row in rows}) != len(rows)
            or any(row["module_index"] != 0 for row in rows)):
        raise ValueError("exact one-module function mapping required")
    reverse = {row["linked_name"]: row["source_name"] for row in rows}
    functions = copy.deepcopy(core["functions"])
    for row, fn in zip(rows, functions, strict=True):
        if row["linked_name"] != fn["name"]:
            raise ValueError("linked function order differs")
        fn["name"] = reverse[fn["name"]]
        for block in fn["blocks"]:
            for op in block["ops"]:
                if op["op"] == "call":
                    op["attrs"]["function"] = reverse[op["attrs"]["function"]]
    return functions

def read_public_build(root, folder, sources, compiler_sha, workspace, provenance):
    from hepta.hia_program import verify_program
    from hepta.hia_resource_module_native_v2 import (
        BUILD_PROFILE, PROFILE, public_entry_symbol, packet_assembly, unpack_linked)
    raw, _ = read_file(folder / "build.json", 2 << 20)
    record = json.loads(raw)
    if (record.get("schema") != "hepta.hia.resource-module-build.v2"
            or record.get("profile") != BUILD_PROFILE or record.get("module_object_profile") != PROFILE
            or record.get("status") != "NATIVE_RESOURCE_MODULES_LINKED_UNEXECUTED"
            or record.get("source_manifest") != sources or record.get("compiler_sha256") != compiler_sha
            or record.get("logical_entry_source_name") != "f0"
            or record.get("memory_authority_requested") != CODE_AUTHORITY
            or record.get("native_entries") != COUNTS):
        raise ValueError("public build identity or scope differs")
    for key in ("target_executed", "resource_pointer_ownership_established",
                "memory_authority_established_by_build", "host_assembly_or_packet_rendering",
                "host_instruction_or_relocation_emission", "default_MCP_or_compiler_activated"):
        if record.get(key) is not False:
            raise ValueError("public build cannot claim target/authority/fallback execution")
    workspace_raw, _ = read_file(folder / "workspace.json", 8 << 20)
    if json.loads(workspace_raw) != workspace or sha256(workspace_raw).hexdigest() != record["workspace_sha256"]:
        raise ValueError("retained full workspace differs")
    core_raw, _ = read_file(folder / "linked-core.json", 8 << 20)
    checked = verify_program(json.loads(core_raw))
    if checked.canonical_bytes != core_raw or checked.sha256 != record["core_sha256"]:
        raise ValueError("retained complete private Core differs")
    core = checked.as_dict()
    graph = record["native_graph_receipt"]
    if (record.get("kernel_policy") != "resource-u32-u64-original-cfg-tail.v2"
            or record.get("core_scope") != "complete-internal-resource-core-without-scalar-exports"
            or graph.get("schema") != "hepta.hia.borrowed-workspace-internal-core.v1"
            or graph.get("status") != "VERIFIED_INTERNAL_UNPUBLISHED"
            or graph.get("workspace_sha256") != record["workspace_sha256"]
            or graph.get("linked_core_sha256") != checked.sha256 or graph.get("entry_module_index") != 0
            or graph.get("core_scalar_exports") != [] or graph.get("core_scalar_export_eligibility_claimed") is not False
            or graph.get("external_borrowed_ABI_issued") is not False
            or graph.get("logical_entry_export_names") != [record["entry"]]
            or record.get("logical_entry_export_names") != [record["entry"]]):
        raise ValueError("private full Core was substituted for a public scalar export")
    identities = record.get("native_images")
    expected_roles = ("graph", "resource-object-v2", "resource-linker-v2", "resource-module-frontend-v2")
    if (type(identities) is not list or len(identities) != 4
            or any(row.get("role") != role or row.get("compiler_sha256") != compiler_sha
                   for row, role in zip(identities, expected_roles, strict=True))):
        raise ValueError("four actual owner identities do not share the admitted compiler")
    if "exports" in core or normalize_linked_functions(core, record["native_graph_receipt"]) != workspace["modules"][0]["core"]["functions"]:
        raise ValueError("the 125 original bodies/types/effects are not preserved")
    fn = next(fn for fn in core["functions"] if fn["name"] == record["entry"])
    if [p["type"] for p in fn["params"]] != ["readbuf", "mutbuf", "mutbuf"] or fn["returns"] != ["u32"] or fn["effects"] != ["read", "write", "trap"]:
        raise ValueError("original f0 ordered signature differs")
    if len(record["modules"]) != 1:
        raise ValueError("one complete original module required")
    item = record["modules"][0]
    if item["module_index"] != 0 or item["object_path"] != "module-0.o":
        raise ValueError("actual object order differs")
    obj, _ = read_file(folder / "module-0.o", 1 << 20)
    packet, _ = read_file(folder / "module-0.packet.bin", 1 << 20)
    assembly, _ = read_file(folder / "module-0.hepta", 1 << 20)
    packet_json, _ = read_file(folder / "module-0.packet.json", 8 << 20)
    if (sha256(obj).hexdigest() != item["object_sha256"] or len(obj) != item["object_bytes"]
            or sha256(packet).hexdigest() != item["packet_sha256"] or packet_assembly(packet) != assembly
            or sha256(assembly).hexdigest() != item["source_sha256"]
            or sha256(packet_json).hexdigest() != item["native_module_frontend_input"]["sha256"]
            or item["native_module_frontend_input"]["bytes"] != len(packet_json)
            or item["native_module_frontend_input"]["path"] != "module-0.packet.json"
            or item["native_module_frontend_input"]["output_profile"] != "elf"
            or item["native_module_frontend_input"]["output_packet_sha256"] != sha256(packet).hexdigest()
            or item["native_module_frontend_input"]["output_assembly_sha256"] != sha256(assembly).hexdigest()):
        raise ValueError("retained frontend/object bytes differ")
    symbol = public_entry_symbol(record["entry"], ("readbuf", "mutbuf", "mutbuf"), "u32", 14)
    payload, _ = read_file(folder / "linked.resource.bin", 8 << 20)
    image, descriptor, abi = unpack_linked(payload, (obj,), symbol, ("readbuf", "mutbuf", "mutbuf"), "u32", 14)
    if (record["entry_abi"] != abi or record["entry_symbol"] != symbol.decode()
            or abi["object_index"] != 0 or abi["parameters"] != ["readbuf", "mutbuf", "mutbuf"]
            or abi["returns"] != ["u32"] or abi["logical_slot_bytes"] != 16
            or read_file(folder / "linked.elf", 8 << 20)[0] != image
            or read_file(folder / "entry-abi.bin", 256)[0] != descriptor
            or sha256(image).hexdigest() != record["executable_sha256"]
            or sha256(payload).hexdigest() != record["linked_payload"]["sha256"]
            or len(payload) != record["linked_payload"]["bytes"]
            or sha256(descriptor).hexdigest() != record["entry_descriptor"]["sha256"]):
        raise ValueError("actual descriptor/symbol/image binding differs")
    emitted = {"build": pin(raw), "image": pin(image), "descriptor": pin(descriptor),
            "object": pin(obj), "packet": pin(packet), "packet_json": pin(packet_json),
            "assembly": pin(assembly), "core": pin(core_raw), "workspace": pin(workspace_raw),
            "entry_abi": abi, "full_original_functions": 125,
            "target_executed": False, "owned_load_capacity_eligible": len(image) <= IMAGE_LOAD_LIMIT}
    # The complete old v2 code receipt stays v2 and grants no memory ownership.
    # Bind its separate compiler-only policy to the actual original provenance.
    from hepta.hia_compiler_owned_profile import require_policy_record
    from hepta.hia_program_tools import bounded_json_wire
    provenance_raw, _ = read_file(folder / "compiler-provenance.json", 2 << 20)
    if provenance_raw != bounded_json_wire(provenance, 2 << 20):
        raise ValueError("compiler-owned provenance differs from the complete original f0")
    policy_raw, _ = read_file(folder / "compiler-owned-policy.json", 2 << 20)
    policy_record = json.loads(policy_raw)
    require_policy_record(policy_record, record, sha256(raw).hexdigest(),
                          provenance, sha256(provenance_raw).hexdigest())
    emitted.update(compiler_policy=pin(policy_raw), compiler_provenance=pin(provenance_raw))
    return emitted

def load_method_plan(path, expected_sha):
    raw, _ = read_file(path, 1 << 20, private=False)
    if re.fullmatch("[0-9a-f]{64}", expected_sha or "") is None or sha256(raw).hexdigest() != expected_sha:
        raise ValueError("exact method plan SHA256 required")
    plan = json.loads(raw)
    require_plan(plan, execution=True)
    method_raw, _ = read_file(Path(__file__).resolve(), 1 << 20, private=False)
    if pin(method_raw) != plan["method"]:
        raise ValueError("qualification method source changed")
    return plan, raw

def build_child(request_path, request_sha):
    request_raw, _ = read_file(request_path, 1 << 20)
    if sha256(request_raw).hexdigest() != request_sha:
        raise ValueError("exact build request bytes required")
    request = json.loads(request_raw)
    root, task = Path(request["source_root"]), Path(request["task"])
    if request_path != task / "build-request.json":
        raise ValueError("build request must belong to this task")
    plan, _ = load_method_plan(Path(request["plan_path"]), request["plan_sha256"])
    runtime_before = runtime_identity(plan)
    if request["runtime_identity"] != runtime_before:
        raise ValueError("build child interpreter differs from the parent observation")
    initial = source_binding(root, plan, Path(request["map_path"]))
    current_sources = attach_source(root)
    sources = current_sources()
    if sources != request["source_manifest"]:
        raise ValueError("build child source authority differs")
    compiler, compiler_raw, cold_raw, nested_raw = load_cold(root, task, sources)
    from tools.hia_compiler_resource_workspace_v2 import compiler_resource_workspace
    from tools.qualify_hia_selfhost import compile_stage
    from hepta.hia_compiler_owned_modules import build_compiler_workspace
    workspace, provenance = compiler_resource_workspace(entry="f0")
    new_json(task / "original-f0-provenance.json", provenance)
    owners = task / "owners"
    owners.mkdir(mode=0o700)
    options, manifests = four_owner_options(root, owners, compiler, task / "cold.json", sources)
    new_json(task / "four-owner-inputs.json", manifests)
    output = task / "public-f0"
    observer, counts = observe_public_entries()
    with observer:
        image = build_compiler_workspace(output, memory_authority=AUTHORITY, **options)
    if image != output / "linked.elf" or counts != COUNTS:
        raise ValueError("actual public builder output or native entry counts differ")
    emitted = read_public_build(root, output, sources, sha256(compiler_raw).hexdigest(), workspace, provenance)
    oracles = task / "oracles"
    oracles.mkdir(mode=0o700)
    small, _ = read_file(root / SMALL, PER_REGION, plan["required_sources"][SMALL], private=False)
    oracle_path, receipt = compile_stage(oracles, "small-bytesum", compiler, small)
    oracle_raw, _ = read_file(oracle_path, IMAGE_LOAD_LIMIT)
    if (receipt["produced_bytes"] != len(oracle_raw)
            or receipt["produced_sha256"] != sha256(oracle_raw).hexdigest()
            or receipt["input_sha256"] != sha256(small).hexdigest()):
        raise ValueError("actual small-input compiler reference differs")
    small_chain = read_compilation(oracles, "small-bytesum", compiler, small)
    historical, _ = read_file(root / HISTORICAL_SELFHOST, PER_REGION,
                              plan["required_sources"][HISTORICAL_SELFHOST], private=False)
    full_path, full_receipt = compile_stage(oracles, "full-selfhost", compiler, historical)
    full_raw, _ = read_file(full_path, IMAGE_LOAD_LIMIT)
    if (full_receipt["produced_bytes"] != len(full_raw)
            or full_receipt["produced_sha256"] != sha256(full_raw).hexdigest()
            or full_receipt["input_sha256"] != sha256(historical).hexdigest()):
        raise ValueError("actual historical-input compiler reference differs")
    full_chain = read_compilation(oracles, "full-selfhost", compiler, historical)
    new_json(task / "actual-public-entries.json", counts)
    if current_sources() != sources or source_binding(root, plan, Path(request["map_path"])) != initial:
        raise ValueError("full source changed during compiler/object/link phase")
    if load_cold(root, task, sources)[1:] != (compiler_raw, cold_raw, nested_raw):
        raise ValueError("cold inputs changed during the public build")
    report = {"schema": "hepta.audit.compiler-owned-rww-public-build-child.v1",
        "status": "COMPILER_OWNED_CODE_LINKED_UNEXECUTED", "product_commit": PRODUCT_COMMIT,
        "product_tree": PRODUCT_TREE, "request_sha256": request_sha,
        "source_manifest": sources, "compiler": pin(compiler_raw), "cold": pin(cold_raw),
        "cold_nested": pin(nested_raw), "owners": manifests, "emitted": emitted,
        "actual_public_entries": counts, "target_executed": False,
        "oracles": {
            "small-bytesum": {"path": str(oracle_path), "pin": pin(oracle_raw),
                             "input": plan["required_sources"][SMALL],
                             "compiler": pin(compiler_raw)},
            "full-selfhost": {"path": str(full_path), "pin": pin(full_raw),
                              "input": plan["required_sources"][HISTORICAL_SELFHOST],
                              "compiler": pin(compiler_raw)}},
        "active_bootstrap_source": {"path": ACTIVE_SELFHOST,
                                    "pin": plan["required_sources"][ACTIVE_SELFHOST]},
        "qualified_historical_compiler_source": {"path": HISTORICAL_SELFHOST,
                                                "pin": plan["required_sources"][HISTORICAL_SELFHOST]},
        "full_f0_native_execution_pass": False, "installed_pass": False, "mcp_pass": False}
    report["small_oracle_compilation"] = small_chain
    report["full_oracle_compilation"] = full_chain
    if read_owner_bundles(root, owners, compiler, task / "cold.json", sources)[1] != manifests:
        raise ValueError("owner source/manifests/compile receipts changed during public build")
    if runtime_identity(plan) != runtime_before:
        raise ValueError("build child interpreter/dependency version changed")
    report["runtime_identity"] = runtime_before
    new_json(task / "build-child-result.json", report)
    print(json.dumps({"status": report["status"], "image": emitted["image"],
                      "target_executed": False}, sort_keys=True), flush=True)

def compiler_phase(root, task, plan_path, plan_sha, map_path):
    plan, plan_raw = load_method_plan(plan_path, plan_sha)
    if (not task.is_absolute() or task.exists() or task.is_symlink()
            or task.parent.resolve(strict=True) != task.parent or root == task or root in task.parents):
        raise ValueError("new task-owned directory outside product source required")
    source_before = source_binding(root, plan, map_path)
    runtime_before = runtime_identity(plan)
    current_sources = attach_source(root)
    sources = current_sources()
    if len(sources) != 1196 or any(source_before.get(p, {}).get("sha256") != h for p, h in sources.items()):
        raise ValueError("complete registered public source authority differs")
    task.mkdir(mode=0o700)
    os.umask(0o077)
    deadline = time.monotonic() + COMPILE_ACCEPTANCE_SECONDS
    state = {"source_before": new_json(task / "source-before.json", source_before),
             "source_authority": new_json(task / "source-authority.json", sources),
             "method": plan["method"], "plan": pin(plan_raw), "runtime_identity": runtime_before, "target_executed": False}
    phase = "fresh-cold"
    try:
        from tools.replay_hia_selfhost_cold import cold_replay
        from tools.hia_selfhost_process_owner import run_owned
        cold_replay(task / "cold.json")  # Original fresh export and 180+3 owner, exactly once.
        compiler, compiler_raw, cold_raw, nested_raw = load_cold(root, task, sources)
        state["cold"] = pin(cold_raw)
        state["cold_nested"] = pin(nested_raw)
        state["compiler"] = pin(compiler_raw)
        check_time(deadline)
        if current_sources() != sources:
            raise ValueError("source authority changed after fresh cold")
        phase = "public-owner-and-workspace-build"
        request = {"source_root": str(root), "task": str(task), "plan_path": str(plan_path),
                   "plan_sha256": plan_sha, "map_path": str(map_path), "source_manifest": sources,
                   "runtime_identity": runtime_before}
        request_pin = new_json(task / "build-request.json", request)
        owned = run_owned([sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                           "--phase", "build-child", "--request", str(task / "build-request.json"),
                           "--request-sha256", request_pin["sha256"]],
            cwd=task, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
            stdout_path=task / "build.stdout", stderr_path=task / "build.stderr",
            receipt_path=task / "build.owner.json",
            qualification_seconds=BUILD_SECONDS, cleanup_seconds=CLEANUP_SECONDS)
        new_json(task / "build.owner-return.json", owned)
        state["build_owner"] = owned
        require_owner(owned, BUILD_SECONDS)
        state["build_owner_originals"] = owner_evidence(task / "build.owner.json", owned, BUILD_SECONDS,
            sources["tools/hia_selfhost_process_owner.py"],
            [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--phase", "build-child",
             "--request", str(task / "build-request.json"), "--request-sha256", request_pin["sha256"]])
        check_time(deadline)
        child_raw, _ = read_file(task / "build-child-result.json", 4 << 20)
        child = json.loads(child_raw)
        if (child.get("status") != "COMPILER_OWNED_CODE_LINKED_UNEXECUTED"
                or child.get("request_sha256") != request_pin["sha256"]
                or child.get("source_manifest") != sources
                or child.get("compiler") != pin(compiler_raw) or child.get("cold") != pin(cold_raw)
                or child.get("active_bootstrap_source") != {
                    "path": ACTIVE_SELFHOST, "pin": plan["required_sources"][ACTIVE_SELFHOST]}
                or child.get("qualified_historical_compiler_source") != {
                    "path": HISTORICAL_SELFHOST, "pin": plan["required_sources"][HISTORICAL_SELFHOST]}
                or child.get("actual_public_entries") != COUNTS or child.get("target_executed") is not False):
            raise ValueError("public build child result differs from actual request")
        from tools.hia_compiler_resource_workspace_v2 import compiler_resource_workspace
        workspace, provenance = compiler_resource_workspace(entry="f0")
        emitted = read_public_build(root, task / "public-f0", sources, sha256(compiler_raw).hexdigest(), workspace, provenance)
        if (emitted != child["emitted"] or child["runtime_identity"] != runtime_before
                or read_owner_bundles(root, task / "owners", compiler, task / "cold.json", sources)[1] != child["owners"]):
            raise ValueError("independent parent build/owner readback differs")
        for label, source_name, chain_key in (
                ("small-bytesum", SMALL, "small_oracle_compilation"),
                ("full-selfhost", HISTORICAL_SELFHOST, "full_oracle_compilation")):
            original, _ = read_file(root / source_name, PER_REGION,
                                   plan["required_sources"][source_name], private=False)
            chain = read_compilation(task / "oracles", label, compiler, original)
            oracle = child["oracles"][label]
            if (chain != child[chain_key]
                    or oracle.get("path") != str(task / "oracles" / (label + ".image.bin"))
                    or oracle.get("pin") != chain["image"]
                    or oracle.get("input") != plan["required_sources"][source_name]
                    or oracle.get("compiler") != pin(compiler_raw)):
                raise ValueError("independent fixed-input oracle compilation differs")
        phase = "post-source-and-receipt-readback"
        if source_binding(root, plan, map_path) != source_before or current_sources() != sources:
            raise ValueError("source changed before compile-phase acceptance")
        if load_cold(root, task, sources)[1:] != (compiler_raw, cold_raw, nested_raw):
            raise ValueError("cold/compiler changed before compile-phase acceptance")
        if runtime_identity(plan) != runtime_before:
            raise ValueError("interpreter/dependency version changed before compile acceptance")
        state["source_after"] = new_json(task / "source-after.json", source_before)
        for name in ("build.stdout", "build.stderr", "build.owner.json", "build.owner.json.request.json"):
            state[name] = pin(read_file(task / name, 16 << 20)[0])
        check_time(deadline)
        result = {"schema": "hepta.audit.compiler-owned-rww-public-compile-result.v1",
            "status": "PUBLIC_COMPILE_AND_LINK_PASS_TARGET_UNEXECUTED",
            "product_commit": PRODUCT_COMMIT, "product_tree": PRODUCT_TREE,
            "method": plan["method"], "plan": pin(plan_raw), "source_map": plan["source_map"],
            "source_manifest": sources, "state": state, "build_child": pin(child_raw),
            "child_result": child, "target_executed": False,
            "owned_qualification": "PENDING", "all_input_equivalence_proved": False}
        finish_record(task / "compile-result.json", result,
                      {"status": result["status"], "target_executed": False}, deadline)
    except BaseException as exc:
        preserve_failure(task / "compile-failure.json", phase, exc, state)
        raise

def make_owned_request(root, folder, label, source, reference, build_pin, policy_pin, source_pins):
    if label not in ("small-bytesum", "full-selfhost"):
        raise ValueError("only the two fixed input cases are admitted")
    sizes = resource_layout(len(source))
    initial = (source, b"\xa5" * sizes[1], bytes(sizes[2]))
    arguments = []
    for index, (typ, raw) in enumerate(zip(("readbuf", "mutbuf", "mutbuf"), initial, strict=True)):
        name = "owned-input-" + label + "-" + str(index) + ".bin"
        storage = "owned-compiler-resource-" + label + "-" + str(index) + ".bin"
        new_bytes(folder / name, raw)
        if (folder / storage).exists() or (folder / (storage + ".before.json")).exists():
            raise ValueError("owned storage must be new for this single case")
        arguments.append({"role": ARGUMENT_ROLES[index], "type": typ, "input_name": name,
            "input_sha256": sha256(raw).hexdigest(), "storage_name": storage,
            "authority": "owned-readonly.v1" if index == 0 else "owned-exclusive-mutbuf.v1"})
    request = {"schema": "hepta.audit.compiler-owned-request.v1",
        "source_root": str(root), "source_sha256": source_pins,
        "build_root": str(folder), "build_sha256": build_pin["sha256"],
        "arguments": arguments,
        "expectation": {"mode": "value", "type": "u32",
                        "value": expected_result(len(reference), sizes[1])},
        "memory_authority": AUTHORITY, "policy_sha256": policy_pin["sha256"]}
    request_path = folder / ("owned-" + label + ".request.json")
    request_pin = new_json(request_path, request)
    return request_path, request_pin, request, initial

def read_owned_observation(folder, label, request_pin, request, initial, owned, reference, emitted):
    # No shared backing file is inspected before the original owner confirms
    # its qualification deadline and complete process-tree reaping.
    require_owner(owned, TARGET_SECONDS)
    stdout, _ = read_file(folder / (label + ".stdout"), 1 << 20)
    stderr, _ = read_file(folder / (label + ".stderr"), 1 << 20)
    if stderr:
        raise ValueError("successful owned observer has unexpected stderr")
    report = json.loads(stdout)
    if (report.get("schema") != "hepta.audit.compiler-owned-result.v1"
            or report.get("profile") != PROFILE
            or report.get("policy_sha256") != request["policy_sha256"]
            or report.get("compiler_provenance_sha256") != emitted["compiler_provenance"]["sha256"]
            or report.get("compiler_original_source_sha256") != HISTORICAL_SELFHOST_SHA
            or type(report.get("original_function_count")) is not int
            or report["original_function_count"] != 125
            or report.get("ordered_argument_roles") != list(ARGUMENT_ROLES)
            or type(report.get("aggregate_resource_bytes")) is not int
            or report["aggregate_resource_bytes"] != sum(map(len, initial))
            or report.get("target_compilation_or_bootstrap_qualified") is not False
            or report.get("retained_v2_build_was_unexecuted_code_evidence") is not True
            or type(report.get("status_u32")) is not int or report["status_u32"] != 0
            or report.get("logical_result_type") != "u32"
            or report.get("logical_u32_high_bits_zero") is not True
            or report.get("native_calls") != 1 or type(report.get("native_calls")) is not int
            or report.get("request_sha256") != request_pin["sha256"]
            or report.get("build_sha256") != request["build_sha256"]
            or report.get("source_sha256") != request["source_sha256"]
            or report.get("entry_abi") != emitted["entry_abi"]
            or report.get("ordered_parameter_types") != ["readbuf", "mutbuf", "mutbuf"]
            or report.get("logical_argument_count") != 3
            or report.get("expected") != request["expectation"]
            or report.get("memory_authority") != AUTHORITY
            or report.get("workspace_sha256") != emitted["workspace"]["sha256"]
            or report.get("internal_core_sha256") != emitted["core"]["sha256"]
            or report.get("core_scalar_exports") != []
            or report.get("logical_entry_source_name") != "f0"
            or report.get("per_region_limit_bytes") != PER_REGION
            or report.get("aggregate_resource_limit_bytes") != AGGREGATE):
        raise ValueError("owned observer is not bound to the complete original f0 build")
    for key in ("result_canaries_equal", "all_actual_regions_disjoint",
                "mapping_before_after_identical", "retained_files_before_after_equal"):
        if report.get(key) is not True:
            raise ValueError("owned observation lacks exact custody/canary evidence")
    if report.get("os_entry_called") is not False or report.get("partial_store_is_atomic") is not False:
        raise ValueError("owned observation scope differs")
    regions = report.get("regions")
    if type(regions) is not list or len(regions) != 3:
        raise ValueError("three complete ordered region reports required")
    observed, region_pins, identities = [], [], set()
    for index, (argument, before, row) in enumerate(zip(request["arguments"], initial, regions, strict=True)):
        path = folder / argument["storage_name"]
        before_raw, _ = read_file(folder / (argument["storage_name"] + ".before.json"), 65536)
        created = json.loads(before_raw)
        guarded, identity = read_file(path, PER_REGION + 32)
        if (stat.S_IMODE(identity["mode"]) != 0o600
                or created.get("schema") != "hepta.audit.compiler-owned-region-created.v1"
                or created.get("compiler_role") != ARGUMENT_ROLES[index]
                or created.get("policy_sha256") != request["policy_sha256"]
                or created.get("memory_authority") != AUTHORITY
                or created.get("logical_slot") != index or row.get("logical_slot") != index
                or created.get("parameter_type") != argument["type"]
                or row.get("parameter_type") != argument["type"]
                or created.get("storage_name") != argument["storage_name"]
                or row.get("storage_name") != argument["storage_name"]
                or created.get("region_authority") != argument["authority"]
                or created.get("guarded_bytes") != len(before) + 32
                or created.get("guarded_sha256") != sha256(CANARY_BEFORE + before + CANARY_AFTER).hexdigest()
                or created.get("input_sha256") != argument["input_sha256"]
                or created.get("payload_bytes") != len(before) or row.get("payload_bytes") != len(before)
                or created.get("identity") != identity or row.get("identity") != identity
                or created.get("new_exclusive_file") is not True
                or row.get("new_exclusive_file") is not True
                or created.get("actual_mapping_read_only") is not (index == 0)
                or created.get("all_actual_regions_disjoint") is not True
                or created.get("parent_observation_after_owned_cleanup_only") is not True
                or len(guarded) != len(before) + 32
                or guarded[:16] != CANARY_BEFORE or guarded[-16:] != CANARY_AFTER
                or row.get("canaries_equal") is not True
                or row.get("guarded_after_sha256") != sha256(guarded).hexdigest()
                or row.get("payload_after_sha256") != sha256(guarded[16:-16]).hexdigest()):
            raise ValueError("parent full region read differs from child creation/observation")
        if index == 0 and (guarded[16:-16] != before or row.get("read_only_bytes_equal") is not True):
            raise ValueError("protected original input bytes changed")
        if index != 0 and row.get("read_only_bytes_equal") is not None:
            raise ValueError("mutable region cannot be claimed read-only")
        key = (identity["dev"], identity["ino"])
        if key in identities:
            raise ValueError("owned storage aliases another resource")
        identities.add(key)
        observed.append(guarded[16:-16])
        region_pins.append({"created": pin(before_raw), "guarded": pin(guarded),
                            "payload": pin(guarded[16:-16]), "identity": identity})
    result = classify_result(report["actual_result_u64"], observed[1], reference, len(initial[1]))
    result.update({"case": label, "request": request_pin, "stdout": pin(stdout), "stderr": pin(stderr),
        "regions": region_pins, "adapter_report": report, "owner": owned,
        "resource_sizes_in_original_order": list(map(len, initial)),
        "parent_read_after_ECHILD": True, "automatic_retry": False})
    return result

def owned_phase(root, task, plan_path, plan_sha, map_path, compile_sha):
    plan, plan_raw = load_method_plan(plan_path, plan_sha)
    source_before = source_binding(root, plan, map_path)
    runtime_before = runtime_identity(plan)
    current_sources = attach_source(root)
    sources = current_sources()
    if (not task.is_absolute() or task.resolve(strict=True) != task
            or task == root or root in task.parents
            or stat.S_IMODE(task.stat().st_mode) != 0o700):
        raise ValueError("original private compile task outside source required")
    require_no_compile_failure(task)
    raw, _ = read_file(task / "compile-result.json", 4 << 20)
    if re.fullmatch("[0-9a-f]{64}", compile_sha or "") is None or sha256(raw).hexdigest() != compile_sha:
        raise ValueError("independently reviewed compile result SHA256 required")
    compilation = json.loads(raw)
    if (compilation.get("schema") != "hepta.audit.compiler-owned-rww-public-compile-result.v1"
            or compilation.get("status") != "PUBLIC_COMPILE_AND_LINK_PASS_TARGET_UNEXECUTED"
            or compilation.get("product_commit") != PRODUCT_COMMIT
            or compilation.get("product_tree") != PRODUCT_TREE
            or compilation.get("source_manifest") != sources
            or compilation.get("source_map") != plan["source_map"]
            or compilation.get("plan") != pin(plan_raw) or compilation.get("method") != plan["method"]
            or compilation.get("target_executed") is not False
            or compilation.get("owned_qualification") != "PENDING"):
        raise ValueError("compile and owned phases are not the same frozen public method/source")
    child_raw, _ = read_file(task / "build-child-result.json", 4 << 20, compilation["build_child"])
    child = json.loads(child_raw)
    if child != compilation["child_result"] or child.get("runtime_identity") != runtime_before:
        raise ValueError("compile result changed its original child receipt")
    compiler, compiler_raw, cold_raw, nested_raw = load_cold(root, task, sources)
    if child["compiler"] != pin(compiler_raw) or child["cold"] != pin(cold_raw) or child["cold_nested"] != pin(nested_raw):
        raise ValueError("same-source cold/compiler changed between explicit phases")
    from tools.hia_compiler_resource_workspace_v2 import compiler_resource_workspace
    from tools.hia_selfhost_process_owner import run_owned
    workspace, provenance = compiler_resource_workspace(entry="f0")
    folder = task / "public-f0"
    emitted = read_public_build(root, folder, sources, sha256(compiler_raw).hexdigest(), workspace, provenance)
    if (emitted != child["emitted"]
            or read_owner_bundles(root, task / "owners", compiler, task / "cold.json", sources)[1] != child["owners"]):
        raise ValueError("complete public build/owners changed after compile-phase review")
    # New exclusive marker before any target request; an interrupted/failed
    # attempt is never silently retried in this task.
    new_json(task / "owned-start.json", {"compile_result": pin(raw), "plan": pin(plan_raw),
        "product_commit": PRODUCT_COMMIT, "product_tree": PRODUCT_TREE,
        "target_status": "NOT_YET_STARTED", "automatic_retry": False})
    state = {"compile_result": pin(raw), "source_before": new_json(task / "owned-source-before.json", source_before),
             "cases": [], "native_entry_count": 0, "automatic_retry": False}
    phase = "target-loader-capacity"
    try:
        if not emitted["owned_load_capacity_eligible"]:
            raise Hold("actual linked image exceeds the unchanged 1 MiB loader; target not started")
        source_pins = {name: plan["required_sources"][name]["sha256"] for name in ADAPTER_SOURCES}
        for label, source_name in (("small-bytesum", SMALL), ("full-selfhost", HISTORICAL_SELFHOST)):
            phase = label + ":before-owned-request"
            if source_binding(root, plan, map_path) != source_before or current_sources() != sources:
                raise ValueError("source changed before the fixed owned case")
            source, _ = read_file(root / source_name, PER_REGION, plan["required_sources"][source_name], private=False)
            oracle = child["oracles"][label]
            expected_path = task / "oracles" / (label + ".image.bin")
            if (Path(oracle["path"]) != expected_path
                    or oracle["input"] != plan["required_sources"][source_name]
                    or oracle.get("compiler") != pin(compiler_raw)):
                raise ValueError("actual reference does not belong to this input, compiler and fresh task")
            reference, _ = read_file(expected_path, IMAGE_LOAD_LIMIT, oracle["pin"])
            chain_key = "small_oracle_compilation" if label == "small-bytesum" else "full_oracle_compilation"
            reference_chain = read_compilation(task / "oracles", label, compiler, source)
            if reference_chain != child[chain_key] or reference_chain["image"] != oracle["pin"]:
                raise ValueError("fixed reference is not its complete same-B3 compilation chain")
            request_path, request_pin, request, initial = make_owned_request(
                root, folder, label, source, reference, emitted["build"], emitted["compiler_policy"], source_pins)
            case_state = {"case": label, "request": request_pin, "oracle": oracle["pin"],
                          "input": pin(source), "target_outcome": "PENDING"}
            state["cases"].append(case_state)
            phase = label + ":original-owned-adapter"
            owned = run_owned([sys.executable, "-I", "-B", str(root / ADAPTER),
                               str(request_path), request_pin["sha256"]],
                cwd=folder, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
                stdout_path=folder / (label + ".stdout"), stderr_path=folder / (label + ".stderr"),
                receipt_path=folder / (label + ".owner.json"),
                qualification_seconds=TARGET_SECONDS, cleanup_seconds=CLEANUP_SECONDS)
            new_json(folder / (label + ".owner-return.json"), owned)
            case_state["owner"] = owned
            case_state["owner_originals"] = owner_evidence(folder / (label + ".owner.json"), owned, TARGET_SECONDS,
                sources["tools/hia_selfhost_process_owner.py"],
                [sys.executable, "-I", "-B", str(root / ADAPTER), str(request_path), request_pin["sha256"]])
            phase = label + ":parent-after-owner-readback"
            deadline = time.monotonic() + POST_SECONDS
            observed = read_owned_observation(folder, label, request_pin, request, initial, owned, reference, emitted)
            case_state["observation"] = new_json(folder / (label + ".parent.json"), observed)
            case_state["target_outcome"] = observed["status"]
            state["native_entry_count"] += observed["adapter_report"]["native_calls"]
            if read_file(request_path, 65536, request_pin)[0] != wire(request):
                raise ValueError("actual owned request changed after complete cleanup")
            for arg, original in zip(request["arguments"], initial, strict=True):
                if read_file(folder / arg["input_name"], PER_REGION)[0] != original:
                    raise ValueError("retained original argument bytes changed")
            if (read_public_build(root, folder, sources, sha256(compiler_raw).hexdigest(), workspace, provenance) != emitted
                    or source_binding(root, plan, map_path) != source_before or current_sources() != sources
                    or load_cold(root, task, sources)[1:] != (compiler_raw, cold_raw, nested_raw)
                    or read_compilation(task / "oracles", label, compiler, source) != reference_chain):
                raise ValueError("source, public build, oracle or cold inputs changed after owned cleanup")
            if runtime_identity(plan) != runtime_before:
                raise ValueError("interpreter/dependency version changed after owned cleanup")
            check_time(deadline)
            if observed["status"] == "CAPACITY_HOLD":
                raise Hold(label + ": actual NO_SPACE under this compiler-owned capacity; no retry")
            if observed["status"] != "FINITE_INPUT_COMPILATION_PASS":
                raise ValueError(label + ": actual compiler result failed")
        state["source_after"] = new_json(task / "owned-source-after.json", source_before)
        result = {"schema": "hepta.audit.compiler-owned-rww-public-owned-result.v1",
            "status": "TWO_FIXED_INPUTS_COMPILED_UNDER_OWNED_RWW", "state": state,
            "product_commit": PRODUCT_COMMIT, "product_tree": PRODUCT_TREE,
            "plan": pin(plan_raw), "method": plan["method"], "source_map": plan["source_map"],
            "full_input_replaced_by_small_input": False,
            "all_input_equivalence_proved": False, "three_generation_v2_bootstrap": False,
            "installed_pass": False, "mcp_pass": False, "absolute_safety": False}
        finish_record(task / "owned-result.json", result,
                      {"status": result["status"], "actual_cases": 2,
                       "all_input_equivalence_proved": False}, deadline)
    except BaseException as exc:
        preserve_failure(task / "owned-failure.json", phase, exc, state)
        raise

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("compile", "owned", "build-child"), required=True)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--task", type=Path)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--plan-sha256")
    parser.add_argument("--source-map", type=Path)
    parser.add_argument("--compile-result-sha256")
    parser.add_argument("--request", type=Path)
    parser.add_argument("--request-sha256")
    args = parser.parse_args(argv)
    if sys.flags.isolated != 1 or not sys.dont_write_bytecode:
        raise ValueError("method requires isolated Python with bytecode disabled")
    if args.phase == "build-child":
        if not args.request or not args.request_sha256:
            raise ValueError("internal build child requires its exact request")
        build_child(args.request, args.request_sha256)
        return
    if not all((args.source, args.task, args.plan, args.plan_sha256, args.source_map)):
        raise ValueError("explicit source, task, plan SHA and complete source map required")
    if args.phase == "compile":
        if args.compile_result_sha256:
            raise ValueError("a new compile phase cannot reuse an old compile result")
        compiler_phase(args.source, args.task, args.plan, args.plan_sha256, args.source_map)
    else:
        owned_phase(args.source, args.task, args.plan, args.plan_sha256,
                    args.source_map, args.compile_result_sha256)

if __name__ == "__main__":
    main()
