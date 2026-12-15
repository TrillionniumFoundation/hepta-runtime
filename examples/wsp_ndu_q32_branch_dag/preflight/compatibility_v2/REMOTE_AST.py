"""Standard-library AST/hash metadata only. No scientific-source import or execution."""
import time
STARTED = time.monotonic()
import ast
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import sys

EXPECTED_INPUT_SHA256 = "38847dc67ae68b7b6a588836af04e86f48b33b01bc5e42e558822627187ab2ac"
EXPECTED_PACKAGE_SHA256 = "c3b8ddeb3051a5dde641721f3e418e296c67c47f927d121ddb2e9a7baddadd29"
EXPECTED_PROTOCOL_SHA256 = "c39c33ca21440f7cd611bd90efcbe3561831a04aec138ab167470a139168b9b2"
EXPECTED_PYTHON_SHA256 = "869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
MAX_INPUT_BYTES = 262144
PYTHON_PATH = "/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
PARSED = []


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def alarm_handler(_signum, _frame):
    raise TimeoutError("10-second AST-only remote wall deadline")


def static_value(node, environment):
    """Closed constant syntax only; no eval/exec/call, source imports or function bodies."""
    if isinstance(node, ast.Constant) and type(node.value) in (int, str, bool):
        return node.value
    if isinstance(node, ast.Name) and node.id in environment:
        return environment[node.id]
    if isinstance(node, ast.Dict):
        return {static_value(k, environment): static_value(v, environment)
                for k, v in zip(node.keys, node.values, strict=True)}
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        return -static_value(node.operand, environment)
    if isinstance(node, ast.BinOp):
        a, b = static_value(node.left, environment), static_value(node.right, environment)
        require(type(a) is int and type(b) is int, "integer constant operands only")
        if isinstance(node.op, ast.Add):
            return a+b
        if isinstance(node.op, ast.Sub):
            return a-b
        if isinstance(node.op, ast.Mult):
            return a*b
        if isinstance(node.op, ast.LShift):
            require(0 <= b <= 64, "bounded constant shift")
            return a << b
        if isinstance(node.op, ast.Pow):
            require(0 <= b <= 8 and abs(a) <= 1024, "bounded constant exponent")
            return a**b
        if isinstance(node.op, ast.FloorDiv):
            require(b != 0, "nonzero constant divisor")
            return a//b
    raise ValueError("nonconstant top-level expression refused: " + type(node).__name__)


def top_level_assignments(tree):
    environment = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            require(len(node.targets) == 1 and isinstance(node.targets[0], ast.Name),
                    "single constant assignment required")
            environment[node.targets[0].id] = static_value(node.value, environment)
    return environment


def literal_rows(function):
    nodes = [n.value for n in function.body if isinstance(n, ast.Assign)
             and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
             and n.targets[0].id == "rows"]
    require(len(nodes) == 1 and isinstance(nodes[0], ast.List), "literal rows list required")
    return len(nodes[0].elts)


def run():
    signal.signal(signal.SIGALRM, alarm_handler)
    remaining_wall = 10 - (time.monotonic()-STARTED)
    require(remaining_wall > 0, "AST setup exceeded remote wall budget")
    signal.setitimer(signal.ITIMER_REAL, remaining_wall)
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (128*1024**2,)*2)
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    require(len(sys.argv) == 2 and len(sys.argv[1]) == 40
            and all(c in "0123456789abcdef" for c in sys.argv[1]), "publication commit format")
    executable = Path(sys.executable)
    require(executable.resolve(strict=True) == Path(PYTHON_PATH).resolve(strict=True), "fixed Python path")
    require(sys.version_info[:2] == (3, 12), "target Python 3.12 required")
    require(executable.stat().st_size <= 32*1024*1024, "bounded Python image")
    executable_raw = executable.read_bytes()
    require(digest(executable_raw) == EXPECTED_PYTHON_SHA256, "fixed Python image SHA")
    raw = sys.stdin.buffer.read(MAX_INPUT_BYTES+1)
    require(len(raw) <= MAX_INPUT_BYTES and digest(raw) == EXPECTED_INPUT_SHA256, "input envelope identity")
    payload = json.loads(raw)
    package_raw = payload["source_package_raw"].encode("utf-8")
    require(digest(package_raw) == EXPECTED_PACKAGE_SHA256
            == payload["source_package_sha256"], "immutable source package identity")
    package = json.loads(package_raw)
    records = package["files"]
    require(len(records) == 14, "exact source package extent")
    prefix = "examples/wsp_ndu_q32_branch_dag/"
    files = {}
    for record in records:
        require(record["path"].startswith(prefix), "source prefix")
        name = record["path"][len(prefix):]
        require("/" not in name and name not in files, "flat unique source basename")
        value = record["content"].encode("utf-8")
        require(len(value) == record["bytes"] and digest(value) == record["sha256"],
                "source member byte/hash identity")
        files[name] = value
    protocol_raw = files["SOURCE_PROTOCOL.json"]
    require(digest(protocol_raw) == EXPECTED_PROTOCOL_SHA256 == payload["protocol_sha256"],
            "protocol identity")
    protocol = json.loads(protocol_raw)
    seal_raw = files["SOURCE_SEAL.json"]
    require(len(seal_raw) == protocol["source_seal"]["bytes"]
            and digest(seal_raw) == protocol["source_seal"]["sha256"], "source seal identity")
    seal = json.loads(seal_raw)
    require(set(protocol["source_sha256"]) == set(seal["files"])
            == set(files)-{"SOURCE_SEAL.json", "SOURCE_PROTOCOL.json"}, "source whitelist")
    for name, record in seal["files"].items():
        require(record["sha256"] == protocol["source_sha256"][name]
                == digest(files[name]) and record["bytes"] == len(files[name]), "source seal member")
    trees = {}
    expected_parsed = {
        "contract.py", "api.py", "reference.py", "cases.py", "durable.py",
        "integrity.py", "build.py", "qualify.py", "q32_branch_dag.pseudo"}
    for name in sorted(expected_parsed):
        trees[name] = ast.parse(files[name].decode("utf-8"), filename=name, mode="exec")
        PARSED.append(name)
    constants = top_level_assignments(trees["contract.py"])
    for field, source_name in (
        ("integer_contract", "HIA_CONSTANTS"), ("support_sha256", "SUPPORT_PINS"),
        ("compiler_source_sha256", "COMPILER_PINS"), ("build_budget", "BUILD_BUDGET"),
        ("qualification_budget", "QUALIFICATION_BUDGET"),
        ("compiler_repository", "COMPILER_REPOSITORY"), ("compiler_commit", "COMPILER_COMMIT")):
        require(protocol[field] == constants[source_name], "protocol constant binding: " + field)
    old = payload["retained_q32_source"].encode("utf-8")
    require(digest(old) == payload["retained_q32_source_sha256"]
            == constants["SUPPORT_PINS"]["wsp_ndu_q32_native/q32_path.pseudo"], "old Q32 source identity")
    retained_prefix = old[:old.index(b"def overflow_kind")]
    require(files["q32_branch_dag.pseudo"].startswith(retained_prefix),
            "retained signed_less and q32_product exact source prefix")
    case_constants = top_level_assignments(trees["cases.py"])
    case_functions = {n.name: n for n in trees["cases.py"].body if isinstance(n, ast.FunctionDef)}
    small = literal_rows(case_functions["valid_cases"])
    invalid = literal_rows(case_functions["invalid_native_cases"])
    host = literal_rows(case_functions["host_refusals"])
    require((small, invalid, host) == (30, 43, 10), "literal matrix row counts")
    require((case_constants["VALID_CASES"], case_constants["INVALID_NATIVE_CASES"],
             case_constants["ALIAS_NATIVE_CASES"], case_constants["HOST_REFUSALS"],
             case_constants["MAX_NATIVE_CALLS"]) == (33, 43, 2, 10, 78),
            "declared fixed matrix counts")
    require(not any(name.split(".")[0] in {
        "numpy", "scipy", "torch", "contract", "api", "cases", "reference",
        "hepta", "author_support"} for name in sys.modules), "scientific import forbidden")
    elapsed = time.monotonic()-STARTED
    require(elapsed <= 10, "AST-only acceptance deadline")
    return {
        "schema": "wsp-ndu-q32-branch-dag-ast-metadata-result-v1",
        "status": "PASS_STDLIB_AST_METADATA_ONLY",
        "publication_commit_format_bound_not_network_verified": sys.argv[1],
        "input_sha256": digest(raw), "source_package_sha256": digest(package_raw),
        "source_protocol_sha256": digest(protocol_raw), "source_seal_sha256": digest(seal_raw),
        "source_members_hashed": 14, "parsed_proposed_units": PARSED,
        "parsed_proposed_unit_count": len(PARSED),
        "retained_comparison_source_additional_parse": 0,
        "retained_product_and_signed_comparison_source_prefix_exact": True,
        "protocol_integer_support_compiler_and_budget_constants_equal": True,
        "literal_small_valid_cases": small, "literal_invalid_cases": invalid,
        "literal_host_cases": host, "case_objects_constructed": 0,
        "declared_native_budget": 78, "declared_reference_dp_budget": 66,
        "compiler_calls": 0, "native_calls": 0, "reference_dp_calls": 0,
        "model_calls": 0, "solver_calls": 0, "checkpoint_reads": 0,
        "source_imports": 0, "source_exec_or_eval": 0,
        "python": sys.version.split()[0], "python_image_bytes": len(executable_raw),
        "python_image_sha256": digest(executable_raw),
        "cpu_affinity": sorted(os.sched_getaffinity(0)),
        "address_space_limit_bytes": 128*1024**2,
        "cpu_limit_seconds": 10, "alarm_wall_seconds": 10,
        "wall_seconds": elapsed,
        "scope": "syntax and immutable metadata only; not source semantics, compile success or qualification"}


try:
    result = run()
    print(json.dumps(result, sort_keys=True, allow_nan=False), flush=True)
except BaseException as exc:
    print(json.dumps({
        "schema": "wsp-ndu-q32-branch-dag-ast-metadata-failure-v1",
        "status": "FAIL_STDLIB_AST_METADATA_ONLY", "error_type": type(exc).__name__,
        "error": str(exc)[:4096], "parsed_proposed_units": PARSED,
        "compiler_calls": 0, "native_calls": 0, "reference_dp_calls": 0,
        "model_calls": 0, "solver_calls": 0, "checkpoint_reads": 0,
        "case_objects_constructed": 0, "source_imports": 0,
        "source_exec_or_eval": 0, "wall_seconds": time.monotonic()-STARTED},
        sort_keys=True, allow_nan=False), flush=True)
    raise
finally:
    signal.setitimer(signal.ITIMER_REAL, 0.0)
