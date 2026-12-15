"""One metadata-only SSH child via the configured alias; never executes scientific source."""
import hashlib
import json
import re
import shlex
import subprocess
import sys
import time

STARTED = time.monotonic()
EXPECTED_INPUT_SHA256 = "38847dc67ae68b7b6a588836af04e86f48b33b01bc5e42e558822627187ab2ac"
EXPECTED_REMOTE_SOURCE_SHA256 = "fd4e0723096f6702a4ad31cae260cfed2f8938a0b23fee9b33d694553760fd57"
EXPECTED_PROTOCOL_SHA256 = "c39c33ca21440f7cd611bd90efcbe3561831a04aec138ab167470a139168b9b2"
REMOTE_PYTHON = "/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
REMOTE_SOURCE = "\"\"\"Standard-library AST/hash metadata only. No scientific-source import or execution.\"\"\"\nimport time\nSTARTED = time.monotonic()\nimport ast\nimport hashlib\nimport json\nimport os\nfrom pathlib import Path\nimport resource\nimport signal\nimport sys\n\nEXPECTED_INPUT_SHA256 = \"38847dc67ae68b7b6a588836af04e86f48b33b01bc5e42e558822627187ab2ac\"\nEXPECTED_PACKAGE_SHA256 = \"c3b8ddeb3051a5dde641721f3e418e296c67c47f927d121ddb2e9a7baddadd29\"\nEXPECTED_PROTOCOL_SHA256 = \"c39c33ca21440f7cd611bd90efcbe3561831a04aec138ab167470a139168b9b2\"\nEXPECTED_PYTHON_SHA256 = \"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff\"\nMAX_INPUT_BYTES = 262144\nPYTHON_PATH = \"/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12\"\nPARSED = []\n\n\ndef digest(raw):\n    return hashlib.sha256(raw).hexdigest()\n\n\ndef require(ok, message):\n    if not ok:\n        raise ValueError(message)\n\n\ndef alarm_handler(_signum, _frame):\n    raise TimeoutError(\"10-second AST-only remote wall deadline\")\n\n\ndef static_value(node, environment):\n    \"\"\"Closed constant syntax only; no eval/exec/call, source imports or function bodies.\"\"\"\n    if isinstance(node, ast.Constant) and type(node.value) in (int, str, bool):\n        return node.value\n    if isinstance(node, ast.Name) and node.id in environment:\n        return environment[node.id]\n    if isinstance(node, ast.Dict):\n        return {static_value(k, environment): static_value(v, environment)\n                for k, v in zip(node.keys, node.values, strict=True)}\n    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):\n        return -static_value(node.operand, environment)\n    if isinstance(node, ast.BinOp):\n        a, b = static_value(node.left, environment), static_value(node.right, environment)\n        require(type(a) is int and type(b) is int, \"integer constant operands only\")\n        if isinstance(node.op, ast.Add):\n            return a+b\n        if isinstance(node.op, ast.Sub):\n            return a-b\n        if isinstance(node.op, ast.Mult):\n            return a*b\n        if isinstance(node.op, ast.LShift):\n            require(0 <= b <= 64, \"bounded constant shift\")\n            return a << b\n        if isinstance(node.op, ast.Pow):\n            require(0 <= b <= 8 and abs(a) <= 1024, \"bounded constant exponent\")\n            return a**b\n        if isinstance(node.op, ast.FloorDiv):\n            require(b != 0, \"nonzero constant divisor\")\n            return a//b\n    raise ValueError(\"nonconstant top-level expression refused: \" + type(node).__name__)\n\n\ndef top_level_assignments(tree):\n    environment = {}\n    for node in tree.body:\n        if isinstance(node, ast.Assign):\n            require(len(node.targets) == 1 and isinstance(node.targets[0], ast.Name),\n                    \"single constant assignment required\")\n            environment[node.targets[0].id] = static_value(node.value, environment)\n    return environment\n\n\ndef literal_rows(function):\n    nodes = [n.value for n in function.body if isinstance(n, ast.Assign)\n             and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)\n             and n.targets[0].id == \"rows\"]\n    require(len(nodes) == 1 and isinstance(nodes[0], ast.List), \"literal rows list required\")\n    return len(nodes[0].elts)\n\n\ndef run():\n    signal.signal(signal.SIGALRM, alarm_handler)\n    remaining_wall = 10 - (time.monotonic()-STARTED)\n    require(remaining_wall > 0, \"AST setup exceeded remote wall budget\")\n    signal.setitimer(signal.ITIMER_REAL, remaining_wall)\n    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))\n    resource.setrlimit(resource.RLIMIT_AS, (128*1024**2,)*2)\n    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})\n    require(len(sys.argv) == 2 and len(sys.argv[1]) == 40\n            and all(c in \"0123456789abcdef\" for c in sys.argv[1]), \"publication commit format\")\n    executable = Path(sys.executable)\n    require(executable.resolve(strict=True) == Path(PYTHON_PATH).resolve(strict=True), \"fixed Python path\")\n    require(sys.version_info[:2] == (3, 12), \"target Python 3.12 required\")\n    require(executable.stat().st_size <= 16*1024*1024, \"bounded Python image\")\n    executable_raw = executable.read_bytes()\n    require(digest(executable_raw) == EXPECTED_PYTHON_SHA256, \"fixed Python image SHA\")\n    raw = sys.stdin.buffer.read(MAX_INPUT_BYTES+1)\n    require(len(raw) <= MAX_INPUT_BYTES and digest(raw) == EXPECTED_INPUT_SHA256, \"input envelope identity\")\n    payload = json.loads(raw)\n    package_raw = payload[\"source_package_raw\"].encode(\"utf-8\")\n    require(digest(package_raw) == EXPECTED_PACKAGE_SHA256\n            == payload[\"source_package_sha256\"], \"immutable source package identity\")\n    package = json.loads(package_raw)\n    records = package[\"files\"]\n    require(len(records) == 14, \"exact source package extent\")\n    prefix = \"examples/wsp_ndu_q32_branch_dag/\"\n    files = {}\n    for record in records:\n        require(record[\"path\"].startswith(prefix), \"source prefix\")\n        name = record[\"path\"][len(prefix):]\n        require(\"/\" not in name and name not in files, \"flat unique source basename\")\n        value = record[\"content\"].encode(\"utf-8\")\n        require(len(value) == record[\"bytes\"] and digest(value) == record[\"sha256\"],\n                \"source member byte/hash identity\")\n        files[name] = value\n    protocol_raw = files[\"SOURCE_PROTOCOL.json\"]\n    require(digest(protocol_raw) == EXPECTED_PROTOCOL_SHA256 == payload[\"protocol_sha256\"],\n            \"protocol identity\")\n    protocol = json.loads(protocol_raw)\n    seal_raw = files[\"SOURCE_SEAL.json\"]\n    require(len(seal_raw) == protocol[\"source_seal\"][\"bytes\"]\n            and digest(seal_raw) == protocol[\"source_seal\"][\"sha256\"], \"source seal identity\")\n    seal = json.loads(seal_raw)\n    require(set(protocol[\"source_sha256\"]) == set(seal[\"files\"])\n            == set(files)-{\"SOURCE_SEAL.json\", \"SOURCE_PROTOCOL.json\"}, \"source whitelist\")\n    for name, record in seal[\"files\"].items():\n        require(record[\"sha256\"] == protocol[\"source_sha256\"][name]\n                == digest(files[name]) and record[\"bytes\"] == len(files[name]), \"source seal member\")\n    trees = {}\n    expected_parsed = {\n        \"contract.py\", \"api.py\", \"reference.py\", \"cases.py\", \"durable.py\",\n        \"integrity.py\", \"build.py\", \"qualify.py\", \"q32_branch_dag.pseudo\"}\n    for name in sorted(expected_parsed):\n        trees[name] = ast.parse(files[name].decode(\"utf-8\"), filename=name, mode=\"exec\")\n        PARSED.append(name)\n    constants = top_level_assignments(trees[\"contract.py\"])\n    for field, source_name in (\n        (\"integer_contract\", \"HIA_CONSTANTS\"), (\"support_sha256\", \"SUPPORT_PINS\"),\n        (\"compiler_source_sha256\", \"COMPILER_PINS\"), (\"build_budget\", \"BUILD_BUDGET\"),\n        (\"qualification_budget\", \"QUALIFICATION_BUDGET\"),\n        (\"compiler_repository\", \"COMPILER_REPOSITORY\"), (\"compiler_commit\", \"COMPILER_COMMIT\")):\n        require(protocol[field] == constants[source_name], \"protocol constant binding: \" + field)\n    old = payload[\"retained_q32_source\"].encode(\"utf-8\")\n    require(digest(old) == payload[\"retained_q32_source_sha256\"]\n            == constants[\"SUPPORT_PINS\"][\"wsp_ndu_q32_native/q32_path.pseudo\"], \"old Q32 source identity\")\n    retained_prefix = old[:old.index(b\"def overflow_kind\")]\n    require(files[\"q32_branch_dag.pseudo\"].startswith(retained_prefix),\n            \"retained signed_less and q32_product exact source prefix\")\n    case_constants = top_level_assignments(trees[\"cases.py\"])\n    case_functions = {n.name: n for n in trees[\"cases.py\"].body if isinstance(n, ast.FunctionDef)}\n    small = literal_rows(case_functions[\"valid_cases\"])\n    invalid = literal_rows(case_functions[\"invalid_native_cases\"])\n    host = literal_rows(case_functions[\"host_refusals\"])\n    require((small, invalid, host) == (30, 43, 10), \"literal matrix row counts\")\n    require((case_constants[\"VALID_CASES\"], case_constants[\"INVALID_NATIVE_CASES\"],\n             case_constants[\"ALIAS_NATIVE_CASES\"], case_constants[\"HOST_REFUSALS\"],\n             case_constants[\"MAX_NATIVE_CALLS\"]) == (33, 43, 2, 10, 78),\n            \"declared fixed matrix counts\")\n    require(not any(name.split(\".\")[0] in {\n        \"numpy\", \"scipy\", \"torch\", \"contract\", \"api\", \"cases\", \"reference\",\n        \"hepta\", \"author_support\"} for name in sys.modules), \"scientific import forbidden\")\n    elapsed = time.monotonic()-STARTED\n    require(elapsed <= 10, \"AST-only acceptance deadline\")\n    return {\n        \"schema\": \"wsp-ndu-q32-branch-dag-ast-metadata-result-v1\",\n        \"status\": \"PASS_STDLIB_AST_METADATA_ONLY\",\n        \"publication_commit_format_bound_not_network_verified\": sys.argv[1],\n        \"input_sha256\": digest(raw), \"source_package_sha256\": digest(package_raw),\n        \"source_protocol_sha256\": digest(protocol_raw), \"source_seal_sha256\": digest(seal_raw),\n        \"source_members_hashed\": 14, \"parsed_proposed_units\": PARSED,\n        \"parsed_proposed_unit_count\": len(PARSED),\n        \"retained_comparison_source_additional_parse\": 0,\n        \"retained_product_and_signed_comparison_source_prefix_exact\": True,\n        \"protocol_integer_support_compiler_and_budget_constants_equal\": True,\n        \"literal_small_valid_cases\": small, \"literal_invalid_cases\": invalid,\n        \"literal_host_cases\": host, \"case_objects_constructed\": 0,\n        \"declared_native_budget\": 78, \"declared_reference_dp_budget\": 66,\n        \"compiler_calls\": 0, \"native_calls\": 0, \"reference_dp_calls\": 0,\n        \"model_calls\": 0, \"solver_calls\": 0, \"checkpoint_reads\": 0,\n        \"source_imports\": 0, \"source_exec_or_eval\": 0,\n        \"python\": sys.version.split()[0], \"python_image_bytes\": len(executable_raw),\n        \"python_image_sha256\": digest(executable_raw),\n        \"cpu_affinity\": sorted(os.sched_getaffinity(0)),\n        \"address_space_limit_bytes\": 128*1024**2,\n        \"cpu_limit_seconds\": 10, \"alarm_wall_seconds\": 10,\n        \"wall_seconds\": elapsed,\n        \"scope\": \"syntax and immutable metadata only; not source semantics, compile success or qualification\"}\n\n\ntry:\n    result = run()\n    print(json.dumps(result, sort_keys=True, allow_nan=False), flush=True)\nexcept BaseException as exc:\n    print(json.dumps({\n        \"schema\": \"wsp-ndu-q32-branch-dag-ast-metadata-failure-v1\",\n        \"status\": \"FAIL_STDLIB_AST_METADATA_ONLY\", \"error_type\": type(exc).__name__,\n        \"error\": str(exc)[:4096], \"parsed_proposed_units\": PARSED,\n        \"compiler_calls\": 0, \"native_calls\": 0, \"reference_dp_calls\": 0,\n        \"model_calls\": 0, \"solver_calls\": 0, \"checkpoint_reads\": 0,\n        \"case_objects_constructed\": 0, \"source_imports\": 0,\n        \"source_exec_or_eval\": 0, \"wall_seconds\": time.monotonic()-STARTED},\n        sort_keys=True, allow_nan=False), flush=True)\n    raise\nfinally:\n    signal.setitimer(signal.ITIMER_REAL, 0.0)\n"
attempted = started = 0
child = None


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


try:
    if len(sys.argv) != 2 or re.fullmatch("[0-9a-f]{40}", sys.argv[1]) is None:
        raise ValueError("published commit must be supplied by root")
    raw = sys.stdin.buffer.read(262145)
    if len(raw) > 262144 or digest(raw) != EXPECTED_INPUT_SHA256:
        raise ValueError("frozen AST input bytes differ")
    if digest(REMOTE_SOURCE.encode("utf-8")) != EXPECTED_REMOTE_SOURCE_SHA256:
        raise ValueError("frozen remote AST source differs")
    remote_command = shlex.join([
        REMOTE_PYTHON, "-I", "-S", "-B", "-c", REMOTE_SOURCE, sys.argv[1]])
    command = ["/usr/bin/ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
               "rog-ts", remote_command]
    attempted = 1
    print(json.dumps({
        "schema": "wsp-ndu-q32-branch-dag-ast-transport-intent-v1",
        "publication_commit": sys.argv[1], "route": "h:mac -> configured ssh alias rog-ts",
        "source_protocol_sha256": EXPECTED_PROTOCOL_SHA256,
        "input_sha256": digest(raw), "remote_source_sha256": EXPECTED_REMOTE_SOURCE_SHA256,
        "ssh_launch_attempt_upper_bound": 1, "remote_ast_attempt_upper_bound": 1,
        "remote_ast_cpu_seconds": 10, "remote_ast_alarm_seconds": 10,
        "remote_ast_address_space_bytes": 134217728,
        "ssh_communicate_timeout_seconds": 25, "outer_operator_wall_seconds": 40,
        "model_calls": 0, "native_calls": 0, "compiler_calls": 0,
        "reference_dp_calls": 0, "case_objects_constructed": 0,
        "source_imports": 0, "no_retry": True}, sort_keys=True), flush=True)
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, start_new_session=False)
    started = 1
    timed_out = False
    try:
        stdout, stderr = child.communicate(raw, timeout=25)
    except subprocess.TimeoutExpired:
        timed_out = True
        child.kill()
        stdout, stderr = child.communicate(timeout=3)
    if len(stdout) > 262144 or len(stderr) > 65536:
        raise ValueError("bounded AST transport output extent exceeded")
    receipt = {
        "schema": "wsp-ndu-q32-branch-dag-ast-transport-result-v1",
        "publication_commit": sys.argv[1], "input_sha256": digest(raw),
        "source_protocol_sha256": EXPECTED_PROTOCOL_SHA256,
        "remote_source_sha256": EXPECTED_REMOTE_SOURCE_SHA256,
        "ssh_launch_attempts": attempted, "ssh_child_started": started,
        "ssh_returncode": child.returncode, "transport_timed_out": timed_out,
        "stdout_bytes": len(stdout), "stdout_sha256": digest(stdout),
        "stderr_bytes": len(stderr), "stderr_sha256": digest(stderr),
        "remote_stdout_utf8": stdout.decode("utf-8", errors="strict"),
        "remote_stderr_utf8": stderr.decode("utf-8", errors="replace"),
        "wall_seconds": time.monotonic()-STARTED,
        "compiler_calls": 0, "native_calls": 0, "reference_dp_calls": 0,
        "model_calls": 0, "solver_calls": 0, "checkpoint_reads": 0,
        "case_objects_constructed": 0, "source_imports": 0, "no_retry": True}
    if timed_out or child.returncode != 0:
        receipt["status"] = "TRANSPORT_OR_AST_FAILURE_RETAINED"
        print(json.dumps(receipt, sort_keys=True, allow_nan=False), flush=True)
        raise SystemExit(1)
    result = json.loads(stdout)
    passed = (
        result["status"] == "PASS_STDLIB_AST_METADATA_ONLY"
        and result["input_sha256"] == EXPECTED_INPUT_SHA256
        and result["source_protocol_sha256"] == EXPECTED_PROTOCOL_SHA256
        and result["parsed_proposed_unit_count"] == 9
        and result["retained_comparison_source_additional_parse"] == 0
        and result["publication_commit_format_bound_not_network_verified"] == sys.argv[1]
        and all(result[k] == 0 for k in (
            "compiler_calls", "native_calls", "reference_dp_calls", "model_calls",
            "solver_calls", "checkpoint_reads", "case_objects_constructed",
            "source_imports", "source_exec_or_eval")))
    receipt["status"] = "PASS_STDLIB_AST_METADATA_ONLY" if passed else "AST_RECEIPT_BINDING_FAILURE"
    print(json.dumps(receipt, sort_keys=True, allow_nan=False), flush=True)
    if not passed:
        raise SystemExit(1)
except BaseException as exc:
    print(json.dumps({
        "schema": "wsp-ndu-q32-branch-dag-ast-transport-failure-v1",
        "status": "FAILURE_RETAINED", "error_type": type(exc).__name__,
        "error": str(exc)[:4096], "ssh_launch_attempt_upper_bound": attempted,
        "ssh_child_started": started,
        "ssh_returncode_observed": child.returncode if child is not None else None,
        "wall_seconds": time.monotonic()-STARTED,
        "compiler_calls": 0, "native_calls": 0, "reference_dp_calls": 0,
        "model_calls": 0, "solver_calls": 0, "checkpoint_reads": 0,
        "case_objects_constructed": 0, "source_imports": 0, "no_retry": True},
        sort_keys=True, allow_nan=False), flush=True)
    raise
