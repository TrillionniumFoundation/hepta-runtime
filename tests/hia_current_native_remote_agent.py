#!/usr/bin/env python3
"""Explicit two-host preparation and byte-preserving transport for a fresh Agent.

The provider executes on its own host; the original installed service, parent
receipt, cold compiler, source identities and nineteen roles stay on the service
host. PREPARED and TRANSPORT_CONTROL_PASS never mean that a model ran or that the
original local-only Agent profile passed. Product files are never rewritten.
"""
from __future__ import annotations

import argparse
import copy
import fnmatch
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import time
import types

SERVICE_SCHEMA = "hepta.runtime.remote-agent-service-preparation.v1"
PUBLIC_SERVICE_SCHEMA = "hepta.runtime.remote-agent-service-public.v1"
ROUTE_SCHEMA = "hepta.runtime.remote-agent-provider-route.v1"
BRIDGE_SCHEMA = "hepta.runtime.remote-agent-transport-observation.v1"
FINAL_SCHEMA = "hepta.runtime.current-native-remote-fresh-agent.v1"
ORIGINAL_AGENT_SCHEMA = "hepta.runtime.current-native-fresh-agent.v1"
MODEL_WALL_SECONDS = 1800
MODEL_TOKEN_LIMIT = 2_000_000
MAX_CALLS = 192
WIRE_LIMIT = 32 << 20
LINE_LIMIT = 4 << 20
CONTROL_SECONDS = 30
OBSERVER_PATH = "tests/hia_current_native_remote_agent.py"
HASH = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def strict_json(raw):
    def unique(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    def nonfinite(value):
        raise ValueError("nonfinite JSON value: " + value)
    return json.loads(raw, object_pairs_hook=unique, parse_constant=nonfinite)


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def ordinary(path, maximum=64 << 20, mode=None):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and before.st_size <= maximum, "nonordinary or oversized input: " + str(path))
    if mode is not None:
        require(stat.S_IMODE(before.st_mode) == mode, "input mode changed")
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(len(raw) == before.st_size and all(getattr(before, k) == getattr(after, k) for k in fields),
            "input changed during read")
    return raw


def save_new(path, value):
    path = Path(path)
    raw = encoded(value) + b"\n"
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return pin(raw)


def same_input(path, expected, maximum=64 << 20):
    raw = ordinary(path, maximum)
    require(pin(raw) == expected, "captured physical input changed: " + str(path))
    return raw


def kernel_host_identity(label):
    require(type(label) is str and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", label),
            "explicit bounded host label required")
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "this profile requires a non-root Linux x86-64 host")
    with open("/proc/sys/kernel/random/boot_id", "rb") as stream:
        raw = stream.read(129)
    require(len(raw) == 37 and re.fullmatch(rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\n", raw), "kernel host identity missing")
    return {"configured_host": label, "node": os.uname().nodename,
            "system": os.uname().sysname, "release": os.uname().release,
            "machine": os.uname().machine, "uid": os.geteuid(), "boot_id_sha256": sha256(raw).hexdigest()}


def load_reference(root, filename, expected, captured=None):
    require(COMMIT.fullmatch(expected) is not None, "exact Runtime commit required")
    root = Path(root).resolve(strict=True)
    path = root / "tests" / filename
    raw = ordinary(path, 4 << 20)
    target = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                      "show", expected + ":tests/" + filename])
    require(raw == target, "Runtime reference differs from exact source: " + filename)
    if captured is not None:
        captured[str(path)] = pin(raw)
    module = types.ModuleType("remote_agent_" + filename.replace(".py", ""))
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def observer_identity(expected):
    require(COMMIT.fullmatch(expected) is not None, "exact observer commit required")
    path = Path(__file__).resolve(strict=True)
    root = path.parents[1]
    actual = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                      "rev-parse", "HEAD"], text=True).strip()
    require(actual == expected, "observer checkout is not the frozen observer commit")
    raw = ordinary(path, 4 << 20)
    wanted = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                      "show", expected + ":" + OBSERVER_PATH])
    require(raw == wanted, "observer source bytes changed")
    return {"root": str(root), "path": str(path), "commit": expected, **pin(raw)}


def python_identity():
    path = Path(sys.executable).resolve(strict=True)
    return {"path": str(path), "version": sys.version, **pin(ordinary(path, 64 << 20))}


def validate_namespace(namespace, output, runtime_head, hepta_head):
    require(type(namespace) is dict and set(namespace) ==
            {"output", "runtime", "hepta", "nonce", "request_prefix", "target_slot"},
            "private namespace is incomplete")
    base = {key: namespace[key] for key in ("output", "runtime", "hepta", "nonce")}
    require(base["output"] == str(Path(output).resolve(strict=True))
            and base["runtime"] == runtime_head and base["hepta"] == hepta_head
            and type(base["nonce"]) is str and re.fullmatch(r"[0-9a-f]{32}", base["nonce"]),
            "private namespace changed source, path or nonce")
    digest = sha256(encoded(base)).hexdigest()
    require(namespace["request_prefix"] == "fresh-agent-" + digest + "/"
            and namespace["target_slot"] == "fresh-agent-" + digest, "namespace digest changed")


def prepare_service(args):
    """Run the original parent/source/cold/install admission on the service host."""
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "service preparation requires Python -I -B")
    os.umask(0o077)
    runtime, source, parent_path = (Path(p).resolve(strict=True) for p in
                                    (args.runtime_source, args.hepta, args.parent_report))
    output = Path(args.output).absolute()
    require(not output.exists() and output.parent.resolve(strict=True) == output.parent
            and all(not output.is_relative_to(p) for p in (runtime, source, parent_path.parent)),
            "service preparation must be fresh and outside original inputs")
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    captured = {}
    def keep(path, maximum=64 << 20, mode=None):
        path = Path(path)
        raw = ordinary(path, maximum, mode)
        require(str(path) not in captured or captured[str(path)] == pin(raw), "captured input changed")
        captured[str(path)] = pin(raw)
        return raw
    started = time.monotonic_ns()
    record = {"schema": SERVICE_SCHEMA, "status": "HOLD", "model_invoked": False,
              "original_local_profile_pass": False, "checks": {}, "captured_inputs": captured}
    try:
        own = observer_identity(args.expected_observer_source)
        keep(own["path"], 4 << 20)
        modules = {name: load_reference(runtime, name, args.expected_runtime_source, captured) for name in (
            "hia_native_helper_mcp_integration.py", "hia_current_native_agent.py",
            "hia_current_native_acceptance.py", "hia_installed_public_jobs_integration.py",
            "hia_current_native_campaign.py", "hia_current_native_lifecycle.py")}
        common = modules["hia_native_helper_mcp_integration.py"]
        fresh = modules["hia_current_native_agent.py"]
        consumer = modules["hia_current_native_acceptance.py"]
        public = modules["hia_installed_public_jobs_integration.py"]
        campaign = modules["hia_current_native_campaign.py"]
        lifecycle = modules["hia_current_native_lifecycle.py"]
        sources = {"runtime": common.source_identity(runtime, args.expected_runtime_source),
                   "hepta": common.source_identity(source, args.expected_hepta_source)}
        imports = common.prepare_source_imports([source, runtime], private / "import-cache")
        sys.path.insert(0, str(source))
        from tools.hia_cold_compiler import read_cold_build_inputs
        from tools.hia_native_cold_chain import collection_members
        from tools.hia_agent_native_qualification import add_program, exhaustive_u8_workload
        parent_raw = keep(parent_path)
        require(pin(parent_raw)["sha256"] == args.parent_report_sha256, "original parent pin differs")
        parent = lifecycle.validate_parent(strict_json(parent_raw),
                                           args.expected_runtime_source, args.expected_hepta_source)
        catalog_raw = keep(source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 1 << 20)
        catalog_sha = sha256(catalog_raw).hexdigest()
        campaign.acceptance_parent(parent, sources, catalog_sha)
        selected_pin = campaign.candidate(strict_json(keep(runtime / campaign.PIN_PATH, 1 << 20)))
        require(selected_pin["commit"] == args.expected_hepta_source, "candidate changed product source")
        catalogs = campaign.catalogs(selected_pin, catalog_raw,
            keep(runtime / "src/mcp/hia_tool_catalog.json", 1 << 20),
            keep(runtime / "deploy/contracts/hepta-hia-agent-native-v1.json", 1 << 20))
        selected = parent["distribution_inputs"][0]
        package = keep(selected["package"], 512 << 20)
        require(sha256(package).hexdigest() == selected["package_sha256"], "original package changed")
        members, _ = collection_members(package, selected["package_sha256"])
        require({name: consumer.content(row) for name, row in members.items()} == selected["members"],
                "complete original package inventory changed")
        depot = Path(selected["depot"])
        require({p.name for p in depot.iterdir()} == set(members), "original depot inventory changed")
        for name, row in members.items():
            require(pin(keep(depot / name, 512 << 20, row["mode"])) == consumer.content(row),
                    "original installed member changed")
        inputs = read_cold_build_inputs(Path(selected["cold_report"]))
        require(inputs.source_head == args.expected_hepta_source and inputs.compiler == Path(selected["compiler"]),
                "original cold domain or compiler differs")
        for path, raw in inputs.files:
            require(keep(path) == raw, "original generation custody input changed")
        base = strict_json(keep(parent_path.parent / "private/input-runtime-config.json", mode=0o600))
        installation = parent_path.parent / "private/native-installation"
        _, original_config, manifest, binding = public.installed_binding(installation, base, catalog_raw)
        require(binding == parent["installed_binding"], "original nineteen-role authority changed")
        for name, expected in binding["roles"].items():
            require(pin(keep(Path(binding["controller_directory"]) / name, 2 << 20)) == expected,
                    "original controller role changed")
        for name in ("runtime-config.json", "worker.json", "hia-agent-worker"):
            keep(installation / name)
        keep(manifest, 1 << 20)
        require(original_config["hia_worker"]["timeout_seconds"] == 120, "original worker budget changed")
        config = copy.deepcopy(original_config)
        config["state_dir"] = str(private / "controller-state")
        require({k: v for k, v in config.items() if k != "state_dir"} ==
                {k: v for k, v in original_config.items() if k != "state_dir"},
                "remote preparation changed original installed authority")
        config_path = private / "runtime-config.json"
        save_new(config_path, config)
        config_raw = keep(config_path, 1 << 20, 0o600)
        environment = {k: v for k, v in common.clean_environment().items()
            if not k.startswith(("HIA_LOCAL_MCP_", "HEPTA_RUNTIME_WORKER_", "HEPTA_EFFECT_OWNER_"))}
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        service = depot / "hia-mcp-service"
        namespace = fresh.fresh_namespace(output, args.expected_runtime_source, args.expected_hepta_source)
        descriptor = {"schema": "hepta.runtime.fresh-agent-proxy.v1",
            "command": [str(service), str(config_path), sha256(config_raw).hexdigest(),
                        str(manifest), binding["controller_manifest_sha256"]],
            "cwd": str(source), "output": str(output / "proxy"), "service": pin(keep(service)),
            "bound_inputs": {str(config_path): pin(config_raw), str(manifest): pin(keep(manifest, 1 << 20))},
            "catalog_sha256": catalog_sha, "request_prefix": namespace["request_prefix"],
            "target_slot": namespace["target_slot"], "namespace": namespace, "environment": environment}
        descriptor_path = private / "proxy-descriptor.json"
        save_new(descriptor_path, descriptor)
        descriptor_pin = pin(keep(descriptor_path, 1 << 20, 0o600))
        task = {"schema": "hepta.runtime.fresh-agent-functional-task.v1",
            "baseline_core": add_program(redundant_additions=128, increment=17, module="fresh_native_agent"),
            "workload": exhaustive_u8_workload(increment=17),
            "objective": {"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
                "required_claims": ["core_admission", "behavior_equivalence", "encoding_check"],
                "allow_unchanged": True, "min_improvement_ratio": 0.0},
            "budget": {"max_candidates": 8, "max_model_tokens": MODEL_TOKEN_LIMIT,
                "max_total_wall_ms": MODEL_WALL_SECONDS * 1000, "max_native_wall_ms": 10000,
                "max_memory_bytes": "536870912"},
            "cost_policy": {"schema": "hepta.hia.agent.cost-policy.v1", "external_costs": {
                "model_tokens": None, "model_wall_ns": None, "discovery_wall_ns": None},
                "external_costs_complete": False, "expected_invocations": "0"},
            "catalog_sha256": catalog_sha, "request_prefix": namespace["request_prefix"],
            "target_slot": namespace["target_slot"], "namespace": namespace,
            "scope": "scalar functional maintenance exercise, not held-out repository maintenance or NDU evidence"}
        task_path = output / "task.json"
        save_new(task_path, task)
        task_pin = pin(keep(task_path, 4 << 20, 0o600))
        inputs.unchanged()
        for path, expected in captured.items():
            same_input(path, expected, max(1, expected["bytes"]))
        require(common.source_identity(runtime, args.expected_runtime_source) == sources["runtime"]
                and common.source_identity(source, args.expected_hepta_source) == sources["hepta"],
                "original source tuple changed")
        record.update(status="PREPARED", observer=own, service_host=kernel_host_identity(args.service_host),
            python=python_identity(), runtime_root=str(runtime), hepta_root=str(source), output=str(output),
            sources=sources, source_imports=imports, catalogs=catalogs,
            parent={"path": str(parent_path), **pin(parent_raw)},
            selected_distribution=selected, installed_binding=binding, original_installation=str(installation),
            original_worker_target=original_config["hosts"][consumer.HOST]["ssh_target"],
            namespace=namespace, descriptor=descriptor,
            descriptor_file={"path": str(descriptor_path), **descriptor_pin},
            task={"path": str(task_path), **task_pin},
            checks={"original_parent_pass_revalidated": True,
                    "same_source_original_cold_package_and_installed_roles": True,
                    "original_paths_and_authority_preserved": True,
                    "original_inputs_unchanged": True})
    except BaseException as exc:
        record["error"] = {"type": type(exc).__name__, "message": str(exc)}
    record["elapsed_ns"] = time.monotonic_ns() - started
    record["preparation_cost_scope"] = "Actual service-host observer work; no provider/model execution."
    result_pin = save_new(output / "prepared.json", record)
    print(json.dumps({"status": record["status"], "prepared": str(output / "prepared.json"), **result_pin}))
    return 0 if record["status"] == "PREPARED" else 1


def validate_prepared(value):
    require(type(value) is dict and value.get("schema") == SERVICE_SCHEMA and value.get("status") == "PREPARED"
            and value.get("model_invoked") is False and value.get("original_local_profile_pass") is False,
            "an explicit remote service preparation is required")
    required = ("original_parent_pass_revalidated", "same_source_original_cold_package_and_installed_roles",
                "original_paths_and_authority_preserved", "original_inputs_unchanged")
    require(all(value.get("checks", {}).get(k) is True for k in required), "remote preparation omitted original gates")
    require(type(value.get("captured_inputs")) is dict and value["captured_inputs"], "missing original input custody")
    return validate_service_bindings(value)


def validate_service_bindings(value):
    require(value["descriptor"]["command"][0] == str(Path(value["selected_distribution"]["depot"]) / "hia-mcp-service"),
            "prepared command is not the original installed service")
    require(value["descriptor"]["cwd"] == value["hepta_root"], "service source path was relocated")
    require(value["descriptor"]["service"] == value["selected_distribution"]["members"]["hia-mcp-service"],
            "service image differs from original package")
    require(value["descriptor_file"]["path"] == str(Path(value["output"]) / "private/proxy-descriptor.json"),
            "descriptor path changed")
    require(value["original_installation"] == str(Path(value["parent"]["path"]).parent / "private/native-installation"),
            "parent installation path was rewritten")
    config = str(Path(value["output"]) / "private/runtime-config.json")
    manifest = str(Path(value["installed_binding"]["controller_directory"]) / "hia-controller.json")
    inputs = value["descriptor"]["bound_inputs"]
    require(set(inputs) == {config, manifest}
            and inputs[manifest]["sha256"] == value["installed_binding"]["controller_manifest_sha256"],
            "descriptor does not preserve the original controller manifest")
    require(value["descriptor"]["command"] == [str(Path(value["selected_distribution"]["depot"]) / "hia-mcp-service"),
            config, inputs[config]["sha256"], manifest, inputs[manifest]["sha256"]],
            "native service arguments changed original authority")
    require(value["namespace"] == value["descriptor"]["namespace"]
            and value["namespace"]["request_prefix"] == value["descriptor"]["request_prefix"]
            and value["namespace"]["target_slot"] == value["descriptor"]["target_slot"],
            "prepared service namespace differs")
    return value


def inspect_service(path, expected_sha, observer_commit=None):
    require(HASH.fullmatch(expected_sha) is not None, "exact prepared receipt digest required")
    raw = ordinary(path, 64 << 20, mode=0o600)
    require(sha256(raw).hexdigest() == expected_sha, "prepared receipt changed")
    value = validate_prepared(strict_json(raw))
    own = observer_identity(observer_commit or value["observer"]["commit"])
    require(own == value["observer"], "service observer identity changed")
    require(kernel_host_identity(value["service_host"]["configured_host"]) == value["service_host"],
            "prepared service moved to another host or kernel")
    require(python_identity() == value["python"], "service interpreter changed")
    for name, expected in value["captured_inputs"].items():
        same_input(name, expected, max(1, expected["bytes"]))
    runtime = Path(value["runtime_root"])
    head = value["sources"]["runtime"]["commit"]
    common = load_reference(runtime, "hia_native_helper_mcp_integration.py", head)
    lifecycle = load_reference(runtime, "hia_current_native_lifecycle.py", head)
    public = load_reference(runtime, "hia_installed_public_jobs_integration.py", head)
    require(common.source_identity(runtime, head) == value["sources"]["runtime"]
            and common.source_identity(Path(value["hepta_root"]), value["sources"]["hepta"]["commit"]) == value["sources"]["hepta"],
            "service product source tuple changed")
    parent = lifecycle.validate_parent(strict_json(same_input(value["parent"]["path"], {
        k: value["parent"][k] for k in ("bytes", "sha256")})), head, value["sources"]["hepta"]["commit"])
    require(parent["installed_binding"] == value["installed_binding"]
            and parent["distribution_inputs"][0] == value["selected_distribution"], "original parent authority changed")
    base = strict_json(ordinary(Path(value["parent"]["path"]).parent / "private/input-runtime-config.json", mode=0o600))
    catalog = ordinary(Path(value["hepta_root"]) / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 1 << 20)
    require(public.installed_binding(Path(value["original_installation"]), base, catalog)[3] == value["installed_binding"],
            "original installed roles changed")
    descriptor_raw = same_input(value["descriptor_file"]["path"], {
        k: value["descriptor_file"][k] for k in ("bytes", "sha256")}, 1 << 20)
    require(strict_json(descriptor_raw) == value["descriptor"], "prepared descriptor was changed")
    validate_namespace(value["namespace"], value["output"], head, value["sources"]["hepta"]["commit"])
    return value, pin(raw)


def safe_target(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,255}", value),
            "select one explicit existing SSH alias or endpoint")
    return value


def public_preparation(value, prepared_path, prepared_pin):
    """Export public identities; keep service environment and credentials remote."""
    validate_prepared(value)
    names = ("status", "model_invoked", "original_local_profile_pass", "checks", "observer",
             "service_host", "python", "runtime_root", "hepta_root", "output", "sources",
             "catalogs", "parent", "selected_distribution", "installed_binding",
             "original_installation", "original_worker_target", "namespace", "descriptor_file", "task")
    result = {name: copy.deepcopy(value[name]) for name in names}
    result["schema"] = PUBLIC_SERVICE_SCHEMA
    result["descriptor"] = {k: copy.deepcopy(v) for k, v in value["descriptor"].items() if k != "environment"}
    result["private_environment_exported"] = False
    result["captured_inputs_pin"] = pin(encoded(value["captured_inputs"]))
    result["prepared"] = {"path": str(prepared_path), **prepared_pin}
    return result


def validate_public_preparation(value):
    require(type(value) is dict and value.get("schema") == PUBLIC_SERVICE_SCHEMA
            and value.get("status") == "PREPARED" and value.get("model_invoked") is False
            and value.get("original_local_profile_pass") is False
            and value.get("private_environment_exported") is False,
            "explicit public-only service preparation required")
    require("environment" not in value.get("descriptor", {}) and "captured_inputs" not in value,
            "private service data must not cross the provider boundary")
    required = ("original_parent_pass_revalidated", "same_source_original_cold_package_and_installed_roles",
                "original_paths_and_authority_preserved", "original_inputs_unchanged")
    require(all(value.get("checks", {}).get(k) is True for k in required), "public preparation omitted original gates")
    validate_service_bindings(value)
    require(HASH.fullmatch(value["prepared"]["sha256"]) is not None
            and value["prepared"]["path"] == str(Path(value["output"]) / "prepared.json"),
            "remote preparation path or pin changed")
    return value


def absolute_argument(value):
    require(type(value) is str and value.startswith("/") and "\x00" not in value
            and len(value.encode()) <= 4096 and not any(ord(c) < 32 for c in value),
            "bounded absolute remote argument required")
    return value


def ssh_command(ssh, target, remote_argv):
    absolute_argument(ssh)
    require(str(Path(ssh)) == ssh, "SSH path is not canonical syntax")
    require(remote_argv and all(type(v) is str and "\x00" not in v for v in remote_argv), "invalid remote argv")
    return [ssh, "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o",
            "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
            "-o", "RequestTTY=no", "-o", "PermitLocalCommand=no", "-o", "ProxyCommand=none",
            "-o", "ProxyJump=none", "-o", "SendEnv=-*", safe_target(target), shlex.join(remote_argv)]


def remote_bootstrap_argv(python, observer, observer_sha256, arguments):
    absolute_argument(python); absolute_argument(observer)
    require(HASH.fullmatch(observer_sha256) is not None, "remote observer bytes must be pinned")
    # The hash check is part of the explicit SSH command, so replacing the remote
    # script cannot turn its own claimed self-check into authority.
    loader = ("import hashlib,pathlib,stat,sys;"
        "p=pathlib.Path(sys.argv[1]);s=p.lstat();"
        "assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=4194304;"
        "b=p.read_bytes();assert len(b)==s.st_size and hashlib.sha256(b).hexdigest()==sys.argv[2];"
        "sys.argv=[str(p),*sys.argv[3:]];"
        "exec(compile(b,str(p),'exec'),{'__name__':'__main__','__file__':str(p)})")
    return [python, "-I", "-B", "-c", loader, observer, observer_sha256, *arguments]


def require_transport_only(value):
    require(value.get("model_invoked") is False and value.get("real_fresh_agent") is False
            and value.get("original_local_profile_pass") is False,
            "transport readiness cannot claim Agent or original local qualification")


def compare_wire(local_record, remote_record, local_client, local_native, remote_client, remote_native):
    for name, record in (("local SSH transport", local_record), ("remote native service", remote_record)):
        require(record.get("status") == "PASS" and record.get("service_returncode") == 0
                and record.get("pending_request_count") == 0 and record.get("raw_forwarding") is True
                and record.get("response_synthesis") is False and "cleanup_error" not in record,
                name + " is incomplete")
        require(record.get("read_bytes") == record.get("forwarded_bytes") == {"client": len(local_client), "native": len(local_native)}
                and record.get("queued_bytes") == {"client": 0, "native": 0}
                and record.get("files", {}).get("native.stderr") == pin(b""),
                name + " has unforwarded bytes")
    require(type(local_record.get("tool_calls")) is int and local_record["tool_calls"] == remote_record.get("tool_calls")
            and 0 <= local_record["tool_calls"] <= MAX_CALLS, "tool count differs across transport")
    require(local_client == remote_client and local_native == remote_native,
            "two-host raw MCP streams differ")
    require(local_record["files"]["client.raw"] == remote_record["files"]["client.raw"] == pin(local_client)
            and local_record["files"]["native.raw"] == remote_record["files"]["native.raw"] == pin(local_native),
            "two-host physical stream hashes differ")
    return {"client": pin(local_client), "native": pin(local_native), "byte_identical": True,
            "comparison_scope": "complete recorded streams; process authority is verified separately"}


def service_proxy(path, expected_sha, observer_commit):
    prepared, _ = inspect_service(path, expected_sha, observer_commit)
    fresh = load_reference(Path(prepared["runtime_root"]), "hia_current_native_agent.py",
                           prepared["sources"]["runtime"]["commit"])
    return fresh.stdio_proxy(prepared["descriptor_file"]["path"], prepared["descriptor_file"]["sha256"])


def validate_route(route):
    require(type(route) is dict and route.get("schema") == ROUTE_SCHEMA
            and route.get("status") == "PREPARED", "explicit provider-host route required")
    require_transport_only(route)
    service = validate_public_preparation(route["service_preparation"])
    require(route["provider_host"]["boot_id_sha256"] != service["service_host"]["boot_id_sha256"],
            "two-host profile cannot label one kernel as two hosts")
    require(route["product_sources"] == service["sources"], "route changed the common product tuple")
    require(route["original_parent"] == service["parent"], "route changed the original parent")
    require(route["proxy_descriptor"]["catalog_sha256"] == service["descriptor"]["catalog_sha256"]
            and route["proxy_descriptor"]["request_prefix"] == service["descriptor"]["request_prefix"]
            and route["proxy_descriptor"]["target_slot"] == service["descriptor"]["target_slot"],
            "route changed the catalog or mutation namespace")
    wanted = ssh_command(route["ssh"]["path"], route["ssh_target"], remote_bootstrap_argv(
        service["python"]["path"], service["observer"]["path"], service["observer"]["sha256"],
        ["service-proxy", "--prepared", route["remote_prepared"]["path"],
         "--prepared-sha256", route["remote_prepared"]["sha256"],
         "--expected-observer-source", service["observer"]["commit"]]))
    require(route["proxy_descriptor"]["command"] == wanted, "SSH route or remote authority arguments changed")
    require(route["proxy_descriptor"]["service"] == {k: route["ssh"][k] for k in ("bytes", "sha256")},
            "local SSH image was mislabeled")
    require(route["provider"]["version"] == "codex-cli 0.144.1"
            and route["provider"]["executable"]["path"] != route["ssh"]["path"],
            "provider must be the actual local official CLI, not an SSH launcher")
    return route


def provider_proxy(path, expected_sha):
    raw = ordinary(path, 64 << 20, mode=0o600)
    require(sha256(raw).hexdigest() == expected_sha, "provider route changed")
    route = validate_route(strict_json(raw))
    require(observer_identity(route["observer"]["commit"]) == route["observer"], "provider observer changed")
    require(kernel_host_identity(route["provider_host"]["configured_host"]) == route["provider_host"],
            "provider moved to another host or kernel")
    same_input(route["ssh"]["path"], {k: route["ssh"][k] for k in ("bytes", "sha256")}, 64 << 20)
    desc = route["proxy_descriptor_file"]
    desc_raw = same_input(desc["path"], {k: desc[k] for k in ("bytes", "sha256")}, 1 << 20)
    require(strict_json(desc_raw) == route["proxy_descriptor"], "local forwarding descriptor changed")
    fresh = load_reference(Path(route["provider_runtime_root"]), "hia_current_native_agent.py",
                           route["product_sources"]["runtime"]["commit"])
    started = time.monotonic_ns()
    code = fresh.stdio_proxy(desc["path"], desc["sha256"])
    record = {"schema": BRIDGE_SCHEMA, "status": "TRANSPORT_COMPLETE" if code == 0 else "HOLD",
              "provider_host": route["provider_host"], "service_host": route["service_preparation"]["service_host"],
              "ssh": route["ssh"], "target": route["ssh_target"], "route": pin(raw),
              "local_proxy_record": str(Path(route["proxy_descriptor"]["output"]) / "proxy.json"),
              "remote_proxy_record": str(Path(route["service_preparation"]["descriptor"]["output"]) / "proxy.json"),
              "elapsed_ns": time.monotonic_ns() - started,
              "local_process_is_ssh_transport": True, "provider_executed_here": False,
              "native_service_executed_locally": False, "original_local_profile_pass": False,
              "two_host_wire_equality_verified": False}
    save_new(Path(route["proxy_descriptor"]["output"]).parent / "bridge.json", record)
    return code



def file_identity(path, maximum=512 << 20):
    path = Path(path).resolve(strict=True)
    before = path.stat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= maximum
            and os.access(path, os.X_OK), "actual executable identity required")
    digest = sha256()
    with path.open("rb") as stream:
        first = stream.read(65536)
        require(first[:7] == b"\x7fELF\x02\x01\x01", "executable is not actual ELF64")
        digest.update(first)
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    after = path.stat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) for key in fields), "executable changed while hashing")
    return {"path": str(path), "bytes": before.st_size, "sha256": digest.hexdigest()}


def local_ssh_environment():
    # Authentication is performed locally by the configured SSH client. No agent
    # socket or login environment is exported to the service host.
    result = {key: os.environ[key] for key in ("HOME", "USER", "LOGNAME", "SSH_AUTH_SOCK") if key in os.environ}
    result.update(PATH="/usr/bin:/bin", LANG="C", LC_ALL="C")
    return result


def admitted_forwarded_environment(patterns, fixed, environment):
    require(not fixed, "SSH configuration contains fixed environment injection")
    require(all(type(p) is str and re.fullmatch(r"[A-Za-z0-9_*?]+", p) for p in patterns),
            "SSH environment pattern is outside the declared transport profile")
    names = {name for name in environment if any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)}
    require(names <= {"LANG", "LC_ALL"} and all(environment[name] == "C" for name in names),
            "SSH would export values beyond the explicit C locale")
    return {name: environment[name] for name in sorted(names)}


def public_ssh_route(command, environment):
    """Inspect effective routing without persisting credential/config values."""
    args = command[:-2] + ["-G", command[-2]]
    started = time.monotonic_ns()
    process = subprocess.run(args, env=environment, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
    require(process.returncode == 0 and not process.stderr and len(process.stdout) <= 1 << 20,
            "effective SSH configuration unavailable")
    fields, forwarded, fixed = {}, [], []
    for line in process.stdout.decode("utf-8", "strict").splitlines():
        name, _, value = line.partition(" ")
        if name in ("hostname", "user", "port", "hostkeyalias", "proxyjump", "proxycommand",
                    "stricthostkeychecking", "forwardagent", "requesttty", "permitlocalcommand"):
            fields[name] = value
        elif name == "sendenv" and value:
            forwarded.extend(value.split())
        elif name == "setenv" and value:
            fixed.extend(item.split("=", 1)[0] for item in value.split())
    exported = admitted_forwarded_environment(forwarded, fixed, environment)
    require(fields.get("stricthostkeychecking") in ("true", "yes")
            and fields.get("forwardagent") in ("false", "no")
            and fields.get("requesttty") in ("false", "no"),
            "effective SSH checks differ from the declared strict route")
    return {"public_fields": fields, "forwarded_locale": exported,
            "authentication_environment_forwarded": False, "private_config_exported": False,
            "config_observation_sha256": sha256(process.stdout).hexdigest(),
            "elapsed_ns": time.monotonic_ns() - started}


def prepare_provider(args):
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "provider preparation requires Python -I -B")
    os.umask(0o077)
    output = Path(args.output).absolute()
    runtime, source = Path(args.runtime_source).resolve(strict=True), Path(args.hepta).resolve(strict=True)
    own = observer_identity(args.expected_observer_source)
    require(not output.exists() and output.parent.resolve(strict=True) == output.parent
            and all(not output.is_relative_to(p) for p in (runtime, source, Path(own["root"]))),
            "provider output must be fresh and outside source checkouts")
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    workspace = private / "agent-workspace"
    workspace.mkdir(mode=0o700)
    started = time.monotonic_ns()
    report = {"schema": ROUTE_SCHEMA, "status": "HOLD", "model_invoked": False,
              "real_fresh_agent": False, "original_local_profile_pass": False, "commands": [],
              "credentials_copied": False}
    try:
        common = load_reference(runtime, "hia_native_helper_mcp_integration.py", args.expected_runtime_source)
        loaded = load_reference(runtime, "hia_current_native_agent_loaded.py", args.expected_runtime_source)
        sources = {"runtime": common.source_identity(runtime, args.expected_runtime_source),
                   "hepta": common.source_identity(source, args.expected_hepta_source)}
        provider_host = kernel_host_identity(args.provider_host)
        ssh = file_identity(args.ssh, 64 << 20)
        binary = file_identity(args.codex)
        require(HASH.fullmatch(args.expected_codex_sha256) is not None
                and binary["sha256"] == args.expected_codex_sha256, "official provider executable pin differs")
        env = local_ssh_environment()
        version = loaded.run_child([binary["path"], "--version"], output / "provider-version",
                                   cwd=workspace, env=env, wall_seconds=15)
        report["commands"].append({"role": "local-official-provider-version", **version})
        observed_version = ordinary(output / "provider-version/stdout.raw", 1024).decode().strip()
        require(observed_version == "codex-cli 0.144.1", "observed official CLI version differs")
        inspect_argv = remote_bootstrap_argv(args.remote_python, args.remote_observer,
            args.remote_observer_sha256, ["inspect-service", "--prepared", args.remote_prepared,
            "--prepared-sha256", args.remote_prepared_sha256,
            "--expected-observer-source", args.expected_observer_source])
        inspect_command = ssh_command(ssh["path"], args.ssh_target, inspect_argv)
        route_config = public_ssh_route(inspect_command, env)
        command = loaded.run_child(inspect_command, output / "remote-inspection", cwd=workspace,
                                   env=env, wall_seconds=CONTROL_SECONDS)
        report["commands"].append({"role": "original-service-host-admission", **command})
        public_raw = ordinary(output / "remote-inspection/stdout.raw", 4 << 20)
        service = validate_public_preparation(strict_json(public_raw))
        require(service["sources"] == sources and service["observer"]["commit"] == own["commit"]
                and service["observer"]["sha256"] == own["sha256"] == args.remote_observer_sha256
                and service["python"]["path"] == args.remote_python
                and service["observer"]["path"] == args.remote_observer,
                "remote inspection changed source, interpreter or observer authority")
        require(service["prepared"]["path"] == args.remote_prepared
                and service["prepared"]["sha256"] == args.remote_prepared_sha256,
                "remote inspection selected another original preparation")
        require(provider_host["boot_id_sha256"] != service["service_host"]["boot_id_sha256"],
                "the distinct-host profile observed one kernel")
        remote_command = remote_bootstrap_argv(service["python"]["path"], service["observer"]["path"],
            service["observer"]["sha256"], ["service-proxy", "--prepared", args.remote_prepared,
            "--prepared-sha256", args.remote_prepared_sha256,
            "--expected-observer-source", args.expected_observer_source])
        descriptor = {"schema": "hepta.runtime.fresh-agent-proxy.v1",
            "command": ssh_command(ssh["path"], args.ssh_target, remote_command),
            "cwd": str(workspace), "output": str(output / "transport-proxy"),
            "service": {k: ssh[k] for k in ("bytes", "sha256")}, "bound_inputs": {},
            "catalog_sha256": service["descriptor"]["catalog_sha256"],
            "request_prefix": service["descriptor"]["request_prefix"],
            "target_slot": service["descriptor"]["target_slot"], "namespace": service["namespace"],
            "environment": env}
        descriptor_path = private / "transport-proxy-descriptor.json"
        descriptor_pin = save_new(descriptor_path, descriptor)
        report.update(status="PREPARED", observer=own, provider_host=provider_host, python=python_identity(),
            provider_runtime_root=str(runtime), provider_hepta_root=str(source), product_sources=sources,
            provider={"executable": binary, "version": observed_version, "weight_identity_attested": False,
                      "monetary_cost": None, "authentication_material_exported": False},
            ssh=ssh, ssh_target=safe_target(args.ssh_target), effective_ssh_route=route_config,
            service_preparation=service, remote_prepared=service["prepared"],
            original_parent=service["parent"], public_remote_receipt=pin(public_raw),
            proxy_descriptor=descriptor,
            proxy_descriptor_file={"path": str(descriptor_path), **descriptor_pin},
            workspace=str(workspace), output=str(output),
            original_budgets={"model_wall_seconds": MODEL_WALL_SECONDS, "observed_model_tokens": MODEL_TOKEN_LIMIT,
                              "maximum_wire_calls": MAX_CALLS, "wire_limit_bytes": WIRE_LIMIT,
                              "line_limit_bytes": LINE_LIMIT, "token_limit_is_inflight_hard_bound": False},
            cost_scope="Observed preparation/SSH work only; no model invocation or Agent qualification.")
        validate_route(report)
        require(file_identity(binary["path"]) == binary and file_identity(ssh["path"], 64 << 20) == ssh,
                "provider or SSH executable changed during preparation")
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
    report["elapsed_ns"] = time.monotonic_ns() - started
    report_pin = save_new(output / "route.json", report)
    print(json.dumps({"status": report["status"], "route": str(output / "route.json"), **report_pin}))
    return 0 if report["status"] == "PREPARED" else 1



def wire_control_service(output, nonce):
    """A clearly labelled non-product peer for real transport controls only."""
    require(re.fullmatch(r"[0-9a-f]{32}", nonce) is not None, "control nonce required")
    output = Path(output).absolute()
    require(not output.exists() and output.parent.resolve(strict=True) == output.parent,
            "transport control output must be fresh")
    os.umask(0o077)
    output.mkdir(mode=0o700)
    started = time.monotonic_ns()
    record = {"schema": "hepta.runtime.remote-agent-wire-control.v1", "status": "HOLD",
              "nonce": nonce, "model_invoked": False, "real_fresh_agent": False,
              "original_local_profile_pass": False, "product_service": False,
              "native_installation_qualification_claimed": False, "requests": 0}
    seen = set()
    try:
        with (output / "client.raw").open("xb") as client, (output / "native.raw").open("xb") as native:
            while True:
                line = sys.stdin.buffer.readline(LINE_LIMIT + 2)
                if not line:
                    break
                client.write(line)
                client.flush()
                os.fsync(client.fileno())
                require(client.tell() <= WIRE_LIMIT and len(line) <= LINE_LIMIT + 1 and line.endswith(b"\n"),
                        "incomplete or oversized control line")
                value = strict_json(line)
                require(type(value) is dict and value.get("jsonrpc") == "2.0", "control JSON-RPC envelope")
                method = value.get("method")
                if "id" not in value:
                    require(method == "notifications/initialized", "control notification refused")
                    continue
                identifier = value["id"]
                require(type(identifier) in (str, int), "control exact request ID required")
                key = (type(identifier).__name__, str(identifier))
                require(key not in seen and len(seen) < 8, "control duplicate or excessive request")
                seen.add(key)
                require(method in ("initialize", "ping", "tools/list"), "control cannot execute product tools")
                if method == "initialize":
                    result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                              "serverInfo": {"name": "hepta-transport-control", "version": "1", "nonce": nonce}}
                elif method == "tools/list":
                    result = {"tools": [], "control_nonce": nonce}
                else:
                    result = {"control_nonce": nonce}
                # Deliberate whitespace is part of the byte-preservation witness.
                response = b'{ "jsonrpc" : "2.0", "id" : ' + encoded(identifier) + b', "result" : ' + encoded(result) + b' }\n'
                native.write(response)
                native.flush()
                os.fsync(native.fileno())
                sys.stdout.buffer.write(response)
                sys.stdout.buffer.flush()
                record["requests"] += 1
            require(record["requests"] > 0, "empty control did not exercise transport")
        record["status"] = "TRANSPORT_CONTROL_PASS"
    except BaseException as exc:
        record["error"] = {"type": type(exc).__name__, "message": str(exc)}
    record["elapsed_ns"] = time.monotonic_ns() - started
    record["files"] = {name: pin(ordinary(output / name, WIRE_LIMIT)) for name in ("client.raw", "native.raw")}
    save_new(output / "control.json", record)
    return 0 if record["status"] == "TRANSPORT_CONTROL_PASS" else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare-service")
    for name in ("runtime-source", "hepta", "parent-report", "output"):
        prepare.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime-source", "expected-hepta-source", "parent-report-sha256",
                 "expected-observer-source", "service-host"):
        prepare.add_argument("--" + name, required=True)
    for name in ("inspect-service", "service-proxy"):
        p = commands.add_parser(name)
        p.add_argument("--prepared", type=Path, required=True)
        p.add_argument("--prepared-sha256", required=True)
        p.add_argument("--expected-observer-source", required=True)
    proxy = commands.add_parser("provider-proxy")
    proxy.add_argument("--route", type=Path, required=True)
    proxy.add_argument("--route-sha256", required=True)
    provider = commands.add_parser("prepare-provider")
    for name in ("runtime-source", "hepta", "output", "codex", "ssh"):
        provider.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime-source", "expected-hepta-source", "expected-observer-source",
                 "expected-codex-sha256", "provider-host", "ssh-target", "remote-python",
                 "remote-observer", "remote-observer-sha256", "remote-prepared", "remote-prepared-sha256"):
        provider.add_argument("--" + name, required=True)
    control = commands.add_parser("wire-control-service")
    control.add_argument("--output", type=Path, required=True)
    control.add_argument("--nonce", required=True)
    args = parser.parse_args(argv)
    if args.command == "prepare-service":
        return prepare_service(args)
    if args.command == "prepare-provider":
        return prepare_provider(args)
    if args.command == "wire-control-service":
        return wire_control_service(args.output, args.nonce)
    if args.command == "inspect-service":
        value, receipt = inspect_service(args.prepared, args.prepared_sha256, args.expected_observer_source)
        print(json.dumps(public_preparation(value, args.prepared, receipt), sort_keys=True))
        return 0
    if args.command == "service-proxy":
        return service_proxy(args.prepared, args.prepared_sha256, args.expected_observer_source)
    return provider_proxy(args.route, args.route_sha256)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--stdio-proxy":
        raise SystemExit(provider_proxy(sys.argv[2], sys.argv[3]))
    raise SystemExit(main())
