#!/usr/bin/env python3
"""Explicit two-host preparation and byte-preserving transport for a fresh Agent.

The provider executes on its own host; the original installed service, parent
receipt, cold compiler, source identities and nineteen roles stay on the service
host. PREPARED and TRANSPORT_CONTROL_PASS never mean that a model ran or that the
original local-only Agent profile passed. Product files are never rewritten.
"""
from __future__ import annotations

import argparse
from collections import Counter
import select
import signal
import struct
import traceback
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
PROVIDER_SCHEMA = "hepta.runtime.remote-agent-provider-execution.v1"
BUNDLE_SCHEMA = "hepta.runtime.remote-agent-provider-export.v1"
BUNDLE_LIMIT = 256 << 20
BUNDLE_MAGIC = b"HIAREM01"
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
    return {"path": str(Path(sys.executable).absolute()), "resolved_path": str(path),
            "prefix": sys.prefix, "version": sys.version, **pin(ordinary(path, 64 << 20))}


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
        require(callable(getattr(consumer, "verify_native_terminal_observation", None)),
                "selected Runtime lacks the strict original native terminal reader")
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
            task={"path": str(task_path), **task_pin}, functional_task=task,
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
             "original_installation", "original_worker_target", "namespace", "descriptor_file", "task", "functional_task")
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
    validate_functional_task(value)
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
    require(route["remote_prepared"] == service["prepared"], "route changed the original service preparation")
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


def agent_prompt(task):
    instruction = (
        "You are a fresh Agent using an actual installed HIA native MCP service. "
        "Discover its manifest, language, examples and diagnostics as needed. Starting only from the "
        "baseline Core and workload below, author your own behavior-preserving smaller candidate. "
        "Use all eleven HIA tools yourself through hia_native. Import the baseline unchanged, "
        "bind the complete workload and objective, inspect the program, verify both Core admission "
        "and behavior equivalence, emit actual native artifacts, independently request encoding_check "
        "for the emitted candidate, evaluate the complete workload, adopt an improved candidate once, "
        "then roll back to the generation reported as previous by that adoption. "
        "Do not claim improvement unless the actual tool receipts establish it. "
        "All mutation request_key values must begin with request_prefix. Use only the specified "
        "target_slot; its initial generation and epoch are both string zero. If a request returns "
        "accepted, replay precisely the same tool and arguments, including request_key, until it "
        "returns a terminal result; do not invent a replacement request. The task budget cost_policy "
        "must be an artifact reference to the supplied cost policy. Record unknown model costs as "
        "unknown; they are measured independently after your run. Never use shell, files, browser, "
        "another server or another Agent. End with a concise account of the actual receipts, "
        "including any refusal or failure. You have 1800 seconds, at most 192 MCP calls and the "
        "observed token allowance below. No hidden test or candidate answer is supplied.\n"
    )
    return instruction.encode() + encoded(task) + b"\n"

def provider_cli_command(fresh, python, binary, model, proxy, descriptor_path, descriptor_sha256, workspace, output):
    require(type(model) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", model),
            "one explicit bounded model selector is required")
    command = [str(binary), "exec", "--json", "--ephemeral", "--ignore-user-config",
        "--strict-config", "--sandbox", "read-only", "--skip-git-repo-check",
        "--cd", str(workspace), "-m", model]
    settings = {
        "web_search": '"disabled"',
        "sqlite_home": json.dumps(str(output / "cli-state")),
        "log_dir": json.dumps(str(output / "cli-logs")),
        "model_reasoning_effort": '"medium"',
    }
    for name in ("shell_tool", "apps", "plugins", "memories", "multi_agent",
                 "browser_use", "browser_use_external", "in_app_browser", "computer_use",
                 "image_generation", "code_mode", "code_mode_host"):
        settings["features." + name] = "false"
    server = {"command": python,
              "args": ["-I", "-B", str(proxy), "--stdio-proxy", str(descriptor_path), descriptor_sha256],
              "cwd": str(workspace), "required": True, "startup_timeout_sec": 30,
              "tool_timeout_sec": 180, "enabled_tools": sorted(fresh.TOOLS)}
    settings["mcp_servers." + fresh.SERVER] = "{ " + ", ".join(
        key + " = " + json.dumps(value, ensure_ascii=False) for key, value in server.items()) + " }"
    for key, value in settings.items():
        command.extend(("-c", key + "=" + value))
    return [*command, "-"]



def validate_functional_task(service):
    task = service["functional_task"]
    require(pin(encoded(task) + b"\n") == {k: service["task"][k] for k in ("bytes", "sha256")},
            "public task differs from its original physical bytes")
    require(task.get("schema") == "hepta.runtime.fresh-agent-functional-task.v1"
            and task.get("namespace") == service["namespace"]
            and task.get("request_prefix") == service["namespace"]["request_prefix"]
            and task.get("target_slot") == service["namespace"]["target_slot"]
            and task.get("catalog_sha256") == service["descriptor"]["catalog_sha256"],
            "public task changed its native authority or namespace")
    require(task.get("budget") == {"max_candidates": 8, "max_model_tokens": MODEL_TOKEN_LIMIT,
            "max_total_wall_ms": MODEL_WALL_SECONDS * 1000, "max_native_wall_ms": 10000,
            "max_memory_bytes": "536870912"}, "original task budgets changed")
    return task


def inspect_route(path, expected_sha):
    require(HASH.fullmatch(expected_sha) is not None, "exact provider route digest required")
    raw = ordinary(path, 64 << 20, mode=0o600)
    require(sha256(raw).hexdigest() == expected_sha, "provider route changed")
    route = validate_route(strict_json(raw))
    require(observer_identity(route["observer"]["commit"]) == route["observer"],
            "provider observer changed")
    require(kernel_host_identity(route["provider_host"]["configured_host"]) == route["provider_host"]
            and python_identity() == route["python"], "provider host or interpreter changed")
    for name in ("ssh",):
        require(file_identity(route[name]["path"], 64 << 20) == route[name], "transport executable changed")
    require(file_identity(route["provider"]["executable"]["path"]) == route["provider"]["executable"],
            "actual local provider executable changed")
    common = load_reference(Path(route["provider_runtime_root"]), "hia_native_helper_mcp_integration.py",
                            route["product_sources"]["runtime"]["commit"])
    require(common.source_identity(Path(route["provider_runtime_root"]),
                route["product_sources"]["runtime"]["commit"]) == route["product_sources"]["runtime"]
            and common.source_identity(Path(route["provider_hepta_root"]),
                route["product_sources"]["hepta"]["commit"]) == route["product_sources"]["hepta"],
            "provider product source tuple changed")
    descriptor = route["proxy_descriptor_file"]
    require(strict_json(same_input(descriptor["path"], {k: descriptor[k] for k in ("bytes", "sha256")}, 1 << 20))
            == route["proxy_descriptor"], "local transport descriptor changed")
    observed = public_ssh_route(route["proxy_descriptor"]["command"], local_ssh_environment())
    require({k: v for k, v in observed.items() if k != "elapsed_ns"}
            == {k: v for k, v in route["effective_ssh_route"].items() if k != "elapsed_ns"},
            "effective existing SSH route changed")
    validate_functional_task(route["service_preparation"])
    return route, pin(raw)


def public_route(route):
    validate_route(route)
    result = copy.deepcopy(route)
    result["proxy_descriptor"].pop("environment", None)
    result["private_environment_exported"] = False
    return result


def validate_provider_records(record, public, files, fresh):
    """Recompute events and wire semantics from complete exported data, not claims."""
    require(record.get("schema") == PROVIDER_SCHEMA and record.get("status") == "PROVIDER_COMPLETE"
            and record.get("model_invoked") is True and record.get("original_local_profile_pass") is False,
            "completed distinct-host provider execution required")
    validate_route(public)
    require(public.get("private_environment_exported") is False
            and "environment" not in public["proxy_descriptor"], "private provider environment was exported")
    require(record["provider_host"] == public["provider_host"]
            and record["service_host"] == public["service_preparation"]["service_host"]
            and record["sources"] == public["product_sources"]
            and record["parent"] == public["original_parent"]
            and record["observer"] == public["observer"]
            and record["provider"]["executable"] == public["provider"]["executable"]
            and record["provider"]["version"] == "codex-cli 0.144.1",
            "provider execution changed host, source, parent or executable authority")
    process = record["provider_process"]
    require(process.get("status") == "exited" and process.get("returncode") == 0
            and process.get("wall_limit_seconds") == MODEL_WALL_SECONDS
            and all(process.get(k) is True for k in ("cleanup_confirmed", "leader_reaped", "streams_complete")),
            "provider process or original cleanup is incomplete")
    require(process == strict_json(files["provider-process.json"]), "physical provider process record differs")
    require(process.get("bytes_observed") == {"stdout": len(files["provider-stdout.raw"]),
            "stderr": len(files["provider-stderr.raw"])}, "provider stream readback is incomplete")
    require(process.get("cwd") == public["workspace"], "provider process workspace changed")
    for original, exported in (("stdin.raw", "prompt.raw"), ("stdout.raw", "provider-stdout.raw"),
                               ("stderr.raw", "provider-stderr.raw")):
        expected = {"path": str(Path(public["output"]) / "provider-run/agent-transport" / original),
                    **pin(files[exported])}
        require(process.get("files", {}).get(original) == expected,
                "provider original physical stream identity differs")
    task = validate_functional_task(public["service_preparation"])
    require(files["prompt.raw"] == agent_prompt(task), "provider prompt changed the original task")
    require(process["argv"] == record["provider_argv"]
            and process["argv"] == provider_cli_command(fresh, public["python"]["path"],
                public["provider"]["executable"]["path"], record["provider"]["requested_model"],
                public["observer"]["path"], record["original_route_path"], record["route"]["sha256"],
                public["workspace"], Path(public["output"]) / "provider-run"),
            "provider process was not the selected actual local executable")
    raw = files["provider-stdout.raw"]
    require(raw.endswith(b"\n") and 0 < len(raw) <= WIRE_LIMIT
            and len(files["provider-stderr.raw"]) <= 4 << 20, "complete provider stream bounds")
    events = fresh.AgentEvents()
    for line in raw.splitlines():
        require(line and len(line) <= LINE_LIMIT, "provider event line bound")
        events.line(line)
    observed = events.complete()
    require(observed == record["agent"], "recorded model events differ from original raw events")
    local = strict_json(files["local-proxy.json"])
    compare_wire(local, local, files["client.raw"], files["native.raw"],
                 files["client.raw"], files["native.raw"])
    require(files["proxy-stderr.raw"] == b"", "local SSH proxy stderr is not empty")
    calls = fresh.wire_calls(files["client.raw"], files["native.raw"], public["proxy_descriptor"])
    require(Counter(encoded(row) for row in calls) == Counter(encoded(row) for row in observed["calls"]),
            "provider events differ from complete forwarded MCP bytes")
    scenario = fresh.verify_scenario(calls, public["proxy_descriptor"])
    task_binding = fresh.verify_task_binding(calls, task, scenario)
    require(scenario == record["scenario"] and task_binding == record["task_binding"],
            "provider scenario or task binding was not reconstructed from actual calls")
    bridge = strict_json(files["bridge.json"])
    require(bridge.get("schema") == BRIDGE_SCHEMA and bridge.get("status") == "TRANSPORT_COMPLETE"
            and bridge.get("local_process_is_ssh_transport") is True
            and bridge.get("provider_executed_here") is False
            and bridge.get("native_service_executed_locally") is False
            and bridge.get("original_local_profile_pass") is False
            and bridge.get("provider_host") == public["provider_host"]
            and bridge.get("service_host") == public["service_preparation"]["service_host"]
            and bridge.get("route") == record["route"], "SSH transport role or exact route changed")
    return {"calls": calls, "scenario": scenario, "task_binding": task_binding, "agent": observed}


def run_provider(args):
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "provider execution requires Python -I -B")
    os.umask(0o077)
    route, route_pin = inspect_route(args.route, args.route_sha256)
    output = Path(route["output"]) / "provider-run"
    require(not output.exists() and not Path(route["proxy_descriptor"]["output"]).exists(),
            "a provider invocation or its transport already exists; reconcile the original request")
    output.mkdir(mode=0o700)
    runtime, source = Path(route["provider_runtime_root"]), Path(route["provider_hepta_root"])
    head = route["product_sources"]["runtime"]["commit"]
    fresh = load_reference(runtime, "hia_current_native_agent.py", head)
    common = load_reference(runtime, "hia_native_helper_mcp_integration.py", head)
    loaded = load_reference(runtime, "hia_current_native_agent_loaded.py", head)
    started = time.monotonic_ns()
    record = {"schema": PROVIDER_SCHEMA, "status": "HOLD", "model_invoked": False,
        "original_local_profile_pass": False, "provider_host": route["provider_host"],
        "service_host": route["service_preparation"]["service_host"], "observer": route["observer"],
        "sources": route["product_sources"], "parent": route["original_parent"], "route": route_pin,
        "original_route_path": str(Path(args.route).resolve()), "commands": [],
        "provider": {**route["provider"], "requested_model": args.model},
        "costs": {"model_wall_ns": None, "model_tokens": None, "monetary_cost": None,
            "authoring_and_prior_research": None, "environment_preparation": None,
            "model_tokens_are_observed_after_execution": True,
            "inflight_hard_token_bound": False},
        "claims": {"real_fresh_agent_complete": False, "service_restart_complete": False,
                   "loaded_machine_bytes_proved": False, "held_out_maintenance_qualified": False}}
    try:
        common.prepare_source_imports([source, runtime], output / "import-cache")
        sys.path.insert(0, str(source))
        from tools.hia_agent_codex_transport import run_owned
        from jsonschema import Draft202012Validator
        service = route["service_preparation"]
        inspection_command = ssh_command(route["ssh"]["path"], route["ssh_target"], remote_bootstrap_argv(
            service["python"]["path"], service["observer"]["path"], service["observer"]["sha256"],
            ["inspect-service", "--prepared", route["remote_prepared"]["path"],
             "--prepared-sha256", route["remote_prepared"]["sha256"],
             "--expected-observer-source", service["observer"]["commit"]]))
        inspected = loaded.run_child(inspection_command, output / "pre-dispatch-service-readback",
            cwd=Path(route["workspace"]), env=local_ssh_environment(), wall_seconds=CONTROL_SECONDS)
        record["commands"].append(inspected)
        require(strict_json(ordinary(output / "pre-dispatch-service-readback/stdout.raw", 4 << 20)) == service,
                "original service authority changed before provider dispatch")
        task = validate_functional_task(service)
        catalog_raw = ordinary(source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 1 << 20)
        require(sha256(catalog_raw).hexdigest() == service["descriptor"]["catalog_sha256"],
                "provider catalog is not the original service catalog")
        cli = fresh.cli_command(Path(route["provider"]["executable"]["path"]), args.model,
            Path(__file__).resolve(), Path(args.route).resolve(), args.route_sha256,
            Path(route["workspace"]), output)
        prompt = agent_prompt(task)
        save_new(output / "dispatch-intent.json", {"schema": "hepta.runtime.remote-agent-dispatch-intent.v1",
            "route": route_pin, "provider_argv": cli, "prompt": pin(prompt), "nonce": os.urandom(16).hex(),
            "outcome": "UNKNOWN_UNTIL_ORIGINAL_PROCESS_READBACK", "retry_authorized": False})
        events = fresh.AgentEvents()
        record["model_invoked"] = True
        record["provider_argv"] = cli
        record["task"] = {k: service["task"][k] for k in ("bytes", "sha256")}
        process = run_owned(cli, Path(route["workspace"]), output / "agent-transport",
            input_bytes=prompt, wall_seconds=MODEL_WALL_SECONDS, on_line=events.line,
            transport_limits={"stdout_limit_bytes": WIRE_LIMIT, "stderr_limit_bytes": 4 << 20,
                              "max_jsonl_line_bytes": LINE_LIMIT})
        record["provider_process"] = process
        require(process.get("status") == "exited" and process.get("returncode") == 0
                and all(process.get(k) is True for k in ("cleanup_confirmed", "leader_reaped", "streams_complete")),
                "provider execution or its original cleanup failed")
        observed = events.complete()
        record["agent"] = observed
        proxy_dir = Path(route["proxy_descriptor"]["output"])
        local = strict_json(ordinary(proxy_dir / "proxy.json", 1 << 20))
        client, native = ordinary(proxy_dir / "client.raw", WIRE_LIMIT), ordinary(proxy_dir / "native.raw", WIRE_LIMIT)
        compare_wire(local, local, client, native, client, native)
        calls = fresh.wire_calls(client, native, route["proxy_descriptor"])
        require(Counter(encoded(row) for row in calls) == Counter(encoded(row) for row in observed["calls"]),
                "provider events differ from actual forwarded bytes")
        tools = {row["name"]: row for row in strict_json(catalog_raw)["tools"]}
        for row in calls:
            Draft202012Validator(tools[row["tool"]]["inputSchema"]).validate(row["arguments"])
            Draft202012Validator(tools[row["tool"]]["outputSchema"]).validate(row["response"])
        scenario = fresh.verify_scenario(calls, route["proxy_descriptor"])
        record["scenario"] = scenario
        record["task_binding"] = fresh.verify_task_binding(calls, task, scenario)
        require(inspect_route(args.route, args.route_sha256)[0] == route,
                "provider original inputs changed during invocation")
        record["costs"].update(provider_process_wall_ns=process["wall_ns"], model_tokens=observed["conservative_charged_tokens"],
            model_usage=observed["usage"], provider_process=process,
            accounting_scope="Actual original CLI process and observed usage; unknown costs remain null.")
        record["status"] = "PROVIDER_COMPLETE"
    except BaseException as exc:
        record["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    record["elapsed_ns"] = time.monotonic_ns() - started
    record_pin = save_new(output / "provider.json", record)
    print(json.dumps({"status": record["status"], "provider_report": str(output / "provider.json"), **record_pin}))
    return 0 if record["status"] == "PROVIDER_COMPLETE" else 1


PROVIDER_FILES = {
    "provider.json": 64 << 20, "public-route.json": 16 << 20,
    "provider-process.json": 2 << 20, "provider-stdout.raw": WIRE_LIMIT,
    "provider-stderr.raw": 4 << 20, "prompt.raw": 4 << 20,
    "local-proxy.json": 1 << 20, "client.raw": WIRE_LIMIT, "native.raw": WIRE_LIMIT,
    "proxy-stderr.raw": 1 << 20, "bridge.json": 1 << 20,
}


def provider_files(route):
    output = Path(route["output"])
    run = output / "provider-run"
    native = Path(route["proxy_descriptor"]["output"])
    paths = {"provider.json": run / "provider.json",
        "provider-process.json": run / "agent-transport/PROCESS.json",
        "provider-stdout.raw": run / "agent-transport/stdout.raw",
        "provider-stderr.raw": run / "agent-transport/stderr.raw",
        "prompt.raw": run / "agent-transport/stdin.raw",
        "local-proxy.json": native / "proxy.json", "client.raw": native / "client.raw",
        "native.raw": native / "native.raw", "proxy-stderr.raw": native / "native.stderr",
        "bridge.json": output / "bridge.json"}
    files = {name: ordinary(path, PROVIDER_FILES[name]) for name, path in paths.items()}
    files["public-route.json"] = encoded(public_route(route)) + b"\n"
    require(set(files) == set(PROVIDER_FILES) and sum(map(len, files.values())) <= BUNDLE_LIMIT,
            "provider export is incomplete or exceeds its declared bound")
    return files, {name: str(path) for name, path in paths.items()}


def bundle_provider(route, route_pin):
    files, paths = provider_files(route)
    fresh = load_reference(Path(route["provider_runtime_root"]), "hia_current_native_agent.py",
                           route["product_sources"]["runtime"]["commit"])
    record = strict_json(files["provider.json"])
    validate_provider_records(record, strict_json(files["public-route.json"]), files, fresh)
    require(record["route"] == route_pin, "provider report selected a different original route")
    manifest = {"schema": BUNDLE_SCHEMA, "provider_host": route["provider_host"],
        "service_host": route["service_preparation"]["service_host"], "observer": route["observer"],
        "sources": route["product_sources"], "original_parent": route["original_parent"],
        "remote_prepared": route["remote_prepared"], "original_route": {
            "path": record["original_route_path"], **route_pin},
        "files": {name: {"origin_host": route["provider_host"], "original_path": paths.get(name),
                         "generated_public_only_view": name == "public-route.json", **pin(raw)}
                  for name, raw in sorted(files.items())},
        "credentials_copied": False,
        "qualification_scope": "Provider evidence export; no remote service restart or loaded-byte qualification."}
    header = encoded(manifest)
    packet = BUNDLE_MAGIC + struct.pack("<Q", len(header)) + header + b"".join(files[n] for n in sorted(files))
    require(len(packet) <= BUNDLE_LIMIT + (1 << 20), "provider packet exceeds complete bound")
    return packet, manifest


def validate_bundle_manifest(value):
    require(type(value) is dict and value.get("schema") == BUNDLE_SCHEMA
            and value.get("credentials_copied") is False
            and set(value.get("files", {})) == set(PROVIDER_FILES), "closed provider export inventory required")
    total = 0
    for name, maximum in PROVIDER_FILES.items():
        row = value["files"][name]
        require(type(row) is dict and type(row.get("bytes")) is int and 0 <= row["bytes"] <= maximum
                and HASH.fullmatch(row.get("sha256", "")) is not None
                and row.get("origin_host") == value["provider_host"]
                and row.get("generated_public_only_view") is (name == "public-route.json"),
                "provider export member has changed host or bounds")
        if name == "public-route.json":
            require(row.get("original_path") is None, "public projection cannot pretend to be an original file")
        else:
            absolute_argument(row["original_path"])
        total += row["bytes"]
    require(total <= BUNDLE_LIMIT, "complete provider export is oversized")
    return value


def read_bounded_fd(fd, count, deadline):
    result = bytearray()
    while len(result) < count:
        remaining = deadline - time.monotonic()
        require(remaining > 0, "provider transfer exceeded its original deadline")
        readable, _, _ = select.select([fd], [], [], remaining)
        require(readable, "provider transfer input deadline")
        part = os.read(fd, min(65536, count - len(result)))
        require(part, "provider transfer truncated")
        result.extend(part)
    return bytes(result)


def receive_provider(args):
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode, "provider receiver requires Python -I -B")
    os.umask(0o077)
    prepared, prepared_pin = inspect_service(args.prepared, args.prepared_sha256, args.expected_observer_source)
    output = Path(prepared["output"]) / "provider-export"
    require(not output.exists(), "original provider export already exists; reconcile instead of replaying")
    output.mkdir(mode=0o700)
    started, deadline = time.monotonic_ns(), time.monotonic() + CONTROL_SECONDS
    result = {"schema": "hepta.runtime.remote-agent-provider-reception.v1", "status": "HOLD",
        "service_host": prepared["service_host"], "prepared": prepared_pin,
        "transfer_limit_seconds": CONTROL_SECONDS, "model_invoked_here": False}
    try:
        head = read_bounded_fd(0, 16, deadline)
        require(head[:8] == BUNDLE_MAGIC, "provider transfer magic")
        length, = struct.unpack("<Q", head[8:])
        require(0 < length <= 1 << 20, "provider manifest bound")
        raw = read_bounded_fd(0, length, deadline)
        manifest = validate_bundle_manifest(strict_json(raw))
        require(manifest["remote_prepared"] == {"path": str(Path(args.prepared).resolve()), **prepared_pin}
                and manifest["service_host"] == prepared["service_host"]
                and manifest["sources"] == prepared["sources"]
                and manifest["original_parent"] == prepared["parent"]
                and manifest["provider_host"]["boot_id_sha256"] != prepared["service_host"]["boot_id_sha256"]
                and manifest["observer"]["commit"] == prepared["observer"]["commit"]
                and manifest["observer"]["sha256"] == prepared["observer"]["sha256"],
                "provider export changed the original service/parent/source/observer tuple")
        with (output / "manifest.json").open("xb") as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        files = {}
        for name, expected in sorted(manifest["files"].items()):
            data = read_bounded_fd(0, expected["bytes"], deadline)
            require(pin(data) == {k: expected[k] for k in ("bytes", "sha256")}, "provider export byte hash differs")
            with (output / name).open("xb") as stream:
                stream.write(data); stream.flush(); os.fsync(stream.fileno())
            files[name] = data
        remaining = deadline - time.monotonic()
        require(remaining > 0 and select.select([0], [], [], remaining)[0]
                and os.read(0, 1) == b"", "provider transfer has trailing bytes or no complete EOF")
        public = strict_json(files["public-route.json"])
        require(public["service_preparation"] == public_preparation(prepared, args.prepared, prepared_pin),
                "provider public receipt changed original prepared authority")
        fresh = load_reference(Path(prepared["runtime_root"]), "hia_current_native_agent.py",
                               prepared["sources"]["runtime"]["commit"])
        record = strict_json(files["provider.json"])
        validate_provider_records(record, public, files, fresh)
        require(record["route"] == {k: manifest["original_route"][k] for k in ("bytes", "sha256")}
                and record["original_route_path"] == manifest["original_route"]["path"],
                "provider route differs from exported original identity")
        inspect_service(args.prepared, args.prepared_sha256, args.expected_observer_source)
        result.update(status="PROVIDER_RECEIVED", manifest=pin(raw),
                      provider_report=pin(files["provider.json"]), full_export_byte_hashes_checked=True,
                      actual_agent_events_reparsed=True, product_qualification_claimed=False)
    except BaseException as exc:
        result["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    result["elapsed_ns"] = time.monotonic_ns() - started
    result_pin = save_new(output / "reception.json", result)
    print(json.dumps({"status": result["status"], "reception": str(output / "reception.json"), **result_pin}))
    return 0 if result["status"] == "PROVIDER_RECEIVED" else 1


def transfer_provider(args):
    route, route_pin = inspect_route(args.route, args.route_sha256)
    packet, manifest = bundle_provider(route, route_pin)
    service = route["service_preparation"]
    command = ssh_command(route["ssh"]["path"], route["ssh_target"], remote_bootstrap_argv(
        service["python"]["path"], service["observer"]["path"], service["observer"]["sha256"],
        ["receive-provider", "--prepared", route["remote_prepared"]["path"],
         "--prepared-sha256", route["remote_prepared"]["sha256"],
         "--expected-observer-source", service["observer"]["commit"]]))
    output = Path(route["output"]) / "provider-transfer"
    require(not output.exists(), "original provider transfer already exists; read its original outcome")
    output.mkdir(mode=0o700)
    started = time.monotonic_ns()
    result = {"schema": "hepta.runtime.remote-agent-provider-transfer.v1", "status": "HOLD",
        "packet": pin(packet), "manifest": pin(encoded(manifest)),
        "provider_host": route["provider_host"], "service_host": service["service_host"],
        "wall_limit_seconds": CONTROL_SECONDS, "cleanup_limit_seconds": 3,
        "model_invoked_here": False, "original_local_profile_pass": False}
    try:
        # Reuse the original R5 owner: bounded raw output, WNOWAIT ownership,
        # one signal before reap, exact ECHILD, and its original 3 s cleanup.
        loaded = load_reference(Path(route["provider_runtime_root"]), "hia_current_native_agent_loaded.py",
                                route["product_sources"]["runtime"]["commit"])
        process = loaded.run_child(command, output / "owned-ssh", cwd=Path(route["workspace"]),
            env=local_ssh_environment(), wall_seconds=CONTROL_SECONDS, input_bytes=packet)
        result["process"] = process
        stdout = ordinary(output / "owned-ssh/stdout.raw", 4 << 20)
        stderr = ordinary(output / "owned-ssh/stderr.raw", 4 << 20)
        result.update(returncode=process["returncode"], stdout=pin(stdout), stderr=pin(stderr))
        require(not stderr and strict_json(stdout).get("status") == "PROVIDER_RECEIVED",
                "remote provider reception failed")
        result["status"] = "TRANSFER_COMPLETE"
    except BaseException as exc:
        result["error"] = {"type": type(exc).__name__, "message": str(exc)}
        process_path = output / "owned-ssh/process.json"
        if process_path.is_file():
            result["process"] = strict_json(ordinary(process_path, 1 << 20))
    result["elapsed_ns"] = time.monotonic_ns() - started
    save_new(output / "transfer.json", result)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "TRANSFER_COMPLETE" else 1


def read_provider_export(prepared, fresh, keep=None):
    output = Path(prepared["output"]) / "provider-export"
    read = keep or ordinary
    raw = read(output / "manifest.json", 1 << 20)
    manifest = validate_bundle_manifest(strict_json(raw))
    reception_raw = read(output / "reception.json", 1 << 20)
    reception = strict_json(reception_raw)
    require(reception.get("schema") == "hepta.runtime.remote-agent-provider-reception.v1"
            and reception.get("status") == "PROVIDER_RECEIVED"
            and reception.get("manifest") == pin(raw)
            and reception.get("full_export_byte_hashes_checked") is True
            and reception.get("actual_agent_events_reparsed") is True
            and reception.get("model_invoked_here") is False
            and reception.get("service_host") == prepared["service_host"], "provider reception is incomplete")
    files = {}
    for name, row in manifest["files"].items():
        data = read(output / name, PROVIDER_FILES[name])
        require(pin(data) == {k: row[k] for k in ("bytes", "sha256")}, "provider export changed after reception")
        files[name] = data
    public, provider = strict_json(files["public-route.json"]), strict_json(files["provider.json"])
    require(manifest["sources"] == prepared["sources"] == public["product_sources"]
            and manifest["original_parent"] == prepared["parent"] == public["original_parent"]
            and manifest["service_host"] == prepared["service_host"]
            and manifest["provider_host"] == public["provider_host"]
            and manifest["observer"] == public["observer"]
            and manifest["remote_prepared"] == public["remote_prepared"]
            and manifest["observer"]["commit"] == prepared["observer"]["commit"]
            and manifest["observer"]["sha256"] == prepared["observer"]["sha256"],
            "provider export changed original authority")
    verified = validate_provider_records(provider, public, files, fresh)
    require(reception["provider_report"] == pin(files["provider.json"]), "provider report reception pin differs")
    return manifest, public, provider, files, verified


def finish_service(args):
    """Reconcile original jobs and reexecute after restart on the service host."""
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "remote finalizer requires Python -I -B")
    os.umask(0o077)
    prepared, prepared_pin = inspect_service(args.prepared, args.prepared_sha256, args.expected_observer_source)
    runtime, source, output = (Path(prepared[k]) for k in ("runtime_root", "hepta_root", "output"))
    private = output / "private"
    require(not (output / "report.json").exists(), "original remote finalization exists; reconcile its outcome")
    head, hepta_head = prepared["sources"]["runtime"]["commit"], prepared["sources"]["hepta"]["commit"]
    modules = {name: load_reference(runtime, name, head) for name in (
        "hia_current_native_agent.py", "hia_native_helper_mcp_integration.py",
        "hia_current_native_acceptance.py", "hia_installed_public_jobs_integration.py",
        "hia_current_native_agent_loaded.py")}
    fresh, common, consumer, public, loaded = (modules[name] for name in (
        "hia_current_native_agent.py", "hia_native_helper_mcp_integration.py",
        "hia_current_native_acceptance.py", "hia_installed_public_jobs_integration.py",
        "hia_current_native_agent_loaded.py"))
    common.prepare_source_imports([source, runtime], private / "finalizer-import-cache")
    sys.path.insert(0, str(source))
    from tools.hia_agent_native_transport import MCPStdio
    from tools.hia_cold_compiler import read_cold_build_inputs
    from jsonschema import Draft202012Validator
    descriptor = prepared["descriptor"]
    environment = descriptor["environment"]
    config = strict_json(ordinary(private / "runtime-config.json", 1 << 20, mode=0o600))
    binding = prepared["installed_binding"]
    installation = Path(prepared["original_installation"])
    target = prepared["original_worker_target"]
    captured = dict(prepared["captured_inputs"])
    transport, control_sequence = None, 0
    started = time.monotonic_ns()
    report = {"schema": FINAL_SCHEMA, "status": "HOLD", "profile": "explicit-two-host-remote-provider.v1",
        "original_local_profile_pass": False, "observer": prepared["observer"],
        "service_host": prepared["service_host"], "sources": prepared["sources"],
        "parent": prepared["parent"], "prepared": {"path": str(Path(args.prepared).resolve()), **prepared_pin},
        "descriptor": descriptor, "installed_binding": binding,
        "task": {k: prepared["task"][k] for k in ("bytes", "sha256")},
        "budgets": {"model_wall_seconds": MODEL_WALL_SECONDS, "maximum_wire_calls": MAX_CALLS,
            "observed_model_tokens": MODEL_TOKEN_LIMIT, "original_worker_and_distribution_budgets_unchanged": True,
            "token_limit_is_inflight_hard_bound": False},
        "checks": {"same_source_original_cold_package_and_installed_roles": True},
        "claims": {"real_fresh_agent": False, "agent_candidate_reexecutes_after_service_restart": False,
            "agent_candidate_live_loaded_memory_bytes_proved": False, "capability_isolation_proved": False,
            "model_training_exposure_known": False, "held_out_maintenance_qualified": False,
            "NDU_advantage_qualified": False, "complete_monetary_cost_known": False, "production_activated": False},
        "commands": [], "transport_sessions": [], "cleanup_errors": []}
    def keep(path, maximum=64 << 20, mode=None):
        path = Path(path)
        raw = ordinary(path, maximum, mode)
        require(str(path) not in captured or captured[str(path)] == pin(raw), "captured service-host input changed")
        captured[str(path)] = pin(raw)
        return raw
    def persist():
        report["elapsed_ns"] = time.monotonic_ns() - started
        report["captured_inputs"] = captured
        with (output / "report.json").open("wb") as stream:
            stream.write(encoded(report) + b"\n"); stream.flush(); os.fsync(stream.fileno())
    def unchanged():
        for path, expected in captured.items():
            require(loaded.file_pin(path) == expected, "original service-host physical input changed: " + path)
        require(common.source_identity(runtime, head) == prepared["sources"]["runtime"]
                and common.source_identity(source, hepta_head) == prepared["sources"]["hepta"],
                "original source tuple changed")
        require(observer_identity(args.expected_observer_source) == prepared["observer"],
                "remote finalizer source changed")
    def native_control(role, query, cancelling=False):
        nonlocal control_sequence
        directory = Path(binding["controller_directory"])
        executable = directory / role
        require(pin(keep(executable, 2 << 20)) == binding["roles"][role], "native control role changed")
        frame = consumer.observation_frame(query)
        if cancelling:
            images = [keep(directory / name, 1 << 20) for name in ("hia-worker-prepare", "hia-job-receipt")]
            require(all(pin(raw) == binding["roles"][name] for name, raw in
                        zip(("hia-worker-prepare", "hia-job-receipt"), images)), "cancellation image changed")
            frame = consumer.cancellation_frame(query, *images)
        control_sequence += 1
        label = "native-control-" + str(control_sequence)
        row = consumer.capture_owned([executable], output, label, cwd=private,
            env={**environment, "PATH": "", "LANG": "C", "LC_ALL": "C"}, timeout=15, packet=frame)
        report["commands"].append(row)
        require(row["stderr"]["bytes"] == 0, "native job control emitted stderr")
        value = strict_json(ordinary(output / (label + ".stdout"), 8 << 20))
        value, verification = consumer.verify_native_terminal_observation(value, query, public)
        if verification is not None:
            row["independent_terminal_verification"] = verification
        require(value.get("job_id") == query["job_id"], "native control selected another job")
        return value
    def jobs():
        folder = Path(config["state_dir"]) / "jobs"
        if not folder.exists():
            return {}
        require(folder.is_dir() and not folder.is_symlink(), "native job namespace changed")
        paths = sorted(folder.iterdir())
        require(len(paths) <= 4096 and all(path.suffix == ".json" for path in paths),
                "fresh Agent job inventory is incomplete")
        rows = {}
        for path in paths:
            raw = ordinary(path, 4 << 20, 0o600)
            value = strict_json(raw)
            query = consumer.job_query(value, config, installation, target)
            require(path.name == query["job_id"] + ".json", "native job filename differs")
            rows[path.name] = {"pin": pin(raw), "record": value, "query": query}
        return rows
    def reconcile(cancel):
        rows = jobs()
        for name, row in rows.items():
            try:
                query = row["query"]
                try:
                    observed = native_control("hia-job-observation", query)
                except Exception:
                    if not cancel:
                        raise
                    observed = {}
                if cancel and observed.get("terminal_publication_confirmed") is not True:
                    row["cancellation"] = native_control("hia-job-cancel", query, True)
                    deadline = time.monotonic() + 30
                    while observed.get("terminal_publication_confirmed") is not True:
                        require(time.monotonic() < deadline, "original Agent job terminal remains unknown")
                        time.sleep(0.05)
                        observed = native_control("hia-job-observation", query)
                public.validate_observation(observed, query["job_id"])
                remote = Path(query["job_dir"])
                request = strict_json(ordinary(remote / "request.json", 4 << 20, 0o600))
                require(all(request.get(key) == value for key, value in query.items()),
                        "original remote job binding changed")
                terminal_raw = ordinary(remote / "exit.json", 4 << 20, 0o600)
                witness = strict_json(ordinary(remote / "exit.witness.json", 4 << 20, 0o600))
                terminal = public.validate_witness(request, terminal_raw, witness, query["job_id"])
                require(terminal["exit_code"] == observed["exit_code"], "witnessed terminal differs")
                row.update(observed=observed, terminal=pin(terminal_raw), witness=witness)
            except BaseException as exc:
                row["error"] = {"type": type(exc).__name__, "message": str(exc)}
                if not cancel:
                    raise
                report["cleanup_errors"].append(name + ": " + str(exc))
            finally:
                report["original_native_jobs"] = rows
                persist()
        return rows
    def close_transport():
        nonlocal transport
        if transport is None:
            return
        current, transport = transport, None
        descriptor = os.dup(current.stderr_file.fileno())
        row = {"initialize": current.initialized, "protocol": current.protocol_records}
        try:
            current.close()
            extent = os.fstat(descriptor).st_size
            require(extent <= 1 << 20, "native restart stderr too large")
            raw = os.pread(descriptor, extent + 1, 0)
            require(len(raw) == extent, "native restart stderr incomplete")
            row.update(returncode=current.process.returncode, stderr=pin(raw))
            require(row["returncode"] == 0 and not raw, "native restart failed clean termination")
        finally:
            os.close(descriptor)
            report["transport_sessions"].append(row)
            persist()

    def interrupted(_number, _frame):
        raise InterruptedError("remote fresh Agent observer interrupted")
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, interrupted)
    try:
        persist()
        keep(args.prepared)
        manifest, route, provider, files, verified = read_provider_export(prepared, fresh, keep)
        require(route["service_preparation"] == public_preparation(prepared, args.prepared, prepared_pin),
                "exported provider preparation differs from original physical authority")
        remote_proxy = strict_json(keep(output / "proxy/proxy.json", 1 << 20))
        client_raw = keep(output / "proxy/client.raw", WIRE_LIMIT)
        native_raw = keep(output / "proxy/native.raw", WIRE_LIMIT)
        require(keep(output / "proxy/native.stderr", 1 << 20) == b"", "original native proxy stderr")
        wire = compare_wire(strict_json(files["local-proxy.json"]), remote_proxy,
            files["client.raw"], files["native.raw"], client_raw, native_raw)
        report.update(provider_host=route["provider_host"], provider=provider["provider"],
            provider_process=provider["provider_process"], agent=provider["agent"],
            remote_provider={"manifest": pin(keep(output / "provider-export/manifest.json", 1 << 20)),
                "provider_report": pin(files["provider.json"]), "original_host": route["provider_host"],
                "original_files": manifest["files"], "copied_files_are_explicit_exports": True,
                "service_host_inputs_are_not_provider_host_files": True},
            two_host_wire=wire, provider_costs=provider["costs"])
        calls = fresh.wire_calls(client_raw, native_raw, descriptor)
        require(Counter(encoded(row) for row in calls) == Counter(encoded(row) for row in verified["calls"]),
                "original remote calls differ from provider evidence")
        catalog_raw = keep(source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 1 << 20)
        catalog_sha = sha256(catalog_raw).hexdigest()
        tools = {row["name"]: row for row in strict_json(catalog_raw)["tools"]}
        for row in calls:
            Draft202012Validator(tools[row["tool"]]["inputSchema"]).validate(row["arguments"])
            Draft202012Validator(tools[row["tool"]]["outputSchema"]).validate(row["response"])
        task = strict_json(keep(output / "task.json", 4 << 20))
        require(task == validate_functional_task(route["service_preparation"]), "remote physical task changed")
        scenario = fresh.verify_scenario(calls, descriptor)
        report["task_binding"] = fresh.verify_task_binding(calls, task, scenario)
        report["scenario"] = scenario
        require(scenario == provider["scenario"] and report["task_binding"] == provider["task_binding"],
                "separately reconstructed remote scenario differs")
        report["checks"]["complete_two_host_raw_MCP_bytes_equal"] = True
        report["checks"]["real_fresh_agent_all_eleven_tools_adopt_and_rollback"] = True
        prefix, command = descriptor["request_prefix"], descriptor["command"]
        base = strict_json(keep(Path(prepared["parent"]["path"]).parent / "private/input-runtime-config.json", 1 << 20))
        inputs = read_cold_build_inputs(Path(prepared["selected_distribution"]["cold_report"]))
        require(inputs.source_head == hepta_head
                and inputs.compiler == Path(prepared["selected_distribution"]["compiler"]),
                "finalizer selected a different original cold/compiler")
        before = {name: row["pin"] for name, row in reconcile(False).items()}
        require(before, "fresh Agent left no original durable native jobs")
        transport = MCPStdio(command, cwd=source, env=environment, timeout=180)
        original = scenario["replay_call"]
        replay = transport.call(original["tool"], original["arguments"])
        require(replay == original["response"] and {name: row["pin"] for name, row in jobs().items()} == before,
                "cold service restart changed the original Agent response or original jobs")
        report["restart_replay"] = {"original_call": original, "response": replay,
                                    "jobs_before_and_after": before}
        report["checks"]["new_service_process_replays_exact_original_agent_request_without_new_job"] = True
        evaluation_call, evaluation_arguments = fresh.cold_evaluation_request(
            calls, scenario, report["task_binding"], descriptor,
            prefix + "observer-cold-evaluate-" + os.urandom(12).hex())
        context_arguments = next(row["arguments"] for row in calls
            if row["tool"] == "hia_context" and row["response"].get("status") == "completed"
            and row["response"]["result"]["context"] == report["task_binding"]["context"])
        recovery_started = time.monotonic()
        recovery = {"actor": "observer", "second_model_turn": False,
            "original_agent_evaluation": evaluation_call, "request": evaluation_arguments,
            "same_context_workload_and_remaining_execution_budget": True,
            "shared_observer_deadline_seconds": 180, "rpc_calls": [], "artifacts": {},
            "live_loaded_memory_bytes_proved": False,
            "live_byte_proof_requires_same_release_loaded_byte_gate": True}
        report["restart_execution"] = recovery
        persist()  # Retain the one new key and complete body before its first dispatch.
        deadline = recovery_started + 180
        def recovered_call(tool, arguments):
            return fresh.observer_call(transport, tool, arguments, tools[tool],
                                 recovery["rpc_calls"], deadline, persist)
        response = recovered_call("hia_evaluate", evaluation_arguments)
        recovery["response"] = response
        evaluated_jobs = reconcile(False)
        operation = recovery["rpc_calls"][0].get("operation")
        recovery["native_job"] = fresh.verify_cold_job(before, evaluated_jobs, evaluation_arguments, operation)
        documents = {}
        for phase, result in (("original", scenario["evaluation"]), ("recovered", response["result"])):
            documents[phase] = {}
            recovery["artifacts"][phase] = {}
            for name in ("evaluation_receipt", "measurements", "full_cost_ledger"):
                reference = result[name]
                raw = fresh.observer_read_artifact(recovered_call, reference, catalog_sha)
                path = output / ("restart-" + phase + "-" + name + ".json")
                with path.open("xb") as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                require(pin(keep(path))["sha256"] == reference["sha256"],
                        "retained cold evidence differs from its original artifact")
                documents[phase][name] = strict_json(raw)
                recovery["artifacts"][phase][name] = {"reference": reference,
                    "path": path.name, **pin(raw)}
                persist()
        recovery["verification"] = fresh.verify_cold_results(task, context_arguments, evaluation_arguments,
            scenario["evaluation"], response["result"], documents)
        final_jobs = reconcile(False)
        require(all(name in final_jobs and final_jobs[name]["pin"] == row["pin"]
                    for name, row in evaluated_jobs.items()),
                "cold evidence reads changed an original native job")
        recovery["retained_read_jobs"] = sorted(set(final_jobs) - set(evaluated_jobs))
        recovery["elapsed_seconds"] = time.monotonic() - recovery_started
        require(recovery["elapsed_seconds"] <= 180, "cold observer exceeded its shared deadline")
        close_transport()
        report["checks"]["agent_candidate_executes_complete_original_workload_after_service_restart"] = True
        report["claims"]["agent_candidate_reexecutes_after_service_restart"] = True
        require(public.installed_binding(installation, base, catalog_raw)[3] == binding,
                "original native installation changed")
        inputs.unchanged()
        unchanged()
        report["claims"]["real_fresh_agent"] = True
        report["checks"]["original_source_cold_installation_and_evidence_retained"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        for number in (signal.SIGTERM, signal.SIGINT):
            signal.signal(number, signal.SIG_IGN)
        try:
            close_transport()
        except BaseException as exc:
            report["cleanup_errors"].append("MCP transport: " + str(exc))
        if report["status"] != "PASS":
            try:
                reconcile(True)
            except BaseException as exc:
                report["cleanup_errors"].append("original Agent jobs: " + str(exc))
        if report["cleanup_errors"]:
            report["status"] = "HOLD"
        persist()
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                     "profile": report["profile"], "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


def validate_remote_final(parent, sources):
    require(parent.get("schema") == FINAL_SCHEMA and parent.get("status") == "PASS"
            and parent.get("profile") == "explicit-two-host-remote-provider.v1"
            and parent.get("original_local_profile_pass") is False
            and parent.get("sources") == sources and parent.get("cleanup_errors") == [],
            "an explicit successful remote Agent parent is required")
    require(parent.get("service_host", {}).get("boot_id_sha256")
            != parent.get("provider_host", {}).get("boot_id_sha256")
            and HASH.fullmatch(parent.get("service_host", {}).get("boot_id_sha256", "")) is not None
            and HASH.fullmatch(parent.get("provider_host", {}).get("boot_id_sha256", "")) is not None,
            "remote profile omitted distinct actual host identities")
    require(parent.get("two_host_wire", {}).get("byte_identical") is True
            and parent.get("checks", {}).get("complete_two_host_raw_MCP_bytes_equal") is True
            and parent.get("remote_provider", {}).get("copied_files_are_explicit_exports") is True
            and parent.get("remote_provider", {}).get("service_host_inputs_are_not_provider_host_files") is True,
            "remote provider data cannot masquerade as original local custody")
    require(parent.get("claims", {}).get("real_fresh_agent") is True
            and parent["claims"].get("agent_candidate_reexecutes_after_service_restart") is True
            and parent.get("provider", {}).get("version") == "codex-cli 0.144.1"
            and parent.get("provider_process", {}).get("status") == "exited"
            and parent["provider_process"].get("returncode") == 0
            and parent.get("restart_execution", {}).get("actor") == "observer"
            and parent["restart_execution"].get("second_model_turn") is False
            and type(parent.get("captured_inputs")) is dict and parent["captured_inputs"],
            "remote Agent omitted original provider, restart or physical input gates")
    return parent


def verify_remote_final_evidence(parent_path, parent, fresh):
    """Called by the independent loaded reader; retains original remote paths."""
    parent_path = Path(parent_path).resolve(strict=True)
    require(parent_path.parent == Path(parent["descriptor"]["output"]).parent,
            "remote Agent report was relocated away from its original service authority")
    prepared_path = parent["prepared"]["path"]
    prepared, original_pin = inspect_service(prepared_path, parent["prepared"]["sha256"],
                                             parent["observer"]["commit"])
    require(original_pin == {k: parent["prepared"][k] for k in ("bytes", "sha256")}
            and prepared["output"] == str(parent_path.parent)
            and prepared["sources"] == parent["sources"]
            and prepared["parent"] == parent["parent"]
            and prepared["descriptor"] == parent["descriptor"]
            and prepared["installed_binding"] == parent["installed_binding"]
            and prepared["service_host"] == parent["service_host"],
            "remote final parent changed original service/install/parent authority")
    manifest, route, provider, files, verified = read_provider_export(prepared, fresh)
    require(route["service_preparation"] == public_preparation(prepared, prepared_path, original_pin)
            and provider["provider_host"] == parent["provider_host"]
            and provider["provider"] == parent["provider"]
            and provider["provider_process"] == parent["provider_process"]
            and provider["agent"] == parent["agent"]
            and provider["scenario"] == parent["scenario"]
            and provider["task_binding"] == parent["task_binding"],
            "remote Agent provider export no longer reconstructs the actual final parent")
    root = parent_path.parent
    remote_record = strict_json(ordinary(root / "proxy/proxy.json", 1 << 20))
    compared = compare_wire(strict_json(files["local-proxy.json"]), remote_record,
        files["client.raw"], files["native.raw"],
        ordinary(root / "proxy/client.raw", WIRE_LIMIT), ordinary(root / "proxy/native.raw", WIRE_LIMIT))
    require(compared == parent["two_host_wire"] and ordinary(root / "proxy/native.stderr", 1 << 20) == b"",
            "independent raw byte comparison differs")
    require(parent["remote_provider"] == {
        "manifest": pin(ordinary(root / "provider-export/manifest.json", 1 << 20)),
        "provider_report": pin(files["provider.json"]), "original_host": route["provider_host"],
        "original_files": manifest["files"], "copied_files_are_explicit_exports": True,
        "service_host_inputs_are_not_provider_host_files": True}, "remote export custody changed")
    return {"schema": "hepta.runtime.remote-agent-independent-recheck.v1",
        "status": "REMOTE_PARENT_RECHECKED", "provider_host": parent["provider_host"],
        "service_host": parent["service_host"], "two_host_wire": compared,
        "original_parent_path": prepared["parent"]["path"],
        "original_installation": prepared["original_installation"],
        "provider_raw_events_reparsed": True, "product_claims_granted_here": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare-service")
    for name in ("runtime-source", "hepta", "parent-report", "output"):
        prepare.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime-source", "expected-hepta-source", "parent-report-sha256",
                 "expected-observer-source", "service-host"):
        prepare.add_argument("--" + name, required=True)
    for name in ("inspect-service", "service-proxy", "receive-provider", "finish-service"):
        p = commands.add_parser(name)
        p.add_argument("--prepared", type=Path, required=True)
        p.add_argument("--prepared-sha256", required=True)
        p.add_argument("--expected-observer-source", required=True)
    run = commands.add_parser("run-provider")
    run.add_argument("--route", type=Path, required=True)
    run.add_argument("--route-sha256", required=True)
    run.add_argument("--model", required=True)
    transfer = commands.add_parser("transfer-provider")
    transfer.add_argument("--route", type=Path, required=True)
    transfer.add_argument("--route-sha256", required=True)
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
    if args.command == "run-provider":
        return run_provider(args)
    if args.command == "transfer-provider":
        return transfer_provider(args)
    if args.command == "receive-provider":
        return receive_provider(args)
    if args.command == "finish-service":
        return finish_service(args)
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
