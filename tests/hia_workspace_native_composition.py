#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose an installed native workspace bridge with the real MCP lifecycle.

An unsupported independent machine proof remains HOLD. Loaded-byte observations,
same-implementation encoding checks and finite ABI executions never authorize it.
"""
from __future__ import annotations

import argparse
import copy
from hashlib import sha256
import importlib.abc
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import time
import traceback


HOST = "public_native"
MEMBERS = ("hia-workspace-json", "hia-workspace-compile", "hia-source-build", "hia-mcp-service")
REQUIRED_CLAIMS = ("core_admission", "behavior_equivalence", "encoding_check", "lowering_refinement")
FORBIDDEN_IMPORTS = ("hepta", "tools.build_hia_", "tools.compile_hia_", "tools.qualify_hia_selfhost")


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def strict_json(raw):
    def fields(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON field: " + key)
            result[key] = value
        return result
    def constant(value):
        raise ValueError("nonfinite JSON number: " + value)
    return json.loads(raw, object_pairs_hook=fields, parse_constant=constant)


def business_workspace(*, edited=False):
    """Two real source modules; the entry calls the edited dependency."""
    params = [{"name": "x", "type": "u8"}]
    def op(name, args, output, **attrs):
        return {"op": name, "args": args, "out": [{"name": output, "type": "u8"}], "attrs": attrs}
    def function(name, ops, result):
        return {"name": name, "params": copy.deepcopy(params), "returns": ["u8"], "effects": [],
                "entry": "entry", "blocks": [{"id": "entry", "params": copy.deepcopy(params),
                    "ops": ops, "term": {"op": "ret", "values": [result]}}]}
    app = function("transform", [op("call", ["x"], "answer", function="imported")], "answer")
    if edited:
        operations = [op("const", [], "increment", value=7),
                      op("int.add.wrap", ["x", "increment"], "answer")]
    else:
        operations = [op("const", [], "left", value=6), op("const", [], "right", value=1),
                      op("int.add.wrap", ["left", "right"], "increment"),
                      op("int.add.wrap", ["x", "increment"], "initial"),
                      op("const", [], "zero", value=0)]
        previous = "initial"
        for index in range(128):
            following = "answer" if index == 127 else "same_" + str(index)
            operations.append(op("int.add.wrap", [previous, "zero"], following))
            previous = following
    lib = function("calculate", operations, "answer")
    def core(module, fn):
        return {"schema": "hepta.hia.program.v7", "module": module, "functions": [fn]}
    return {"schema": "hepta.hia.core-workspace.v1", "entry": "business", "modules": [
        {"core": core("business", app), "exports": ["transform"],
         "imports": [{"alias": "imported", "module": "arithmetic", "symbol": "calculate"}]},
        {"core": core("arithmetic", lib), "exports": ["calculate"], "imports": []}]}


def workload():
    return {"schema": "hepta.hia.agent.workload.v1",
            "cases": [{"function": "transform", "arguments": [value],
                       "expected": {"status": "returned", "values": [(value + 7) & 255]}}
                      for value in range(256)],
            "warmup_iterations": 0, "repetitions": 1}


def objective():
    return {"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
            "required_claims": list(REQUIRED_CLAIMS), "allow_unchanged": True,
            "min_improvement_ratio": 0.0}


def validate_linked(raw, original):
    """Read back native output; never transform source into replacement Core."""
    linked = strict_json(raw)
    require(linked.get("schema") == "hepta.hia.program.v7"
            and linked.get("exports") == ["transform"], "native bridge changed feature schema or public ABI")
    functions = linked.get("functions")
    require(type(functions) is list and len(functions) == 2
            and len({row["name"] for row in functions}) == 2, "native bridge lost the real two-function graph")
    entry = next((row for row in functions if row["name"] == "transform"), None)
    require(entry is not None, "native bridge lost the declared public entry")
    callee = next(row for row in functions if row is not entry)
    app = copy.deepcopy(original["modules"][0]["core"]["functions"][0])
    lib = copy.deepcopy(original["modules"][1]["core"]["functions"][0])
    app["blocks"][0]["ops"][0]["attrs"]["function"] = callee["name"]
    lib["name"] = callee["name"]
    require(entry == app and callee == lib, "native bridge changed a body beyond capture-avoiding call/name binding")
    return {"functions": 2, "modules": 2, "direct_calls": 1, "entry": "transform",
            "callee": callee["name"], "core": pin(raw)}


def validate_bridge_trace(raw, executable):
    text = raw.decode("utf-8", errors="strict")
    executions = [line for line in text.splitlines() if re.search(r"\bexecve(?:at)?\(", line)]
    require(len(executions) == 1 and str(executable) in executions[0],
            "workspace bridge invoked another executable")
    require(not re.search(r"\b(?:open|openat|openat2|clone|clone3|fork|vfork|mprotect)\(", text),
            "workspace bridge opened payload/host files or launched a child")
    return {"exec_calls": 1, "file_opens": 0, "children": 0, "trace": pin(raw)}


class ForbidProductPython(importlib.abc.MetaPathFinder):
    """The observer may use Python; the selected product path may not."""
    def find_spec(self, fullname, path=None, target=None):
        if (fullname == "hepta" or fullname.startswith("hepta.")
                or fullname.startswith(FORBIDDEN_IMPORTS[1:])):
            raise ImportError("host product implementation forbidden in installed workspace campaign: " + fullname)
        return None

    def __enter__(self):
        require(not any(name == "hepta" or name.startswith("hepta.")
                        or name.startswith(FORBIDDEN_IMPORTS[1:]) for name in sys.modules),
                "a forbidden product implementation was preloaded before the native-only path")
        sys.meta_path.insert(0, self)
        return self

    def __exit__(self, *exc):
        require(sys.meta_path[0] is self, "product import guard was replaced")
        sys.meta_path.pop(0)


def proof_rows(result, claim):
    rows = result.get("checks", [])
    selected = [row for row in rows if row.get("claim") == claim]
    require(len(selected) == 1 and selected[0].get("status") in
            {"proved", "refuted", "unknown", "unsupported", "not_run"},
            "requested proof was omitted or ambiguous")
    require(selected[0].get("global_safety_proved") is False
            and selected[0].get("execution_authority_granted") is False,
            "scoped proof invented global execution authority")
    return selected[0]


def closure_status(checks, blockers, *, adopted):
    require(type(blockers) is list, "blocker inventory is required")
    return "PASS" if adopted and not blockers and checks and all(checks.values()) else "HOLD"


def load_observer(runtime, expected, name):
    path = runtime / "tests" / name
    raw = path.read_bytes()
    import subprocess
    original = subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime),
                                        "show", expected + ":tests/" + name], timeout=30)
    require(raw == original and not path.is_symlink(), "observer differs from selected Runtime: " + name)
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


class JobCustody:
    """Reuse the original native observation/cancellation protocol and witnesses."""
    def __init__(self, consumer, public, output, private, config, installation, binding, environment):
        self.consumer, self.public = consumer, public
        self.output, self.private = output, private
        self.config, self.installation, self.binding = config, installation, binding
        self.environment = environment
        self.target = config["hosts"][HOST]["ssh_target"]
        self.sequence = 0
        self.controls = []
        self.initial = set(self.records())

    def records(self):
        folder = Path(self.config["state_dir"]) / "jobs"
        if not folder.exists():
            return {}
        require(folder.is_dir() and not folder.is_symlink(), "durable job namespace changed")
        paths = sorted(folder.glob("*.json"))
        require(len(paths) <= 4096, "job inventory exceeds the original complete observer bound")
        records = {}
        for path in paths:
            raw = self.public.ordinary(path, 4 << 20, mode=0o600)
            value = strict_json(raw)
            query = self.consumer.job_query(value, self.config, self.installation, self.target)
            require(path.name == query["job_id"] + ".json", "durable job name and identity differ")
            records[path.name] = {"pin": pin(raw), "record": value, "query": query}
        return records

    def control(self, query, *, cancel=False):
        directory = Path(self.binding["controller_directory"])
        role = "hia-job-cancel" if cancel else "hia-job-observation"
        binary = directory / role
        require(pin(self.public.ordinary(binary, 2 << 20)) == self.binding["roles"][role],
                "installed native job owner changed")
        packet = self.consumer.observation_frame(query)
        if cancel:
            require(query["job_id"] + ".json" not in self.initial,
                    "workspace cleanup cannot cancel a preexisting parent job")
            images = []
            for name in ("hia-worker-prepare", "hia-job-receipt"):
                raw = self.public.ordinary(directory / name, 1 << 20)
                require(pin(raw) == self.binding["roles"][name], "installed cancel authority changed")
                images.append(raw)
            packet = self.consumer.cancellation_frame(query, *images)
        self.sequence += 1
        label = "workspace-native-control-" + str(self.sequence)
        command = self.consumer.capture_owned([binary], self.output, label, cwd=self.private,
            env={**self.environment, "PATH": "", "LANG": "C", "LC_ALL": "C"}, timeout=15, packet=packet)
        require(command["stderr"]["bytes"] == 0, "native control returned stderr")
        result = strict_json(self.public.ordinary(self.output / (label + ".stdout"), 8 << 20))
        require(result.get("job_id") == query["job_id"], "native control observed another job")
        self.controls.append({"role": role, "query": query, "command": command})
        return result

    def reconcile(self, *, cleanup=False):
        records = self.records()
        for name, row in records.items():
            query = row["query"]
            result = self.control(query)
            if result.get("terminal_publication_confirmed") is not True and cleanup and name not in self.initial:
                row["cancellation"] = self.control(query, cancel=True)
                deadline = time.monotonic() + 30
                while result.get("terminal_publication_confirmed") is not True:
                    require(time.monotonic() < deadline, "original workspace job terminal remains unconfirmed")
                    time.sleep(0.05)
                    result = self.control(query)
            self.public.validate_observation(result, query["job_id"])
            remote = Path(query["job_dir"])
            request = strict_json(self.public.ordinary(remote / "request.json", 4 << 20, mode=0o600))
            require(all(request.get(key) == value for key, value in query.items()), "remote job binding changed")
            terminal_raw = self.public.ordinary(remote / "exit.json", 4 << 20, mode=0o600)
            witness = strict_json(self.public.ordinary(remote / "exit.witness.json", 4 << 20, mode=0o600))
            terminal = self.public.validate_witness(request, terminal_raw, witness, query["job_id"])
            require(terminal["exit_code"] == result["exit_code"], "native observation and terminal witness differ")
            row.update(observed=result, terminal=pin(terminal_raw), witness=witness)
        return records


def run(args):
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "workspace consumer requires -I -B with assertions enabled")
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "workspace consumer requires non-root actual Linux x86-64")
    runtime, source, parent_path, output = (value.absolute() for value in
        (args.runtime_source, args.hepta, args.parent_report, args.output))
    require(runtime.resolve(strict=True) == runtime and source.resolve(strict=True) == source,
            "canonical exact source directories are required")
    require(not output.exists() and output.parent.resolve(strict=True) == output.parent
            and not output.is_relative_to(source) and not output.is_relative_to(runtime),
            "fresh independent workspace evidence directory is required")
    os.umask(0o077)
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-native-workspace-composition.v1", "status": "HOLD",
              "checks": {}, "blockers": [], "transport_sessions": [], "cleanup_errors": [],
              "adopted_workspace": False, "production_activated": False,
              "whole_worker_qualified": False, "whole_backend_selfhosted": False,
              "independent_multi_function_machine_semantics_proved": False}
    began = time.monotonic_ns()
    transport = jobs = client = None
    captures = {}
    journal = (output / "calls.jsonl").open("xb")

    def save():
        report["elapsed_ns"] = time.monotonic_ns() - began
        if client is not None:
            report["calls"] = client.records
        if jobs is not None:
            report["native_job_controls"] = jobs.controls
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")

    def capture(path, maximum, mode=None):
        raw = public.ordinary(path, maximum, mode=mode)
        before = captures.setdefault(str(path), {"pin": pin(raw), "maximum": maximum, "mode": mode})
        require(before["pin"] == pin(raw), "captured workspace authority changed")
        return raw

    def unchanged():
        require(common.source_identity(runtime, args.expected_runtime_source) == report["sources"]["runtime"]
                and common.source_identity(source, args.expected_hepta_source) == report["sources"]["hepta"],
                "source identity changed during workspace composition")
        require([common.source_import_inventory(root) for root in (source, runtime)] == report["source_imports"],
                "observer source import inventory changed")
        for name, row in captures.items():
            require(pin(public.ordinary(Path(name), row["maximum"], mode=row["mode"])) == row["pin"],
                    "retained workspace input changed: " + name)
        require(public.installed_binding(installation, base, catalog)[3] == binding,
                "nineteen installed roles changed during workspace composition")

    def close():
        nonlocal transport
        if transport is None:
            return
        selected, transport = transport, None
        fd = os.dup(selected.stderr_file.fileno())
        row = {"initialize": selected.initialized, "protocol": selected.protocol_records}
        try:
            selected.close()
            size = os.fstat(fd).st_size
            require(size <= 64 << 20, "native MCP stderr exceeded original bound")
            raw = os.pread(fd, size + 1, 0)
            require(len(raw) == size, "short native MCP stderr readback")
            row.update(stderr=raw.decode("utf-8", errors="replace"),
                       stderr_identity=pin(raw), returncode=selected.process.returncode)
        finally:
            os.close(fd)
            report["transport_sessions"].append(row)
            save()
        require(row["returncode"] == 0 and row["stderr_identity"]["bytes"] == 0,
                "workspace native MCP did not close normally")

    def open_connection():
        unchanged()
        return MCPStdio(command, cwd=source, env=environment, timeout=180)

    def execute(label, argv, packet=None, expected=0):
        try:
            row = consumer.capture_owned(argv, output, label, cwd=private,
                env={"PATH": "", "LANG": "C", "LC_ALL": "C"}, timeout=20, packet=packet)
        except ValueError:
            row = strict_json((output / (label + ".command.json")).read_bytes())
            if expected == 0 or row.get("exit_code") != expected or row.get("error"):
                raise
        require(row.get("exit_code") == expected and row.get("timed_out") is False
                and row["stderr"]["bytes"] == 0, "native bridge/observer did not complete its exact expected outcome")
        return row, (output / (label + ".stdout")).read_bytes()

    def bridge(label, document, *, expected=0):
        payload = wire(document)
        trace = output / (label + ".trace")
        row, raw = execute(label, ["/usr/bin/strace", "-f", "-qq", "-s", "4096", "-e",
            "trace=execve,execveat,open,openat,openat2,clone,clone3,fork,vfork,mprotect",
            "-o", trace, depot / "hia-workspace-json"], payload, expected)
        observed = validate_bridge_trace(trace.read_bytes(), depot / "hia-workspace-json")
        require(expected == 0 or raw == b"", "native workspace refusal published partial Core")
        report.setdefault("workspace_bridge", {})[label] = {
            "input": pin(payload), "output": pin(raw), "command": row, **observed}
        save()
        return raw

    try:
        save()
        common = load_observer(runtime, args.expected_runtime_source, "hia_native_helper_mcp_integration.py")
        public = load_observer(runtime, args.expected_runtime_source, "hia_installed_public_jobs_integration.py")
        consumer = load_observer(runtime, args.expected_runtime_source, "hia_current_native_acceptance.py")
        lifecycle = load_observer(runtime, args.expected_runtime_source, "hia_current_native_lifecycle.py")
        campaign = load_observer(runtime, args.expected_runtime_source, "hia_current_native_campaign.py")
        require(Path(__file__).absolute() == runtime / "tests/hia_workspace_native_composition.py",
                "workspace observer is not the selected source")
        load_observer(runtime, args.expected_runtime_source, "hia_workspace_native_composition.py")
        capture(runtime / "tests/hia_workspace_native_loaded.py", 1 << 20)
        campaign.tracked_bytes(runtime, args.expected_runtime_source, "tests/hia_workspace_native_loaded.py")
        report["sources"] = {"runtime": common.source_identity(runtime, args.expected_runtime_source),
                             "hepta": common.source_identity(source, args.expected_hepta_source)}
        report["source_imports"] = common.prepare_source_imports([source, runtime], private / "import-cache")
        sys.path.insert(0, str(source))
        from tools.hia_native_cold_chain import collection_members
        from tools.hia_agent_native_qualification import ToolClient, Session, campaign_binding
        from tools.hia_agent_native_transport import MCPStdio
        parent_raw = capture(parent_path, 64 << 20)
        require(pin(parent_raw)["sha256"] == args.parent_report_sha256, "exact successful parent report required")
        parent = lifecycle.validate_parent(strict_json(parent_raw), args.expected_runtime_source, args.expected_hepta_source)
        require(parent["sources"] == report["sources"], "parent source trees differ")
        report["parent"] = {"path": str(parent_path), **pin(parent_raw)}
        default_raw = capture(parent_path.parent / "default-distribution/result.json", 64 << 20)
        require(pin(default_raw) == parent["public_default_report"], "parent public-build receipt changed")
        defaults = consumer.validate_default_report(strict_json(default_raw), args.expected_hepta_source)
        selected = parent["distribution_inputs"][0]
        raw_package = common.ordinary_bytes(Path(selected["package"]), 512 << 20, single_link=False)
        require(pin(raw_package)["sha256"] == selected["package_sha256"], "original complete package changed")
        members, _ = collection_members(raw_package, selected["package_sha256"])
        require({name: consumer.content(value) for name, value in members.items()} == selected["members"],
                "parent complete package inventory changed")
        require(all(name in members for name in MEMBERS),
                "same package lacks a required workspace/source/MCP member: " +
                ",".join(name for name in MEMBERS if name not in members))
        depot = Path(selected["depot"])
        require({path.name for path in depot.iterdir()} == set(members), "installed package inventory changed")
        for name, value in members.items():
            require(pin(capture(depot / name, 512 << 20, value["mode"])) == consumer.content(value),
                    "installed native member changed: " + name)
        for name in MEMBERS:
            require(members[name]["mode"] == 0o500
                    and capture(depot / name, 64 << 20, 0o500)[:7] == b"\x7fELF\x02\x01\x01",
                    "required workspace member is not the installed native executable")
        require(pin(capture(Path(selected["compiler"]), 64 << 20)) == consumer.content(defaults[0]["actual_compiler"])
                and pin(capture(Path(selected["cold_report"]), 64 << 20)) == consumer.content(defaults[0]["actual_cold"]),
                "workspace bridge and worker do not share the parent's exact compiler/cold")
        base = strict_json(capture(parent_path.parent / "private/input-runtime-config.json", 64 << 20, 0o600))
        installation = parent_path.parent / "private/native-installation"
        catalog = capture(source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 1 << 20)
        config_path, config, manifest_path, binding = public.installed_binding(installation, base, catalog)
        require(binding == parent["installed_binding"], "workspace composition selected another installation")
        require(public.install_receipt(capture(parent_path.parent / "native-worker-install.stdout", 64 << 20),
                    selected["package_sha256"]) == parent["worker_install_receipt"]
                and public.trace_native_install(parent_path.parent / "native-worker-install.exec.trace",
                    depot / "hia-worker-install") == parent["worker_install_trace"],
                "original worker installation receipt or trace changed")
        capture(parent_path.parent / "native-worker-install.exec.trace", 64 << 20)
        report["installed_binding"], report["distribution"] = binding, selected
        report["checks"]["same_package_compiler_cold_complete_inventory_and_nineteen_roles"] = True
        environment = {key: value for key, value in common.clean_environment().items()
            if not key.startswith(("HIA_LOCAL_MCP_", "HEPTA_RUNTIME_WORKER_", "HEPTA_EFFECT_OWNER_"))}
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        command = [str(depot / "hia-mcp-service"), str(config_path), binding["runtime_config_sha256"],
                   str(manifest_path), binding["controller_manifest_sha256"]]
        jobs = JobCustody(consumer, public, output, private, config, installation, binding, environment)
        report["parent_jobs_before"] = jobs.reconcile()
        with ForbidProductPython():
            before, edited = business_workspace(), business_workspace(edited=True)
            baseline_core, candidate_core = bridge("original-workspace", before), bridge("edited-workspace", edited)
            report["linked_original"] = validate_linked(baseline_core, before)
            report["linked_edited"] = validate_linked(candidate_core, edited)
            private_source = copy.deepcopy(edited)
            private_source["modules"][1]["exports"] = []
            bridge("private-import-refusal", private_source, expected=2)
            duplicate = copy.deepcopy(edited)
            duplicate["modules"].append(copy.deepcopy(duplicate["modules"][1]))
            bridge("duplicate-module-refusal", duplicate, expected=2)
            report["checks"]["native_workspace_linking_bodies_names_privacy_and_duplicate_refusals"] = True
            transport = open_connection()
            listing = transport.list_tools()
            campaign.validate_listing(listing, catalog)
            client = ToolClient(transport.call, catalog_path=source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
                                journal=lambda row: common.record(journal, row))
            namespace = campaign_binding("workspace-" + args.expected_runtime_source[:12] + "-" + args.expected_hepta_source[:12])
            report["campaign"] = namespace
            session = Session(client, prefix=namespace["request_prefix"])
            retained_source = {"original": session.artifact(wire(before).decode()),
                               "edited": session.artifact(wire(edited).decode())}
            require(session.read(retained_source["original"]) == wire(before)
                    and session.read(retained_source["edited"]) == wire(edited), "retained workspace source changed")
            session.freeze(workload())
            baseline = session.import_program(baseline_core.decode(), format="core-json")
            session.freeze(workload(), baseline=baseline, objective=objective())
            candidate = session.import_program(candidate_core.decode(), format="core-json")
            view = client.result("hia_inspect", session.arguments(mutable=False, program=candidate, view="dependencies"))
            report["dependencies"] = session.read_json(view["view_artifact"])
            baseline_check, candidate_check = session.verify(baseline), session.verify(candidate)
            require(proof_rows(baseline_check, "core_admission")["status"] == "proved"
                    and proof_rows(candidate_check, "core_admission")["status"] == "proved",
                    "linked workspace failed the real native Core verifier")
            baseline_build = session.emit(baseline, receipts=[baseline_check["verification_receipt"]])
            candidate_build = session.emit(candidate, receipts=[candidate_check["verification_receipt"]])
            require(all(row["codegen_backend"] == "hia-direct" and row["llvm_codegen_used"] is False
                        and row["external_assembler_used"] is False for row in (baseline_build, candidate_build)),
                    "workspace emission used another backend")
            equivalence = session.verify(candidate, base=baseline, claims=["behavior_equivalence"])
            encoding = session.encoding(candidate, candidate_build)
            refinement = session.verify(candidate, subject={"kind": "native_artifact",
                "backend_profile": session.backend, "native_artifact": candidate_build["native_artifact"],
                "build_receipt": candidate_build["build_receipt"]}, claims=["lowering_refinement"])
            report["verification"] = {"core": candidate_check, "behavior": equivalence,
                                      "encoding": encoding, "machine": refinement}
            report["programs"] = {"baseline": baseline, "candidate": candidate, "source_artifacts": retained_source}
            report["builds"] = {"baseline": baseline_build, "candidate": candidate_build}
            for label, build in (("baseline", baseline_build), ("candidate", candidate_build)):
                receipt = session.read_json(build["build_receipt"])
                require(type(receipt.get("object_artifact")) is dict, "actual build-object artifact was not retained")
                raw_object = session.read(receipt["object_artifact"])
                raw_image = session.read(build["native_artifact"])
                object_path, image_path = private / (label + ".o"), private / (label + ".so")
                with object_path.open("xb") as stream:
                    stream.write(raw_object)
                with image_path.open("xb") as stream:
                    stream.write(raw_image)
                observation = output / (label + "-loaded.json")
                run_row, _ = execute(label + "-loaded", [sys.executable, "-I", "-B",
                    runtime / "tests/hia_workspace_native_loaded.py", "--image", image_path,
                    "--sha256", pin(raw_image)["sha256"], "--output", observation])
                observed = strict_json(observation.read_bytes())
                require(observed.get("status") == "PASS" and observed.get("abi_cases") == 256
                        and observed.get("image", {}).get("sha256") == build["native_artifact"]["sha256"]
                        and observed.get("independent_machine_semantics_proved") is False,
                        "actual loaded-byte/ABI observation changed scope or failed")
                report.setdefault("loaded_observations", {})[label] = {
                    "build_receipt": receipt, "object": pin(raw_object), "image": pin(raw_image),
                    "command": run_row, "observation": observed}
            report["checks"]["actual_native_Core_direct_emission_retained_objects_loaded_bytes_and_u8_ABI"] = True
            checks = [proof_rows(candidate_check, "core_admission"), proof_rows(equivalence, "behavior_equivalence"),
                      proof_rows(encoding, "encoding_check"), proof_rows(refinement, "lowering_refinement")]
            report["blockers"] = [{"claim": row["claim"], "status": row["status"], "domain": row["domain"],
                                  "checker": row["checker"], "unproved_obligations": row["unproved_obligations"]}
                                 for row in checks if row["status"] != "proved"]
            receipts = [candidate_check["verification_receipt"], equivalence["verification_receipt"],
                        encoding["verification_receipt"], refinement["verification_receipt"]]
            evaluate_args = session.arguments(baseline_artifact=baseline_build["native_artifact"],
                candidate_artifact=candidate_build["native_artifact"], build_receipt=candidate_build["build_receipt"],
                verification_receipts=receipts)
            if report["blockers"]:
                response = client.call("hia_evaluate", evaluate_args, expected_status="rejected")
                require(response.get("error", {}).get("code") == "E_HIA_CLAIM_REQUIRED",
                        "missing independent proof was not refused by the original required-claim gate")
                report["evaluation_refusal"] = response
                report["workspace_adoption_not_authorized"] = True
                # No matching evaluation receipt exists after this refusal.
                # Replaying the parent's actual adoption is a continuity check,
                # never an attempt to authorize the unsupported new workspace.
                original_adopt = next(row for row in parent["calls"] if row["tool"] == "hia_adopt"
                                      and row.get("response", {}).get("status") == "completed")
                previous_jobs = {name: row["pin"] for name, row in jobs.records().items()}
                adopted_replay = client.call(original_adopt["tool"], original_adopt["arguments"])
                require(adopted_replay == original_adopt["response"]
                        and {name: row["pin"] for name, row in jobs.records().items()} == previous_jobs,
                        "old adoption replay launched another job or changed its response")
                prior = parent["scenario"]["rollback"]
                parent_context = original_adopt["arguments"]["context"]
                retained_args = {"catalog_sha256": session.catalog_sha256, "context": parent_context,
                    "request_key": session.key("retain-previous"), "target_slot": prior["target_slot"],
                    "expected_current": prior["current"], "retained_generation": prior["current"]["generation"],
                    "reason": "unsupported multi-module machine proof retains the original installed generation"}
                retained = client.result("hia_rollback", retained_args)
                require(retained["previous"] == prior["current"] and retained["active_artifact"] == prior["active_artifact"]
                        and retained["current"]["generation"] == prior["current"]["generation"],
                        "unsupported workspace changed the previously retained installed version")
                report["retained_previous"] = retained
                report["replayed_parent_adoption"] = adopted_replay
                report["checks"]["missing_required_proof_refused_and_previous_generation_retained"] = True
            else:
                evaluated = client.result("hia_evaluate", evaluate_args)
                require(evaluated["planned_workload_complete"] and evaluated["outcome"] in {"improved", "unchanged"},
                        "workspace evaluation did not meet the frozen acceptance")
                adopted = client.result("hia_adopt", session.arguments(target_slot=namespace["target_slot"],
                    expected_current={"generation": "0", "epoch": "0"},
                    candidate_artifact=candidate_build["native_artifact"],
                    evaluation_receipt=evaluated["evaluation_receipt"], verification_receipts=receipts))
                retained = client.result("hia_rollback", session.arguments(target_slot=namespace["target_slot"],
                    expected_current=adopted["current"], retained_generation=adopted["previous"]["generation"],
                    reason="qualified workspace campaign restores retained original workspace"))
                require(retained["active_artifact"] == baseline_build["native_artifact"],
                        "workspace rollback did not restore its retained original")
                report.update(evaluation=evaluated, adoption=adopted, rollback=retained,
                              adopted_workspace=True, independent_multi_function_machine_semantics_proved=True)
                report["checks"]["independent_machine_proof_and_conditional_workspace_adoption_rollback"] = True
            expected_hia = {row["name"] for row in strict_json(catalog)["tools"]}
            require({row["tool"] for row in client.records} == expected_hia and len(expected_hia) == 11,
                    "workspace composition omitted an actual HIA tool route")
            report["checks"]["all_eleven_real_tools_with_scope_preserved"] = True
            original_calls = [next(row for row in client.records if row["tool"] == "hia_candidate"),
                              next(row for row in reversed(client.records) if row["tool"] == "hia_rollback")]
            report["jobs_before_restart"] = jobs.reconcile()
            before_jobs = {name: row["pin"] for name, row in jobs.records().items()}
            close()
            transport = open_connection()
            campaign.validate_listing(transport.list_tools(), catalog)
            replays = []
            for original in original_calls:
                response = transport.call(original["tool"], original["arguments"])
                require(response == original["response"], "restart changed the original workspace or rollback response")
                replays.append({"original_call": original, "response": response})
            require({name: row["pin"] for name, row in jobs.records().items()} == before_jobs,
                    "restart replay created or rewrote a durable job")
            report["restart_replays"] = replays
            close()
            report["checks"]["restart_old_workspace_and_rollback_requests_without_new_jobs"] = True
            report["original_native_jobs"] = jobs.reconcile()
        unchanged()
        require(common.ordinary_bytes(Path(selected["package"]), 512 << 20, single_link=False) == raw_package,
                "complete original package changed during composition")
        report["checks"]["final_complete_source_package_and_installed_bytes_unchanged"] = True
        report["host_boundary"] = {
            "native_workspace_materialization": True, "native_worker_backend_and_journal": True,
            "observer_product_Python_imports_forbidden": list(FORBIDDEN_IMPORTS),
            "workspace_empty_PATH_no_children_no_payload_file_opens": True,
            "observer_JSON_and_file_custody_hosted": True, "independent_dynamic_loader_hosted": True,
            "all_host_responsibilities_replaced": False}
        report["path_controls_complete"] = True
        report["status"] = closure_status(report["checks"], report["blockers"], adopted=report["adopted_workspace"])
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        try:
            close()
        except BaseException as exc:
            report["cleanup_errors"].append(str(exc))
        if jobs is not None:
            try:
                report["original_native_jobs"] = jobs.reconcile(cleanup=True)
            except BaseException as exc:
                report["cleanup_errors"].append("original workspace job reconciliation: " + str(exc))
        if report["cleanup_errors"]:
            report["status"] = "HOLD"
        journal.close()
        save()
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "path_controls_complete": report.get("path_controls_complete", False),
                      "blockers": report["blockers"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 2 if report.get("path_controls_complete") else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "parent-report", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime-source", "expected-hepta-source", "parent-report-sha256"):
        parser.add_argument("--" + name, required=True)
    return run(parser.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
