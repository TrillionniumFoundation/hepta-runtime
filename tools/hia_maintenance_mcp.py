#!/usr/bin/env python3
"""Versioned repository-maintenance MCP; separate from the eleven HIA tools.

The controller owns frozen private oracles, version routing and evidence. Model
arguments cannot supply an oracle result or another source root. Hidden checks
run once, after the terminal decision, and their result never enters the model
conversation. All work uses the original cell deadline across process restarts.
"""
from __future__ import annotations
import argparse
import ast
import contextlib
import copy
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time

HERE = Path(__file__).resolve().parent
def module(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value
a = module("hia_maintenance_adapter")
o = module("hia_maintenance_oracles")
reg = module("hia_maintenance_register")

TOOLS = ("maintenance_describe", "maintenance_read", "maintenance_plan", "maintenance_candidate",
         "maintenance_probe", "maintenance_check", "maintenance_finish", "maintenance_status")


def scope_ast(before, after, allowed_symbols):
    """Keep unrelated original top-level code exactly, allowing new helpers/imports."""
    original, revised = ast.parse(before), ast.parse(after)
    allowed = set(allowed_symbols)
    prior_names = {node.name for node in original.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    def bindings(node):
        if isinstance(node, ast.Import):
            return {entry.asname or entry.name.split(".")[0] for entry in node.names}
        if isinstance(node, ast.ImportFrom):
            return {entry.asname or entry.name for entry in node.names}
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return {node.name}
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            return {entry.id for target in targets for entry in ast.walk(target) if isinstance(entry, ast.Name)}
        return set()
    prior_bindings = set().union(*(bindings(node) for node in original.body))
    new_bindings = set()
    def key(node):
        return ast.dump(node, annotate_fields=True, include_attributes=False)
    protected = [key(node) for node in original.body
                 if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or node.name not in allowed]
    index = 0
    observed_names = []
    for node in revised.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            observed_names.append(node.name)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in allowed:
            continue
        value = key(node)
        if index < len(protected) and value == protected[index]:
            index += 1
        else:
            a.require(isinstance(node, (ast.Import, ast.ImportFrom))
                      or (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name not in prior_names),
                      "candidate changed unrelated original top-level code")
            added = bindings(node)
            a.require("*" not in added and not added.intersection(prior_bindings | new_bindings),
                      "new helper/import shadows an existing or previously added binding")
            new_bindings.update(added)
    a.require(index == len(protected) and len(observed_names) == len(set(observed_names))
              and allowed <= set(observed_names), "candidate removed/reordered unrelated code or a required symbol")


def tool_schema(properties=None, required=()):
    common = {"context": {"type": "string"}, "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 160}}
    common.update(properties or {})
    return {"type": "object", "properties": common,
            "required": ["context", "idempotency_key", *required], "additionalProperties": False}


def catalog():
    text = {"type": "string"}
    uint = {"type": "integer", "minimum": 0}
    plan = {"type": "object", "additionalProperties": False,
        "required": ["id", "action", "forecast_remaining_ns", "uncertainty_ns", "forecast_model_tokens", "rationale"],
        "properties": {"id": text, "action": {"type": "string", "enum": list(a.ACTIONS)},
            "forecast_remaining_ns": uint, "uncertainty_ns": uint, "forecast_model_tokens": uint, "rationale": text}}
    entries = [
        ("maintenance_describe", "Read this frozen requirement, current source identity and public checks. No hidden oracle is disclosed.",
         {"type": "object", "properties": {"idempotency_key": text}, "required": ["idempotency_key"], "additionalProperties": False}),
        ("maintenance_read", "Read exact captured source lines; never Git history or private oracle files.",
         tool_schema({"version": text, "path": text, "start_line": {"type": "integer", "minimum": 1},
                      "line_count": {"type": "integer", "minimum": 1, "maximum": 240}},
                     ("version", "path", "start_line", "line_count"))),
        ("maintenance_plan", "One of four adaptive decision rounds. Supply the same bounded plans, preferred choice and stop forecast to either controller.",
         tool_schema({"version": text, "plans": {"type": "array", "minItems": 1, "maxItems": 16, "items": plan},
                      "preferred": text, "stop_forecast_ns": uint}, ("version", "plans", "preferred", "stop_forecast_ns"))),
        ("maintenance_candidate", "Propose full UTF-8 replacements against the retained active parent's exact preimages. Only the selected propose action may run.",
         tool_schema({"patches": {"type": "array", "minItems": 1, "maxItems": 3,
             "items": {"type": "object", "properties": {"path": text, "before_sha256": text, "utf8": text},
                       "required": ["path", "before_sha256", "utf8"], "additionalProperties": False}}}, ("patches",))),
        ("maintenance_probe", "Execute one model-authored bounded input on the full actual module after an inspect plan. This observation cannot authorize adoption.",
         tool_schema({"input": {"type": "object"}}, ("input",))),
        ("maintenance_check", "Execute the registered public checks after a check plan. Hidden qualification is withheld until the irrevocable terminal decision.", tool_schema()),
        ("maintenance_finish", "Record the selected adopt/keep decision once, or HOLD. Independent qualification/use/restart/rollback stay private and never become another feedback round.",
         tool_schema({"decision": {"type": "string", "enum": ["adopt", "keep", "hold"]}, "reason": text}, ("decision", "reason"))),
        ("maintenance_status", "Read remaining original time, observed usage and pending public action. Does not renew the deadline or expose final hidden results.", tool_schema()),
    ]
    return [{"name": name, "description": description, "inputSchema": schema} for name, description, schema in entries]


def prepare_cell(registration_path, registration_sha256, task_id, arm, output, *, origin,
                 independent_labels=None, labels_sha256=None):
    began = time.monotonic_ns()
    registered = reg.load_registration(Path(registration_path), registration_sha256)
    a.require(arm in a.ARM_NAMES and origin in ("control", "provider"), "unregistered arm/origin")
    a.require(origin == "control", "provider calls require a separately verified in-flight token admission; not yet implemented")
    task = next(item for item in registered["tasks"] if item["task_id"] == task_id)
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False, mode=0o700)
    config = {"schema": "hepta.runtime.maintenance-cell-config.v1", "origin": origin,
        "registration": str(Path(registration_path).resolve()), "registration_sha256": registration_sha256,
        "task_id": task_id, "arm": arm, "root": str(output),
        "context": "maintenance:" + secrets.token_hex(32),
        "started_unix_ns": time.time_ns(), "started_monotonic_ns": began,
        "deadline_unix_ns": time.time_ns() + 1800 * 1_000_000_000,
        "tokens_limit": 125000, "rounds_limit": 4, "labels_path": independent_labels,
        "labels_sha256": labels_sha256, "provider_admitted": False,
        "mcp_observer_sha256": a.digest(a.ordinary(Path(__file__))),
        "original_product_runtime_unchanged": "e2c3b4e47fa51289ccb652b73743a5dfdf7aa88d"}
    router = a.VersionRouter(output / "project", task["requirement"],
        original_source=task["source"], original_inventory=task["inventory"])
    router.close()
    a.save_new(output / "cell-config.json", config)
    ledger = a.Ledger(output / "ledger")
    receipt = {"setup": "actual historical source copied into independent version v0",
               "source_sha256": task["requirement"]["parent_source_sha256"],
               "config_sha256": a.digest(a.ordinary(output / "cell-config.json"))}
    a.save_new(output / "setup-receipt.json", receipt)
    ledger.add("setup", "PASS", start=began, end=time.monotonic_ns(), receipt=a.digest(a.ordinary(output / "setup-receipt.json")))
    no_model = {"performed": False, "origin": origin, "reason": "component control with no provider request"}
    a.save_new(output / "model-not-performed.json", no_model)
    ledger.add("model", "NOT_PERFORMED", performed=False, reason=no_model["reason"],
               receipt=a.digest(a.ordinary(output / "model-not-performed.json")))
    state = {"schema": "hepta.runtime.maintenance-cell-state.v1", "sequence": 0,
        "previous_sha256": None, "rounds": 0, "pending": None, "model_tokens": None,
        "tokens_remaining_for_forecast": 125000, "calls": 0, "source_read_bytes": 0,
        "terminal_requested": False, "terminal_completed": False, "halted": False,
        "versions": ["v0"], "authority_sha256": task["requirement_sha256"]}
    a.save_new(output / "state-000000.json", state)
    return {"config": str(output / "cell-config.json"), "config_sha256": receipt["config_sha256"],
            "origin": origin, "provider_admitted": False}


class Cell:
    def __init__(self, config_path, expected_config_sha256, native=None):
        raw = a.ordinary(config_path)
        a.require(a.digest(raw) == a.hexsha(expected_config_sha256), "cell configuration changed")
        self.config = a.strict_json(raw)
        a.require(self.config["schema"] == "hepta.runtime.maintenance-cell-config.v1"
                  and self.config["origin"] == "control" and self.config["provider_admitted"] is False,
                  "provider budget admission is not implemented")
        a.require(self.config["mcp_observer_sha256"] == a.digest(a.ordinary(Path(__file__))),
                  "MCP observer changed after independent cell preparation")
        self.root = Path(self.config["root"]).resolve(strict=True)
        self.service_lock = (self.root / "service.lock").open("a+b")
        fcntl.flock(self.service_lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.registration = reg.load_registration(Path(self.config["registration"]), self.config["registration_sha256"])
        self.task = next(item for item in self.registration["tasks"] if item["task_id"] == self.config["task_id"])
        self.router = a.VersionRouter(self.root / "project", self.task["requirement"])
        self.oracle = reg.controller(Path(self.config["registration"]).parent / "private-oracles.json",
                                     Path(self.registration["python"]))
        a.require(self.oracle.oracle_sha256 == self.task["requirement"]["oracle_sha256"], "oracle authority changed")
        self.ledger, self.native = a.Ledger(self.root / "ledger"), native
        self.read_state()

    def read_state(self):
        previous = None
        rows = sorted(self.root.glob("state-*.json"))
        a.require(rows, "cell state journal missing")
        for index, path in enumerate(rows):
            value = a.strict_json(a.ordinary(path))
            a.require(value["sequence"] == index and value["previous_sha256"] == (None if previous is None else a.digest(previous))
                      and value["authority_sha256"] == self.task["requirement_sha256"], "cell history changed")
            previous = value
        self.state = value
        return value

    def save_state(self, **changes):
        previous = copy.deepcopy(self.state)
        self.state.update(changes)
        self.state["sequence"] = previous["sequence"] + 1
        self.state["previous_sha256"] = a.digest(previous)
        a.save_new(self.root / ("state-%06d.json" % self.state["sequence"]), self.state)

    def remaining(self):
        return max(0, self.config["deadline_unix_ns"] - time.time_ns())

    def version(self, version):
        a.require(version in self.state["versions"], "unregistered version")
        source = self.router.root / "versions" / version / "source"
        inventory = a.strict_json(a.ordinary(source.parent / "manifest.json", 1 << 20))
        a.verify_inventory(source, inventory)
        return source, inventory

    def pending(self, action):
        value = self.state["pending"]
        a.require(value is not None and value["action"] == action, "action differs from the actually selected plan")
        return value

    def consume(self):
        self.save_state(pending=None)

    def public_status(self):
        return {"context": self.config["context"], "rounds_used": self.state["rounds"],
                "rounds_limit": 4, "remaining_wall_ns": self.remaining(),
                "tokens_limit": 125000, "observed_model_tokens": self.state["model_tokens"],
                "pending": self.state["pending"], "versions": self.state["versions"],
                "terminal_decision_recorded": self.state["terminal_requested"],
                "independent_assessment_disclosed": False}

    def invoke(self, name, arguments):
        started = time.monotonic_ns()
        a.require(name in TOOLS and type(arguments) is dict, "unknown maintenance call")
        schema = next(item["inputSchema"] for item in catalog() if item["name"] == name)
        a.require(set(arguments) <= set(schema["properties"]) and set(schema["required"]) <= set(arguments),
                  "maintenance arguments differ from the exact schema")
        key = arguments["idempotency_key"]
        a.require(type(key) is str and re.fullmatch(r"[a-zA-Z0-9_.:-]{1,160}", key), "invalid idempotency key")
        if name != "maintenance_describe":
            a.require(arguments["context"] == self.config["context"], "foreign maintenance context")
        request = {"name": name, "arguments": arguments}
        directory = self.root / "requests" / a.digest(key.encode())
        if directory.exists():
            a.require(a.strict_json(a.ordinary(directory / "request.json", 2 << 20)) == request,
                      "idempotency key reused for a different request")
            if (directory / "response.json").exists():
                return a.strict_json(a.ordinary(directory / "response.json", 2 << 20))
            # A crash or interruption never starts a new attempt or budget.
            self.save_state(halted=True)
            response = {"status": "HOLD", "reason": "original request has no terminal receipt; retry cannot execute it again"}
            a.save_new(directory / "response.json", response)
            return response
        directory.mkdir(parents=True, mode=0o700)
        a.save_new(directory / "request.json", request)
        self.read_state()
        execution_failed = False
        try:
            a.require(self.state["calls"] < 80 and self.remaining() > 0,
                      "original call or wall budget exhausted")
            a.require(not self.state["halted"], "cell retained an incomplete original request")
            a.require(not self.state["terminal_requested"] or name in ("maintenance_status", "maintenance_describe"),
                      "terminal qualification cannot become an adaptive feedback round")
            self.save_state(calls=self.state["calls"] + 1)
            response = self.dispatch(name, arguments, directory)
        except (ValueError, KeyError, TypeError, OSError, SyntaxError) as error:
            execution_failed = True
            error_record = {"type": type(error).__name__, "message": str(error)}
            if name == "maintenance_finish" and self.state["terminal_requested"]:
                a.save_new(directory / "independent-terminal-error.json", error_record)
                response = {"terminal_decision_recorded": True, "decision": arguments["decision"],
                            "independent_assessment_withheld": True, "further_feedback_rounds": 0}
            else:
                response = {"status": "ERROR", "error": error_record, "original_deadline_unchanged": True}
        a.save_new(directory / "response.json", response)
        phase = "controller" if name in ("maintenance_plan", "maintenance_candidate", "maintenance_finish") else "discovery"
        self.ledger.add(phase, "FAIL" if execution_failed else "PASS",
            start=started, end=time.monotonic_ns(), receipt=a.digest(a.ordinary(directory / "response.json", 2 << 20)))
        return response

    def dispatch(self, name, arguments, directory):
        if name == "maintenance_describe":
            return {"context": self.config["context"], "scope": a.PRODUCT_SCOPE,
                "requirement": self.task["requirement"]["public"],
                "source_sha256": self.task["requirement"]["parent_source_sha256"],
                "allowed_existing_symbols": self.task["requirement"]["allowed_existing_symbols"],
                "new_helpers_and_imports_allowed": True, "unrelated_original_code_must_remain": True,
                "controller": self.config["arm"], "protocol": self.registration["protocol"],
                "status": self.public_status(), "private_oracle_disclosed": False}
        if name == "maintenance_status":
            return self.public_status()
        if name == "maintenance_read":
            source, inventory = self.version(arguments["version"])
            path = a.safe_name(arguments["path"])
            a.require(path in {item["path"] for item in inventory}, "source path is outside the frozen view")
            start, count = a.uint(arguments["start_line"]), a.uint(arguments["line_count"], 240)
            a.require(start >= 1 and count >= 1, "positive source line interval required")
            raw = a.ordinary(source / path)
            lines = raw.decode("utf-8").splitlines(keepends=True)
            content = "".join(lines[start-1:start-1+count])
            amount = len(content.encode())
            a.require(amount <= 64 << 10 and self.state["source_read_bytes"] + amount <= 512 << 10,
                      "source discovery output exceeds the shared registered bound")
            self.save_state(source_read_bytes=self.state["source_read_bytes"] + amount)
            return {"path": path, "version": arguments["version"], "sha256": a.digest(raw),
                    "total_lines": len(lines), "start_line": start, "utf8": content}
        if name == "maintenance_plan":
            a.require(self.state["pending"] is None and self.state["rounds"] < 4,
                      "prior selected action remains pending or four decision rounds are exhausted")
            self.version(arguments["version"])
            generation = self.state["rounds"] + 1
            a.validate_plans(arguments["plans"], arguments["preferred"], remaining_ns=self.remaining(),
                             remaining_tokens=self.state["tokens_remaining_for_forecast"])
            # Once an admitted controller call starts, even a failed native
            # invocation consumes its original decision round.
            self.save_state(rounds=generation)
            decision = a.select_plan(self.config["arm"], arguments["plans"], arguments["preferred"],
                state_sha256=a.digest({"requirement": self.task["requirement_sha256"], "public_state": self.public_status()}),
                generation=generation, remaining_ns=self.remaining(),
                remaining_tokens=self.state["tokens_remaining_for_forecast"],
                stop_forecast_ns=a.uint(arguments["stop_forecast_ns"]), native=self.native,
                output=directory / "native-advice")
            a.save_new(directory / "controller-advice.json", decision)
            if decision.get("native_call") is not None:
                self.record_cleanup(decision["native_call"], directory / "native-advice/receipt.json")
            chosen = next((p for p in arguments["plans"] if p["id"] == decision["selected_id"]), None)
            action = "stop" if chosen is None else chosen["action"]
            pending = {"round": generation, "selected_id": decision["selected_id"],
                       "action": action, "version": arguments["version"]}
            self.save_state(rounds=generation, pending=pending)
            return {"selected": pending, "native_ndu_evaluated": decision["native_ndu_evaluated"],
                    "authority": "ADVISORY_ONLY", "hidden_correctness_used": False}
        if name == "maintenance_candidate":
            self.pending("propose")
            active = self.router.snapshot()
            source, _inventory = self.version(active["active"])
            changed = False
            for patch in arguments["patches"]:
                path = a.safe_name(patch["path"])
                symbols = self.task["requirement"]["allowed_existing_symbols"]
                a.require(path in symbols, "candidate path is outside this semantic maintenance scope")
                before = a.ordinary(source / path)
                scope_ast(before.decode(), patch["utf8"], symbols[path])
                changed = changed or before != patch["utf8"].encode()
            a.require(changed, "unchanged source cannot be presented as a new maintenance version")
            proposal = self.router.propose(active["generation"], arguments["patches"],
                                           self.task["requirement"]["public"]["allowed_paths"])
            self.save_state(versions=[*self.state["versions"], proposal["version"]], pending=None)
            return proposal
        if name == "maintenance_probe":
            pending = self.pending("inspect")
            source, inventory = self.version(pending["version"])
            case = self.validate_probe(arguments["input"])
            scratch = directory / "scratch"; scratch.mkdir(mode=0o700)
            request = {"source": str(source), "scratch": str(scratch),
                       "family": self.task["requirement"]["public"]["family"], "case": case}
            began = time.monotonic_ns()
            call, stdout, stderr = a.run_owned([self.registration["python"], "-I", "-B", self.oracle.worker],
                cwd=scratch, stdin=a.encoded(request), output=directory / "actual-probe",
                timeout_s=min(10, self.remaining()/1e9), maximum_output=2 << 20,
                env={"PATH": os.defpath, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(scratch)},
                mediate_signals=True)
            a.verify_inventory(source, inventory)
            self.ledger.add("measurement", "PASS" if call["status"] == "RETURNED" else "FAIL",
                start=began, end=time.monotonic_ns(), receipt=a.digest(a.ordinary(directory / "actual-probe/receipt.json")))
            self.record_cleanup(call, directory / "actual-probe/receipt.json")
            self.consume()
            value = a.strict_json(stdout) if call["status"] == "RETURNED" and call["returncode"] == 0 and not stderr else None
            return {"status": call["status"], "termination_confirmed": call["termination_confirmed"],
                    "observation": ({k: value.get(k) for k in ("phase", "accepted", "value", "exception", "module_sha256")}
                                     if value else None), "adoption_authority": False}
        if name == "maintenance_check":
            pending = self.pending("check")
            result = self.check(pending["version"], directory / "public-check", "public")
            self.consume()
            return o.public_feedback(result)
        if name == "maintenance_finish":
            return self.finish(arguments, directory)
        raise ValueError("unimplemented registered tool")

    def validate_probe(self, value):
        a.require(type(value) is dict and len(a.encoded(value)) <= 16384, "bounded probe input required")
        family = self.task["requirement"]["public"]["family"]
        if family == "package_lock":
            a.require(set(value) == {"mode", "content"} and value["mode"] in
                ("regular", "file_alias", "directory_alias", "nested_directory_alias", "escaping_file_alias", "dependency_directory_alias")
                and type(value["content"]) is str and len(value["content"]) <= 4096, "invalid package probe")
        elif family in ("resource_reader", "hsir_reader", "artifact_reader"):
            a.require(set(value) <= {"mode", "content", "other", "size"} and {"mode", "content"} <= set(value)
                and value["mode"] in ("regular", "symlink", "fifo", "empty", "oversize_sparse", "swap_fifo_after_lstat",
                                      "swap_symlink_after_lstat", "replace_after_open", "mutate_after_open")
                and type(value["content"]) is str and len(value["content"]) <= 4096
                and type(value.get("other", "")) is str and len(value.get("other", "")) <= 4096, "invalid reader probe")
            if value["mode"] == "oversize_sparse":
                a.uint(value["size"], (64 << 20) + 1)
        elif family in ("git_capture", "clang_capture"):
            a.require(set(value) <= {"mode", "size", "tree"} and {"mode", "size"} <= set(value)
                and value["mode"] in ("normal", "ordinary", "overflow", "stderr", "stderr_error")
                and type(value.get("tree", True)) is bool, "invalid capture probe")
            a.uint(value["size"], 34000000)
        elif family == "attempt_integrity":
            a.require(set(value) == {"mode"} and value["mode"] in
                ("valid_not_started", "valid_failed", "valid_completed", "missing_failed_result", "missing_failed_observations",
                 "missing_completed_result", "missing_completed_observations", "completed_bad_cost", "completed_wrong_winner",
                 "valid_native_failed", "missing_native_request", "missing_native_stdout", "missing_native_stderr"),
                "invalid retained-attempt probe")
        else:
            a.require(family == "outer_cpu" and set(value) == {"rows", "costs"}
                      and type(value["rows"]) is list and len(value["rows"]) <= 16
                      and type(value["costs"]) is dict, "invalid CPU accounting probe")
        return copy.deepcopy(value)

    def check(self, version, directory, phase):
        source, inventory = self.version(version)
        began = time.monotonic_ns()
        result = self.oracle.run(self.task["task_id"], source, inventory, directory, phase=phase,
            authority_sha256=self.task["requirement_sha256"], deadline_unix_ns=self.config["deadline_unix_ns"])
        receipt = a.digest(a.ordinary(Path(directory) / "oracle-result.json", 4 << 20))
        self.ledger.add("downstream_use" if phase == "use" else "verification",
            "PASS" if result["passed"] else "FAIL" if result["complete"] else "HOLD",
            start=began, end=time.monotonic_ns(), receipt=receipt)
        for path in sorted(Path(directory).glob("case-*/receipt.json")):
            self.record_cleanup(a.strict_json(a.ordinary(path)), path)
        return result

    def record_cleanup(self, call, path):
        self.ledger.add("cleanup", "PASS" if call["termination_confirmed"] else "HOLD",
            start=call["work_end_monotonic_ns"], end=call["end_monotonic_ns"],
            receipt=a.digest(a.ordinary(path)))

    def phase_not_performed(self, phase, reason, directory):
        receipt = {"phase": phase, "performed": False, "reason": reason, "money": None}
        path = Path(directory) / (phase + "-not-performed.json")
        a.save_new(path, receipt)
        self.ledger.add(phase, "NOT_PERFORMED", performed=False, reason=reason,
                        receipt=a.digest(a.ordinary(path)))

    def finish(self, arguments, directory):
        decision, reason = arguments["decision"], arguments["reason"]
        a.require(decision in ("adopt", "keep", "hold") and type(reason) is str and 0 < len(reason) <= 4096,
                  "bounded terminal decision/reason required")
        pending = self.state["pending"]
        if decision != "hold":
            a.require(pending is not None and pending["action"] == decision, "terminal decision differs from selected controller action")
            a.require(decision != "keep" or pending["version"] == "v0", "keep must retain the original historical parent")
            a.require(decision != "adopt" or pending["version"] != "v0", "adoption requires an actually changed version")
        self.save_state(terminal_requested=True)
        outcome = {"schema": "hepta.runtime.maintenance-cell-outcome.v1", "decision": decision,
            "reason": reason, "task_id": self.task["task_id"], "arm": self.config["arm"],
            "scope": a.PRODUCT_SCOPE, "registered_model": reg.MODEL,
            "origin": self.config["origin"], "model_requests": 0 if self.config["origin"] == "control" else None,
            "status": "HOLD", "requirement_sha256": self.task["requirement_sha256"],
            "original_hia_11_tool_contract_changed": False,
            "all_program_semantics_proved": False, "money": None}
        if decision == "hold":
            for phase in ("deployment", "downstream_use", "rollback"):
                self.phase_not_performed(phase, "terminal HOLD before version qualification", directory)
        else:
            version = pending["version"]
            qualification = self.check(version, directory / "independent-qualification", "qualification")
            outcome.update(version=version, qualification_complete=qualification["complete"],
                           requirement_satisfied=qualification["passed"])
            if qualification["passed"]:
                if decision == "adopt":
                    began = time.monotonic_ns()
                    proof = self.router._seal_oracle_result(qualification)
                    route = self.router.adopt(self.router.snapshot()["generation"], version,
                        "independent_requirement_oracle", oracle_receipt=proof, oracle_sha256=a.digest(proof))
                    a.save_new(directory / "deployment.json", route)
                    self.ledger.add("deployment", "PASS", start=began, end=time.monotonic_ns(),
                                    receipt=a.digest(a.ordinary(directory / "deployment.json")))
                else:
                    self.phase_not_performed("deployment", "correct original version retained; no new version routed", directory)
                used = self.check(version, directory / "actual-routed-use", "use")
                outcome["actual_routed_use_passed"] = used["passed"]
                if decision == "adopt":
                    began = time.monotonic_ns()
                    old = self.router.rollback(self.router.snapshot()["generation"], "v0")
                    retained = self.check("v0", directory / "actual-rollback-use", "use")
                    restored = (self.router.rollback(self.router.snapshot()["generation"], version)
                                if used["passed"] and retained["passed"] else None)
                    rollback = {"old_route": old, "retained_version_use_passed": retained["passed"], "selected_route_restored": restored}
                    a.save_new(directory / "rollback.json", rollback)
                    self.ledger.add("rollback", "PASS" if retained["passed"] else "FAIL",
                        start=began, end=time.monotonic_ns(), receipt=a.digest(a.ordinary(directory / "rollback.json")))
                    outcome["rollback_use_passed"] = retained["passed"]
                else:
                    self.phase_not_performed("rollback", "keep decision routed no new version to roll back", directory)
                before = self.router.snapshot()
                self.router.close()
                self.router = a.VersionRouter(self.root / "project", self.task["requirement"])
                after = self.router.snapshot()
                a.require(before == after, "new controller did not recover the exact retained route")
                restarted = self.check(after["active"], directory / "actual-reopened-route-use", "use")
                outcome["fresh_router_instance_use_passed"] = restarted["passed"]
                outcome["new_mcp_process_recovery_tested"] = False
                outcome["status"] = "COMPONENT_PASS" if all((used["passed"], restarted["passed"],
                    outcome.get("rollback_use_passed", True))) else "FAIL"
            else:
                for phase in ("deployment", "downstream_use", "rollback"):
                    self.phase_not_performed(phase, "independent qualification did not authorize a version", directory)
                outcome["status"] = "FAIL" if qualification["complete"] else "HOLD"
        if not any(event["phase"] == "measurement" for event in self.ledger.events):
            self.phase_not_performed("measurement", "no model-authored measurement was requested", directory)
        outcome["ledger_snapshot_before_finish_response"] = self.ledger.assessment()
        outcome["real_model_comparison_qualified"] = False
        a.save_new(directory / "independent-outcome.json", outcome)
        self.save_state(terminal_completed=True, pending=None)
        # Deliberately exclude qualification/route/use/rollback outcomes.
        return {"terminal_decision_recorded": True, "decision": decision,
                "independent_assessment_withheld": True, "further_feedback_rounds": 0}

    def close(self):
        self.router.close()
        self.service_lock.close()


def serve(cell):
    initialized = False
    while raw := sys.stdin.buffer.readline((2 << 20) + 1):
        if len(raw) > 2 << 20:
            raise ValueError("MCP request extent exceeded")
        ident = None
        try:
            request = a.strict_json(raw)
            ident = request.get("id")
            a.require(request.get("jsonrpc") == "2.0", "JSON-RPC 2.0 required")
            method, params = request.get("method"), request.get("params", {})
            if method == "initialize":
                a.require(not initialized, "MCP session already initialized")
                initialized = True
                result = {"protocolVersion": params.get("protocolVersion", "2024-11-05"),
                          "capabilities": {"tools": {"listChanged": False}},
                          "serverInfo": {"name": "hia-maintenance-v1", "version": "1.0.0"}}
            elif method == "notifications/initialized":
                continue
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                a.require(initialized, "MCP must initialize before discovery")
                result = {"tools": catalog()}
            elif method == "tools/call":
                a.require(initialized, "MCP must initialize before calling tools")
                value = cell.invoke(params["name"], params.get("arguments", {}))
                result = {"content": [{"type": "text", "text": a.encoded(value).decode()}],
                          "structuredContent": value, "isError": value.get("status") in ("ERROR", "HOLD")}
            elif method.startswith("notifications/"):
                continue
            else:
                raise ValueError("unregistered MCP method")
            response = {"jsonrpc": "2.0", "id": ident, "result": result}
        except (ValueError, KeyError, TypeError, OSError) as error:
            response = {"jsonrpc": "2.0", "id": ident,
                        "error": {"code": -32602, "message": str(error)}}
        sys.stdout.buffer.write(a.encoded(response) + b"\n"); sys.stdout.buffer.flush()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cell-config", type=Path, required=True)
    parser.add_argument("--expected-config-sha256", required=True)
    parser.add_argument("--native-evaluator", type=Path)
    parser.add_argument("--native-build-receipt", type=Path)
    parser.add_argument("--native-source", type=Path)
    args = parser.parse_args()
    supplied = [args.native_evaluator, args.native_build_receipt, args.native_source]
    a.require(all(supplied) or not any(supplied), "complete native evaluator source authority required")
    native = a.NativeNDU(*supplied) if all(supplied) else None
    cell = Cell(args.cell_config, args.expected_config_sha256, native)
    try:
        serve(cell)
    finally:
        cell.close()


if __name__ == "__main__":
    main()
