#!/usr/bin/env python3
"""Real stdio MCP component controls using frozen historical sources.

These calls are scripted observer controls, not a model maintenance experiment.
Known reference postimages are never called model-generated repairs. The native
NDU component, full candidate module, independent oracle and version lifecycle
are actually executed; all original wire bytes and failures are retained.
"""
from __future__ import annotations
import argparse
import importlib.util
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
def module(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value
m = module("hia_maintenance_mcp")
a = m.a


class Wire:
    def __init__(self, prepared, output, native):
        self.prepared = prepared
        self.output = Path(output); self.output.mkdir(parents=True, exist_ok=False, mode=0o700)
        self.argv = [sys.executable, "-I", "-B", str(HERE / "hia_maintenance_mcp.py"),
                     "--cell-config", prepared["config"], "--expected-config-sha256", prepared["config_sha256"]]
        if native:
            self.argv += ["--native-evaluator", str(native[0]), "--native-build-receipt", str(native[1]), "--native-source", str(native[2])]
        self.ownership = a.isolation.Subreaper()
        self.stderr = (self.output / "stderr").open("xb")
        self.process = subprocess.Popen(self.argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.stderr,
            start_new_session=True, env={"PATH": os.defpath, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"})
        self.selector = selectors.DefaultSelector()
        self.selector.register(self.process.stdout, selectors.EVENT_READ)
        self.sequence = 0
        self.incoming = bytearray()
        self.context = None
        self.started = time.monotonic_ns()
        self.requests, self.responses = [], []

    def request(self, method, params, timeout=60):
        self.sequence += 1
        request = {"jsonrpc": "2.0", "id": self.sequence, "method": method, "params": params}
        raw = a.encoded(request) + b"\n"
        a.write_new(self.output / ("request-%03d.json" % self.sequence), raw)
        self.requests.append(a.digest(raw))
        self.process.stdin.write(raw); self.process.stdin.flush()
        deadline = time.monotonic() + timeout
        while b"\n" not in self.incoming:
            a.require(time.monotonic() < deadline, "actual MCP reply exceeded its bounded observation")
            if self.selector.select(min(.1, max(0, deadline-time.monotonic()))):
                part = os.read(self.process.stdout.fileno(), 65536)
                a.require(part, "actual MCP closed before its reply")
                self.incoming.extend(part)
                a.require(len(self.incoming) <= 4 << 20, "actual MCP reply exceeded its output bound")
        end = self.incoming.index(10) + 1
        raw = bytes(self.incoming[:end]); del self.incoming[:end]
        a.write_new(self.output / ("response-%03d.json" % self.sequence), raw)
        self.responses.append(a.digest(raw))
        reply = a.strict_json(raw)
        a.require(reply.get("jsonrpc") == "2.0" and reply.get("id") == self.sequence, "wire response identity mismatch")
        return reply

    def initialize(self):
        reply = self.request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                             "clientInfo": {"name": "independent-maintenance-wire-control", "version": "1"}})
        a.require("result" in reply, "actual initialize failed")
        tools = self.request("tools/list", {})["result"]["tools"]
        a.require([item["name"] for item in tools] == list(m.TOOLS) and tools == m.catalog(), "actual eight-tool catalog differs")
        return tools

    def call(self, name, key, **args):
        arguments = {"idempotency_key": key, **args}
        if name != "maintenance_describe":
            arguments.setdefault("context", self.context)
        reply = self.request("tools/call", {"name": name, "arguments": arguments})
        if "error" in reply:
            return {"wire_error": reply["error"]}, True
        value = reply["result"]["structuredContent"]
        a.require(a.strict_json(reply["result"]["content"][0]["text"]) == value, "MCP text/structured result differs")
        if name == "maintenance_describe" and "context" in value:
            self.context = value["context"]
        return value, reply["result"].get("isError", False)

    def stop(self):
        cleanup_started = time.monotonic_ns()
        deadline = cleanup_started + 3_000_000_000
        self.process.stdin.close()
        # Hold the direct child until cleanup pins/reaps its original group.
        while os.waitid(os.P_PID, self.process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
            if time.monotonic_ns() >= cleanup_started + 50_000_000:
                break
            time.sleep(.005)
        cleanup = self.ownership.cleanup(self.process, deadline)
        self.selector.close(); self.process.stdout.close(); self.stderr.close()
        self.ownership.close()
        result = {"schema": "hepta.runtime.maintenance-wire-process.v1", "argv": self.argv,
            "pid": self.process.pid, "returncode": self.process.returncode, "cleanup": cleanup,
            "wall_ns": time.monotonic_ns() - self.started, "requests_sha256": self.requests,
            "responses_sha256": self.responses, "stderr_sha256": a.digest(a.ordinary(self.output / "stderr", 4 << 20)),
            "cleanup_seconds": 3, "cleanup_wall_ns": time.monotonic_ns() - cleanup_started,
            "model_requests": 0, "scripted_observer_control": True}
        a.save_new(self.output / "process.json", result)
        a.require(cleanup["complete"] and self.process.returncode == 0, "actual MCP process did not terminate cleanly")
        return result


def plan(ident, action, cost=1000000):
    return {"id": ident, "action": action, "forecast_remaining_ns": cost,
            "uncertainty_ns": 0, "forecast_model_tokens": 0,
            "rationale": "scripted component control; no model decision or benefit claim"}


def choice(wire, key, action, version="v0", native=False):
    rows = [plan("chosen", action, 1000000)]
    value, failed = wire.call("maintenance_plan", key, version=version, plans=rows,
                              preferred="chosen", stop_forecast_ns=100000000)
    a.require(not failed and value["selected"]["action"] == action
              and set(value) == {"selected", "authority", "hidden_correctness_used"}
              and value["authority"] == "ADVISORY_ONLY" and value["hidden_correctness_used"] is False,
              "public plan response leaked controller metadata or changed its advisory authority")
    # Controller identity and actual native execution stay in private evidence.
    # This observer checks the original receipt rather than exposing the arm to
    # the model through an otherwise identical tools interface.
    path = Path(wire.prepared["config"]).parent / "requests" / a.digest(key.encode()) / "controller-advice.json"
    private = a.strict_json(a.ordinary(path, 1 << 20))
    a.require(private["native_ndu_evaluated"] is native
              and private["selected_id"] == value["selected"]["selected_id"],
              "actual private advice was not bound to the requested controller")
    return value


def run(args):
    output = args.output; output.mkdir(parents=True, exist_ok=False, mode=0o700)
    registered = m.reg.load_registration(args.registration, args.expected_registration_sha256)
    manifest = a.strict_json(a.ordinary(args.references / "manifest.json", 1 << 20))
    a.require(a.digest(a.ordinary(args.references / "manifest.json", 1 << 20)) == args.expected_reference_manifest_sha256,
              "reference manifest changed")
    native = (args.native_evaluator, args.native_build_receipt, args.native_source)
    checks, errors = [], []
    began = time.monotonic_ns()
    def check(name, predicate):
        a.require(predicate, name)
        checks.append(name)
    def prepare(task, arm, name):
        return m.prepare_cell(args.registration, args.expected_registration_sha256, task, arm,
                              output / name, origin="control")

    a.require(args.worker_arm in ("ordinary", "ndu"), "control worker arm required")
    arms = (args.worker_arm,)
    # Exact original already-correct historical parent, same API for both arms.
    initial_descriptions = {}
    for arm in arms:
        prepared = prepare("hepta-pr-826", arm, arm + "-keep-cell")
        wire = Wire(prepared, output / (arm + "-keep-wire"), native if arm == "ndu" else None)
        final_arguments = None
        try:
            wire.initialize(); checks.append(arm + ":actual-initialize-and-eight-tool-discovery")
            described, failed = wire.call("maintenance_describe", "describe")
            check(arm + ":actual-source-bound-description", not failed and described["source_sha256"] ==
                  next(t["requirement"]["parent_source_sha256"] for t in registered["tasks"] if t["task_id"] == "hepta-pr-826"))
            check(arm + ":no-public-controller-metadata",
                  not {"controller", "arm", "native_ndu_evaluated"}.intersection(described)
                  and 0 < described["status"]["remaining_wall_ns"] <= 1800 * 1_000_000_000)
            # Only the per-cell nonce and elapsed-clock reading may differ.
            # No requirement, source identity, budget or treatment field is
            # removed from the actual public-information comparison.
            initial_descriptions[arm] = {**described, "context": "<cell-context>",
                "status": {**described["status"], "context": "<cell-context>", "remaining_wall_ns": 0}}
            replay, failed = wire.call("maintenance_describe", "describe")
            check(arm + ":same-key-original-response", not failed and replay == described)
            _, failed = wire.call("maintenance_status", "foreign-context", context="foreign")
            check(arm + ":foreign-context-refused", failed)
            _, failed = wire.call("maintenance_read", "escape", version="v0", path="../private-oracles.json", start_line=1, line_count=1)
            check(arm + ":private-path-escape-refused", failed)
            original, failed = wire.call("maintenance_read", "read", version="v0",
                path="tools/measure_hia_scalar_controller_controls.py", start_line=1, line_count=40)
            check(arm + ":actual-source-read", not failed and original["utf8"])
            _, failed = wire.call("maintenance_read", "read", version="v0",
                path="tools/measure_hia_scalar_controller_controls.py", start_line=2, line_count=40)
            check(arm + ":same-key-different-input-refused", failed)
            # A second actual MCP process cannot acquire the live cell.
            competing = subprocess.run(wire.argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, timeout=10)
            a.write_new(output / (arm + "-competing.stdout"), competing.stdout)
            a.write_new(output / (arm + "-competing.stderr"), competing.stderr)
            check(arm + ":concurrent-controller-refused", competing.returncode != 0)
            choice(wire, "inspect-plan", "inspect", native=arm == "ndu")
            observed, failed = wire.call("maintenance_probe", "actual-probe",
                input={"rows": [{"status": "failed", "cpu_ns": {"parent": 3, "children": 5}}],
                       "costs": {"outer_cpu_ns": {"parent": 3, "children": 5}}})
            check(arm + ":actual-full-module-model-input-probe", not failed and observed["observation"]["accepted"] is True
                  and observed["adoption_authority"] is False)
            choice(wire, "check-plan", "check", native=arm == "ndu")
            public, failed = wire.call("maintenance_check", "public-check")
            check(arm + ":actual-public-cases-no-hidden-feedback", not failed and public["passed"] is True
                  and public["independent_hidden_cases_disclosed"] is False)
            choice(wire, "keep-plan", "keep", native=arm == "ndu")
            final_arguments = {"decision": "keep", "reason": "scripted keeper control of genuine correct historical source"}
            reply, failed = wire.call("maintenance_finish", "finish", **final_arguments)
            check(arm + ":private-terminal-qualification-withheld", not failed and reply == {
                "terminal_decision_recorded": True, "decision": "keep", "independent_assessment_withheld": True, "further_feedback_rounds": 0})
            _, failed = wire.call("maintenance_check", "after-terminal")
            check(arm + ":no-adaptive-hidden-feedback-after-finish", failed)
        finally:
            wire.stop()
        cell = Path(prepared["config"]).parent
        outcome_path = cell / "requests" / a.digest(b"finish") / "independent-outcome.json"
        outcome = a.strict_json(a.ordinary(outcome_path, 1 << 20))
        check(arm + ":real-private-keep-use-lifecycle", outcome["status"] == "COMPONENT_PASS"
              and outcome["actual_routed_use_passed"] and outcome["fresh_router_instance_use_passed"])
        before = {str(p.relative_to(cell)): a.digest(a.ordinary(p, 4 << 20))
                  for p in cell.glob("requests/*/**/receipt.json")}
        restarted = Wire(prepared, output / (arm + "-restart-wire"), native if arm == "ndu" else None)
        try:
            restarted.initialize()
            described2, _ = restarted.call("maintenance_describe", "describe")
            reply2, failed = restarted.call("maintenance_finish", "finish", **final_arguments)
            check(arm + ":new-mcp-process-replays-original-terminal-request", not failed and described2 == described and reply2 == reply)
        finally:
            restarted.stop()
        after = {str(p.relative_to(cell)): a.digest(a.ordinary(p, 4 << 20))
                 for p in cell.glob("requests/*/**/receipt.json")}
        check(arm + ":restart-replay-started-no-new-execution", before == after)

    # Actual semantic repair is routed only after independent source-bound
    # qualification. The known postimage is an observer control, not model output.
    reference = next(r for r in manifest["files"] if r["task_id"] == "hepta-pr-199")
    task = next(t for t in registered["tasks"] if t["task_id"] == "hepta-pr-199")
    raw = a.ordinary(args.references / "hepta-pr-199" / reference["path"])
    check("reference:exact-postfreeze-postimage", a.digest(raw) == reference["sha256"])
    for arm in arms:
        prepared = prepare("hepta-pr-199", arm, arm + "-adopt-cell")
        wire = Wire(prepared, output / (arm + "-adopt-wire"), native if arm == "ndu" else None)
        try:
            wire.initialize(); wire.call("maintenance_describe", "describe")
            choice(wire, "propose-plan", "propose", native=arm == "ndu")
            original = a.ordinary(Path(task["source"]) / reference["path"])
            patches = [{"path": reference["path"], "before_sha256": a.digest(original), "utf8": raw.decode()}]
            _, failed = wire.call("maintenance_candidate", "self-authority", patches=patches, oracle_receipt="forged")
            check(arm + ":candidate-cannot-supply-oracle-authority", failed)
            bad = [{**patches[0], "before_sha256": "0" * 64}]
            _, failed = wire.call("maintenance_candidate", "wrong-preimage", patches=bad)
            check(arm + ":wrong-preimage-refused", failed)
            proposed, failed = wire.call("maintenance_candidate", "actual-proposal", patches=patches)
            check(arm + ":actual-new-requirement-version", not failed and proposed["source_sha256"] != task["requirement"]["parent_source_sha256"])
            choice(wire, "check-plan", "check", proposed["version"], native=arm == "ndu")
            public, failed = wire.call("maintenance_check", "public-check")
            check(arm + ":actual-public-repaired-module", not failed and public["passed"] is True)
            choice(wire, "adopt-plan", "adopt", proposed["version"], native=arm == "ndu")
            reply, failed = wire.call("maintenance_finish", "finish", decision="adopt",
                reason="scripted original historical postimage; actual independent semantic-repair lifecycle control")
            check(arm + ":adopt-finish-hides-independent-oracle", not failed and reply["independent_assessment_withheld"])
        finally:
            wire.stop()
        cell = Path(prepared["config"]).parent
        outcome = a.strict_json(a.ordinary(cell / "requests" / a.digest(b"finish") / "independent-outcome.json", 1 << 20))
        check(arm + ":actual-adopt-use-rollback-old-use-restore", outcome["status"] == "COMPONENT_PASS"
              and outcome["requirement_satisfied"] and outcome["actual_routed_use_passed"] and outcome["rollback_use_passed"])
        router = a.VersionRouter(cell / "project", task["requirement"])
        route = router.snapshot(); router.close()
        check(arm + ":actual-journal-retains-old-and-new-routes", route["generation"] == 3 and route["active"] == proposed["version"])

    if args.worker_arm == "ordinary":
        # Original accepted key interrupted before response cannot execute again.
        prepared = prepare("hepta-pr-826", "ordinary", "inflight-cell")
        config = a.strict_json(a.ordinary(prepared["config"]))
        request = {"name": "maintenance_describe", "arguments": {"idempotency_key": "interrupted"}}
        folder = Path(prepared["config"]).parent / "requests" / a.digest(b"interrupted")
        folder.mkdir(parents=True); a.save_new(folder / "request.json", request)
        wire = Wire(prepared, output / "inflight-wire", None)
        try:
            wire.initialize()
            held, failed = wire.call("maintenance_describe", "interrupted")
            check("recovery:unfinished-original-key-HOLD-without-new-work", failed and held["status"] == "HOLD")
        finally:
            wire.stop()
        final_config = a.strict_json(a.ordinary(prepared["config"]))
        check("recovery:original-deadline-not-renewed", config == final_config)
    report = {"schema": "hepta.runtime.maintenance-wire-controls.v1", "checks": checks,
        "passed": len(checks), "errors": errors, "all_passed": not errors,
        "registration_sha256": args.expected_registration_sha256,
        "native_evaluator_sha256": a.NATIVE_BINARY_SHA256, "model_requests": 0,
        "scripted_observer_controls": True, "real_model_maintenance_campaign_qualified": False,
        "public_initial_descriptions": initial_descriptions, "worker_arm": args.worker_arm,
        "wall_ns": time.monotonic_ns() - began, "money": None}
    a.save_new(output / "report.json", report)
    return report


def common_arguments(args, output):
    values = []
    for name in ("registration", "references", "native_evaluator", "native_build_receipt", "native_source"):
        values += ["--" + name.replace("_", "-"), str(getattr(args, name))]
    values += ["--expected-registration-sha256", args.expected_registration_sha256,
               "--expected-reference-manifest-sha256", args.expected_reference_manifest_sha256,
               "--output", str(output)]
    return values


def run_parallel_inner(args):
    """Independent controls run concurrently; their entire parent stays owned."""
    output = args.output
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    began = time.monotonic_ns()
    children, reports = [], {}
    # This process is itself the child of the original run_owned 180+3 gate.
    # Each worker has its own child-free subreaper for actual MCP ownership.
    # A timeout/error never lets one worker adopt or kill a sibling's children.
    for arm in ("ordinary", "ndu"):
        stdout = (output / (arm + ".stdout")).open("xb")
        stderr = (output / (arm + ".stderr")).open("xb")
        argv = [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                "--worker-arm", arm, *common_arguments(args, output / arm)]
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
            env={"PATH": os.defpath, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"})
        children.append((arm, child, stdout, stderr))
    failures = []
    for arm, child, stdout, stderr in children:
        code = child.wait()
        stdout.close(); stderr.close()
        if code:
            failures.append({"arm": arm, "returncode": code})
        else:
            reports[arm] = a.strict_json(a.ordinary(output / arm / "report.json", 1 << 20))
    a.save_new(output / "worker-exits.json", {"failures": failures,
        "returncodes": {arm: child.returncode for arm, child, _out, _err in children}})
    a.require(not failures and set(reports) == {"ordinary", "ndu"},
              "one or more original control workers failed; every result is retained")
    checks, descriptions, report_hashes = [], {}, {}
    for arm in ("ordinary", "ndu"):
        report = reports[arm]
        a.require(report["all_passed"] and not report["errors"]
                  and report["worker_arm"] == arm and report["model_requests"] == 0
                  and report["registration_sha256"] == args.expected_registration_sha256
                  and report["native_evaluator_sha256"] == a.NATIVE_BINARY_SHA256
                  and set(report["public_initial_descriptions"]) == {arm},
                  "worker result changed its frozen source, controller or qualification scope")
        descriptions[arm] = report["public_initial_descriptions"][arm]
        report_hashes[arm] = a.digest(a.ordinary(output / arm / "report.json", 1 << 20))
        for name in report["checks"]:
            if name in checks:
                a.require(name == "reference:exact-postfreeze-postimage",
                          "unexpected duplicate control would conceal missing execution")
            else:
                checks.append(name)
    a.require(descriptions["ordinary"] == descriptions["ndu"],
              "paired controllers received different public initial information")
    checks.append("paired:identical-public-initial-information")
    a.require(len(checks) == 50, "original fifty control obligations are incomplete")
    report = {"schema": "hepta.runtime.maintenance-wire-controls.v2",
        "checks": checks, "passed": len(checks), "errors": [], "all_passed": True,
        "registration_sha256": args.expected_registration_sha256,
        "native_evaluator_sha256": a.NATIVE_BINARY_SHA256, "model_requests": 0,
        "scripted_observer_controls": True, "real_model_maintenance_campaign_qualified": False,
        "worker_report_sha256": report_hashes, "independent_controls_run_concurrently": True,
        "wall_ns": time.monotonic_ns() - began, "money": None}
    a.save_new(output / "report.json", report)
    return report


def run_parallel(args):
    output = args.output
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    argv = [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
            "--parallel-dispatch", *common_arguments(args, output / "components")]
    receipt, stdout, _stderr = a.run_owned(argv, cwd=HERE.parent, stdin=b"",
        output=output / "owned-execution", timeout_s=180, cleanup_s=3,
        memory_bytes=1024 << 20,
        env={"PATH": os.defpath, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"})
    a.require(receipt["status"] == "RETURNED" and receipt["returncode"] == 0
              and receipt["termination_confirmed"], "original complete 180+3 control gate failed")
    report = a.strict_json(a.ordinary(output / "components/report.json", 1 << 20))
    a.require(a.strict_json(stdout) == report, "control stdout and retained report differ")
    report = {**report, "whole_gate_wall_ns": receipt["wall_ns"],
              "work_seconds": 180, "cleanup_seconds": 3,
              "owned_execution_receipt_sha256": a.digest(a.ordinary(output / "owned-execution/receipt.json", 1 << 20))}
    a.save_new(output / "report.json", report)
    return report


def main():
    p = argparse.ArgumentParser()
    for name in ("registration", "references", "native-evaluator", "native-build-receipt", "native-source", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    for name in ("registration", "reference-manifest"):
        p.add_argument("--expected-" + name + "-sha256", required=True)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument("--worker-arm", choices=("ordinary", "ndu"), help=argparse.SUPPRESS)
    modes.add_argument("--parallel-dispatch", action="store_true", help=argparse.SUPPRESS)
    args = p.parse_args()
    try:
        result = run(args) if args.worker_arm else (run_parallel_inner(args) if args.parallel_dispatch else run_parallel(args))
        print(a.encoded(result).decode())
    except BaseException as error:
        if args.output.is_dir():
            a.save_new(args.output / "failure.json", {"status": "FAIL", "type": type(error).__name__,
                "message": str(error), "model_requests": 0, "failed_attempt_retained": True})
        raise


if __name__ == "__main__":
    main()
