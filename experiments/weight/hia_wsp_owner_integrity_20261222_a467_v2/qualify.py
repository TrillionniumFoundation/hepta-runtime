# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Pinned HIA worker + cold parameter owner qualification on actual READ49 bytes."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import threading
import time

from wsp_parameter_owner import OwnerRejected, SnapshotOwner, wire
from word_patch import TARGET, pack

COMPILER = "329f2fa161091262ae6f24bff91256a66047e4f5"
ARM = "minimum_norm_qp49"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def save(path, value):
    raw = value if isinstance(value, bytes) else wire(value) + b"\n"
    with Path(path).open("xb") as f:
        f.write(raw)
    return pin(raw)


def quality_check(raw, config):
    evidence = config["evidence"]
    if pin(raw) != evidence["decision"]:
        raise OwnerRejected("E_WSP_QUALITY_EVIDENCE", "decision bytes differ from the frozen evidence request")
    root = Path(config["inputs"])
    documents = {}
    for name, expected in evidence["files"].items():
        body = (root / name).read_bytes()
        if pin(body) != expected:
            raise OwnerRejected("E_WSP_QUALITY_EVIDENCE", "frozen evaluation evidence changed: " + name)
        documents[name] = json.loads(body)
    prior = documents["prior_protocol.json"]["input_identity"]
    result = documents["evaluation_result.json"]
    protocol = documents["evaluation_protocol.json"]
    manifest = documents["evaluation_output_manifest.json"]
    for filename, original in (("evaluation_result.json", "RESULT.json"),
                               ("evaluation_aggregate.json", "AGGREGATES.json")):
        matches = [x for x in manifest if x["name"] == original]
        if len(matches) != 1 or {k: matches[0][k] for k in ("bytes", "sha256")} != evidence["files"][filename]:
            raise OwnerRejected("E_WSP_QUALITY_EVIDENCE", "evaluation output manifest does not bind " + original)
    candidate = prior["candidate"]
    sealed = protocol["all_parameters_sealed"][ARM]["parameters"]
    if {k: sealed[k] for k in ("bytes", "sha256")} != candidate:
        raise OwnerRejected("E_WSP_QUALITY_EVIDENCE", "evaluation protocol binds another candidate")
    if protocol["input_manifest"] != prior["input_manifest"]:
        raise OwnerRejected("E_WSP_QUALITY_EVIDENCE", "evaluation and original parent inputs differ")
    d = json.loads(raw)
    if d != {"schema": "hepta.wsp.read49-quality-request.v1",
             "candidate_sha256": candidate["sha256"], "parent_sha256": prior["parent"]["sha256"],
             "evidence": evidence["files"]}:
        raise OwnerRejected("E_WSP_QUALITY_BINDING", "quality request names another parameter object")
    quality = documents["evaluation_aggregate.json"]["all"]["arms"][ARM]
    complete = result.get("completed") is True and result.get("counts", {}).get("worlds") == 305
    reasons = []
    for law in ("independent", "learned"):
        if quality[law]["comparisons"]["e6"]["mean_root_gain_display"] <= 0:
            reasons.append(law + "_mean_utility_not_improved")
    if quality.get("production_NDU_qualified") is not True:
        reasons.append("production_NDU_unqualified")
    if quality.get("all_state_value_and_root_CVaR_nonregression_vs_e6_both_laws") is not True:
        reasons.append("state_value_or_root_CVaR_regression")
    return {"candidate_sha256": candidate["sha256"], "parent_sha256": prior["parent"]["sha256"],
            "evaluation_complete": complete, "accepted": complete and not reasons,
            "reasons": reasons, "new_model_evaluation": False, "independent_holdout": False}


class Worker:
    def __init__(self, root, output, inputs, identities):
        self.root, self.output, self.inputs = root, output, inputs
        self.state = output / "hia-state"
        self.identities = identities
        self.sequence = 0
        self.profile_sha256 = sha256(wire({"state_root": str(self.state),
            "artifact_roots": [str(inputs)], "installation": identities})).hexdigest()

    def call(self, tool, arguments):
        self.sequence += 1
        envelope = {"schema": "hia-agent-worker-request-v1", "tool": tool,
            "arguments": arguments, "profile_sha256": self.profile_sha256,
            "catalog_sha256": self.identities["catalog_sha256"]}
        envelope["request_sha256"] = sha256(wire(envelope)).hexdigest()
        prefix = self.output / ("worker-%04d" % self.sequence)
        save(prefix.with_suffix(".request.json"), envelope)
        command = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
            "--state-root", str(self.state), "--artifact-root", str(self.inputs), "--request-json-stdin"]
        for name in ("worker", "backend", "catalog"):
            command += ["--expected-" + name + "-sha256", self.identities[name + "_sha256"]]
        started = time.monotonic_ns()
        p = subprocess.run(command, cwd=self.root, input=wire(envelope), capture_output=True, timeout=90)
        save(prefix.with_suffix(".stdout.json"), p.stdout)
        save(prefix.with_suffix(".stderr.log"), p.stderr)
        save(prefix.with_suffix(".process.json"), {"returncode": p.returncode,
             "wall_ns": time.monotonic_ns()-started, "request_sha256": envelope["request_sha256"]})
        require(p.returncode == 0, "pinned worker failed: " + p.stderr.decode(errors="replace")[:2000])
        report = json.loads(p.stdout)
        require(report.get("schema") == "hia-agent-worker-report-v1" and report.get("complete") is True,
                "worker report is incomplete")
        for field in ("tool", "request_sha256", "profile_sha256", "catalog_sha256"):
            require(report.get(field) == envelope[field], "worker correlation mismatch: " + field)
        for field in ("worker_sha256", "backend_sha256", "catalog_sha256"):
            require(report.get(field) == self.identities[field], "worker installation changed: " + field)
        return report["response"]


def consumer_worker():
    request_raw = sys.stdin.buffer.read()
    request = json.loads(request_raw)
    config_raw = Path(request["config_path"]).read_bytes()
    require(pin(config_raw) == request["config_identity"], "consumer configuration changed")
    config = json.loads(config_raw)
    sys.path.insert(0, config["compiler_root"])
    from hepta.hia_agent_contract import installation_manifest
    from hepta.hia_agent_service import HIAAgentService
    from hepta.hia_agent_store import AgentRejected
    identities = installation_manifest()
    require(identities == config["installation"], "consumer compiler installation changed")
    for name, expected in config["controller_sources"].items():
        require(pin((Path(__file__).parent/name).read_bytes()) == expected, "controller source changed: " + name)
    service = HIAAgentService(config["state"], artifact_roots=(config["inputs"],))
    class Backend:
        attempts = 0
        reads = 0
        quality_checks = 0
        def read(self, artifact):
            self.reads += 1
            if request["action"] == "decide_without_evidence":
                raise RuntimeError("external evidence store intentionally unavailable")
            return service.store.get(artifact)[0]
        def invoke(self, lease, function, arguments):
            if request["action"] == "stage_alias":
                # Mutate the caller-owned dictionaries after owner admission.
                # The owner must already have frozen its complete request.
                request["arguments"]["expected"]["artifact"]["sha256"] = "0" * 64
                request["arguments"]["lease"]["generation"] = "999"
                request["arguments"]["edits"][-1][2] = 0x7ff8000000000001
            if request["action"] == "stage_crash_before_invoke":
                with Path(config["fault_marker"]).open("xb") as f:
                    f.write(b"owner intent durable; native invocation not entered\n")
                    f.flush()
                    os.fsync(f.fileno())
                os._exit(73)
            self.attempts += 1
            try:
                return service.invoke_lease(lease, function, arguments)
            except AgentRejected as exc:
                raise OwnerRejected(exc.code, str(exc)) from exc
    backend = Backend()
    def validate_quality(raw):
        backend.quality_checks += 1
        if request["action"] == "decide_without_evidence":
            raise RuntimeError("external quality callback intentionally unavailable")
        return quality_check(raw, config)
    owner = SnapshotOwner(config["owner_database"], backend, quality_validator=validate_quality)
    try:
        action, args = request["action"], request["arguments"]
        if action in ("initialize", "stage", "decide", "inspect"):
            result = getattr(owner, action)(**args)
        elif action in ("stage_alias", "stage_crash_before_invoke"):
            result = owner.stage(**args)
        elif action == "decide_without_evidence":
            result = owner.decide(**args)
        elif action == "acquire":
            result = service.acquire_slot(**args)
        elif action == "release":
            result = service.release_slot(**args)
        elif action == "invoke":
            result = backend.invoke(**args)
        else:
            raise OwnerRejected("E_WSP_ACTION", "unknown consumer action")
        status = "completed"
    except (OwnerRejected, AgentRejected) as exc:
        status, result = "rejected", {"code": exc.code, "message": str(exc)}
    finally:
        owner.close()
        service.close()
    require(installation_manifest() == identities, "consumer installation changed during operation")
    print(wire({"request_sha256": sha256(request_raw).hexdigest(), "status": status,
        "result": result, "installation": identities,
        "invoke_api_attempts": backend.attempts, "artifact_reads": backend.reads,
        "quality_callback_calls": backend.quality_checks}).decode())


class ColdConsumer:
    def __init__(self, output, config_path):
        self.output, self.config_path = output, config_path
        self.config_identity = pin(config_path.read_bytes())
        self.sequence = 0
        self.lock = threading.Lock()

    def call(self, action, *, expected_exit=0, **arguments):
        with self.lock:
            self.sequence += 1
            prefix = self.output / ("consumer-%04d" % self.sequence)
        request = {"config_path": str(self.config_path), "config_identity": self.config_identity,
                   "action": action, "arguments": arguments}
        raw = wire(request)
        save(prefix.with_suffix(".request.json"), raw)
        command = [sys.executable, "-B", "-E", "-s", str(Path(__file__).resolve()), "--consumer-worker"]
        started = time.monotonic_ns()
        p = subprocess.run(command, input=raw, capture_output=True, timeout=90)
        save(prefix.with_suffix(".stdout.json"), p.stdout)
        save(prefix.with_suffix(".stderr.log"), p.stderr)
        save(prefix.with_suffix(".process.json"), {"returncode": p.returncode,
            "wall_ns": time.monotonic_ns()-started, "request_sha256": sha256(raw).hexdigest()})
        require(p.returncode == expected_exit, "cold consumer failed: " + p.stderr.decode(errors="replace")[:3000])
        if expected_exit != 0:
            require(not p.stdout, "faulted consumer unexpectedly returned a completed response")
            return {"expected_exit": expected_exit, "response_complete": False}
        response = json.loads(p.stdout)
        require(response["request_sha256"] == sha256(raw).hexdigest(), "cold consumer response changed request")
        return response


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root, inputs, output = args.compiler.resolve(), args.inputs.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    started = time.monotonic_ns()
    sys.path.insert(0, str(root))
    from hepta.hia_agent_contract import installation_manifest
    from tools.hia_agent_native_qualification import Session, ToolClient
    actual_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    require(actual_commit == COMPILER, "compiler commit changed")
    identities = installation_manifest()
    prior_raw = (inputs/"prior_protocol.json").read_bytes()
    prior = json.loads(prior_raw)["input_identity"]
    parent, child = ((inputs/n).read_bytes() for n in ("parent.f64le", "candidate.f64le"))
    require(pin(parent) == prior["parent"] and pin(child) == prior["candidate"], "actual parameter identities changed")
    evidence_files = {"prior_protocol.json": pin(prior_raw)}
    for name, field in (("evaluation_protocol.json", "evaluation_protocol"),
                        ("evaluation_result.json", "evaluation_result"),
                        ("evaluation_aggregate.json", "evaluation_aggregate"),
                        ("evaluation_output_manifest.json", "evaluation_output_manifest")):
        evidence_files[name] = pin((inputs/name).read_bytes())
        require(evidence_files[name] == prior[field], "original evaluation identity changed: " + name)
    decision = {"schema": "hepta.wsp.read49-quality-request.v1",
                "candidate_sha256": pin(child)["sha256"], "parent_sha256": pin(parent)["sha256"],
                "evidence": evidence_files}
    decision_pin = save(inputs/"decision.json", decision)
    w0, w1 = struct.unpack("<196Q", parent), struct.unpack("<196Q", child)
    edits = [[i, a, b] for i, (a, b) in enumerate(zip(w0, w1)) if a != b]
    require([x[0] for x in edits] == list(range(49, 98)), "edit escaped frozen READ49")
    inverse = [[i, b, a] for i, a, b in edits]
    bad = deepcopy(edits);bad[-1][2] = 0x7ff8000000000001
    changed = list(w0);changed[-1] ^= 1
    cases = [("forward", pack(w0, w0, edits), 0), ("inverse", pack(w1, w1, inverse), 0),
             ("late_nonfinite", pack(w0, w0, bad), 7),
             ("stale_untouched_coordinate", pack(changed, w0, edits), 4)]
    own = Path(__file__).parent
    sources = {n: pin((own/n).read_bytes()) for n in ("qualify.py", "wsp_parameter_owner.py", "word_patch.py", "word_patch.hepta")}
    save(output/"PROTOCOL.json", {"schema": "hepta.wsp.owner-integration.v2", "compiler_commit": COMPILER,
         "installation": identities, "sources": sources, "parameter_parent": pin(parent),
         "parameter_candidate": pin(child), "workload_cases": [{"name": n, "input": pin(v), "status": s} for n,v,s in cases],
         "input_quality_known_before_qualification": True, "new_model_forward_calls": 0,
         "new_backpropagation_steps": 0, "production_deployment": False,
         "planned_checks": ["real_v9_worker_buffer_evaluation", "cold_owner_reopen", "concurrent_CAS",
           "idempotent_replay", "request_conflict", "wrong_parameter_identity", "wrong_quality_identity",
           "code_generation_rollback_with_pinned_consumer", "exact_196_word_inverse", "released_lease",
           "caller_alias_freezing", "crash_after_durable_intent_before_native",
           "canonical_typed_head", "completed_decision_without_external_evidence"]})
    worker = Worker(root, output, inputs, identities)
    session = Session(ToolClient(worker.call), prefix="wsp-owner-integrity-v2-a467-20261222")
    workload = {"schema": "hepta.hia.agent.workload.v2", "foreign_buffer_exports": [
        {"function": TARGET, "max_buffer_bytes": 155712}], "cases": [
        {"function": TARGET, "arguments": [{"bytes_hex": raw.hex()}, {"byte_length": len(parent), "fill_byte": 165}],
         "expected": {"status": "returned", "values": [code]}} for _, raw, code in cases],
        "warmup_iterations": 0, "repetitions": 1}
    session.freeze(workload)
    source = (own/"word_patch.hepta").read_text()
    base = session.import_program(source, format="hia-asm.v1")
    candidate = session.import_program(source, format="hia-asm.v1")
    admitted = session.verify(candidate)
    base_build = session.emit(base)
    built = session.emit(candidate, receipts=[admitted["verification_receipt"]])
    encoded = session.encoding(candidate, built)
    require(encoded["checks"][0]["status"] == "proved", "encoding check failed")
    receipts = [admitted["verification_receipt"], encoded["verification_receipt"]]
    evaluated = session.evaluate(base_build, built, receipts=receipts)
    require(evaluated["outcome"] == "unchanged" and evaluated["planned_workload_complete"], "native buffer evaluation failed")
    slot = "wsp-owner-integrity-v2/20261222-a467/word-patch"
    adopted = session.client.result("hia_adopt", session.arguments(target_slot=slot,
        expected_current={"generation": "0", "epoch": "0"}, candidate_artifact=built["native_artifact"],
        evaluation_receipt=evaluated["evaluation_receipt"], verification_receipts=receipts))
    def capture(name):
        path = inputs/name
        return session.client.result("hia_artifact", session.arguments(context=False,
            artifact_profile=session.profiles["artifact"], source={"kind": "path", "path": str(path),
                "expected_sha256": sha256(path.read_bytes()).hexdigest(), "max_bytes": 1048576}))["artifact"]
    parent_ref, decision_ref = capture("parent.f64le"), capture("decision.json")
    config = {"compiler_root": str(root), "inputs": str(inputs), "state": str(worker.state),
        "owner_database": str(output/"parameter-owner.sqlite3"), "installation": identities,
        "controller_sources": {k:v for k,v in sources.items() if k.endswith(".py")},
        "evidence": {"files": evidence_files, "decision": decision_pin}}
    quality = quality_check((inputs/"decision.json").read_bytes(), config)
    require(quality["accepted"] is False and quality["evaluation_complete"], "fixed candidate rejection changed")
    config_path = output/"OWNER_CONFIG.private.json"
    save(config_path, config)
    cold = ColdConsumer(output, config_path)
    initial = cold.call("initialize", artifact=parent_ref)
    require(initial["status"] == "completed", "owner initialization failed")
    head0 = initial["result"]
    lease = cold.call("acquire", target_slot=slot)["result"]
    require(lease["generation"] == "1", "consumer did not pin adopted code generation")
    arguments = {"expected": head0, "lease": lease, "edits": edits, "candidate_sha256": pin(child)["sha256"]}
    typed_heads = []
    for suffix, typed in (("boolean", False), ("float", 0.0)):
        typed_result = cold.call("stage", key="typed-"+suffix,
            **{**arguments, "expected": {**head0, "generation": typed}})
        require(typed_result["status"] == "rejected"
            and typed_result["result"]["code"] == "E_WSP_STALE"
            and typed_result["invoke_api_attempts"] == 0
            and typed_result["artifact_reads"] == 0, "wire-distinct head admitted")
        typed_heads.append({"type": suffix, "code": typed_result["result"]["code"],
                            "native_attempts": typed_result["invoke_api_attempts"]})
    # Two independent cold processes race the same observed complete parent.
    with ThreadPoolExecutor(max_workers=2) as pool:
        raced = list(pool.map(lambda key: (key, cold.call("stage", key=key, **arguments)), ["stage-a", "stage-b"]))
    winners = [(key,r) for key,r in raced if r["status"] == "completed" and r["result"].get("status") == "staged"]
    require(len(winners) == 1, "concurrent publishers did not produce exactly one candidate")
    losers = [r for key,r in raced if key != winners[0][0]]
    require(losers[0]["status"] == "rejected" and losers[0]["result"]["code"] in {"E_WSP_STALE", "E_WSP_BUSY"}, "concurrent loser was not fenced")
    require(losers[0]["invoke_api_attempts"] == 0, "loser executed native code")
    stage_key, staged_response = winners[0]
    staged, head1 = staged_response["result"], staged_response["result"]["head"]
    require(head1["artifact"]["sha256"] == pin(child)["sha256"], "native owner did not stage actual evaluated candidate")
    replay = cold.call("stage", key=stage_key, **arguments)
    require(replay["result"] == staged and replay["invoke_api_attempts"] == 0, "completed request replay re-executed native code")
    changed_args = {**arguments, "candidate_sha256": "0" * 64}
    conflict = cold.call("stage", key=stage_key, **changed_args)
    require(conflict["status"] == "rejected" and conflict["result"]["code"] == "E_WSP_REQUEST_CONFLICT", "request conflict not rejected")
    wrong_quality = {**decision_ref, "sha256": "0"*64}
    wrong = cold.call("decide", key="wrong-quality", expected=head1, decision_artifact=wrong_quality)
    require(wrong["status"] == "rejected" and wrong["result"]["code"] == "E_HIA_ARTIFACT_IDENTITY", "wrong quality artifact accepted")
    rolled_code = session.client.result("hia_rollback", session.arguments(target_slot=slot,
        expected_current=adopted["current"], retained_generation="0", reason="qualify pinned consumer across future code rollback"))
    require(rolled_code["current"] == {"generation": "0", "epoch": "2"}, "code generation rollback failed")
    pending = cold.call("inspect")["result"]
    require(pending == head1, "code rollback unexpectedly rewrote the parameter object")
    decision_result = cold.call("decide", key="reject-read49", expected=head1, decision_artifact=decision_ref)
    require(decision_result["status"] == "completed", "same-object quality rollback failed")
    restored = decision_result["result"]
    require(restored["status"] == "quality_rejected_rolled_back" and restored["complete_parent_restored"], "inverse rollback incomplete")
    head2 = restored["head"]
    require(head2["artifact"]["sha256"] == pin(parent)["sha256"] and head2["generation"] == 2, "complete parent not restored in new parameter generation")
    require(restored["invocation"]["generation"] == "1", "inverse did not retain original code lease")
    require(session.read(head2["artifact"]) == parent, "restored bytes differ from original whole head")
    decision_replay = cold.call("decide_without_evidence", key="reject-read49",
                               expected=head1, decision_artifact=decision_ref)
    require(decision_replay["status"] == "completed" and decision_replay["result"] == restored,
            "completed decision changed during evidence outage")
    require(decision_replay["invoke_api_attempts"] == 0
            and decision_replay["artifact_reads"] == 0
            and decision_replay["quality_callback_calls"] == 0,
            "completed decision reentered external work")
    stale = cold.call("stage", key="stale-parent", **arguments)
    require(stale["status"] == "rejected" and stale["result"]["code"] == "E_WSP_STALE", "old parent generation accepted")
    forged_head = deepcopy(head2);forged_head["artifact"]["sha256"] = "0"*64
    wrong_parent = cold.call("stage", key="wrong-parent", **{**arguments, "expected": forged_head})
    require(wrong_parent["status"] == "rejected" and wrong_parent["result"]["code"] == "E_WSP_STALE", "wrong full parameter identity accepted")
    current_lease = cold.call("acquire", target_slot=slot)["result"]
    require(current_lease["generation"] == "0", "future code acquisition did not observe rollback")
    # Separate namespaces preserve the completed actual transaction while
    # qualifying library aliases and conservative unknown-outcome handling.
    alias_config = {**config, "owner_database": str(output/"alias-owner.sqlite3")}
    alias_path = output/"ALIAS_CONFIG.private.json"
    save(alias_path, alias_config)
    alias = ColdConsumer(output/"alias-processes", alias_path)
    alias.output.mkdir()
    alias0 = alias.call("initialize", artifact=parent_ref)["result"]
    alias_stage = alias.call("stage_alias", key="alias-stage", expected=alias0, lease=current_lease,
                             edits=edits, candidate_sha256=pin(child)["sha256"])
    require(alias_stage["status"] == "completed" and alias_stage["result"]["status"] == "staged", "caller alias mutation changed admitted native request")
    require(alias_stage["result"]["head"]["artifact"]["sha256"] == pin(child)["sha256"], "alias mutation escaped snapshot freezing")
    alias_rollback = alias.call("decide", key="alias-reject", expected=alias_stage["result"]["head"], decision_artifact=decision_ref)
    require(alias_rollback["result"]["complete_parent_restored"], "alias-qualified invocation did not restore its parent")
    fault_config = {**config, "owner_database": str(output/"fault-owner.sqlite3"),
                    "fault_marker": str(output/"FAULT_POINT.private.txt")}
    fault_path = output/"FAULT_CONFIG.private.json"
    save(fault_path, fault_config)
    fault = ColdConsumer(output/"fault-processes", fault_path)
    fault.output.mkdir()
    fault0 = fault.call("initialize", artifact=parent_ref)["result"]
    fault_args = {"key": "crash-intent", "expected": fault0, "lease": current_lease,
                  "edits": edits, "candidate_sha256": pin(child)["sha256"]}
    fault.call("stage_crash_before_invoke", expected_exit=73, **fault_args)
    fault_head = fault.call("inspect")["result"]
    require(fault_head == {**fault0, "reservation": "crash-intent"}, "crash lost original parameter or durable reservation")
    unknown = fault.call("stage", **fault_args)
    require(unknown["status"] == "rejected" and unknown["result"]["code"] == "E_WSP_UNKNOWN" and unknown["invoke_api_attempts"] == 0,
            "unknown intent was replayed")
    busy = fault.call("stage", **{**fault_args, "key": "new-key-after-crash", "expected": fault_head})
    require(busy["status"] == "rejected" and busy["result"]["code"] == "E_WSP_BUSY" and busy["invoke_api_attempts"] == 0,
            "new request bypassed unresolved reservation")
    cold.call("release", lease=current_lease)
    cold.call("release", lease=lease)
    released = cold.call("invoke", lease=lease, function=TARGET,
                         arguments=[{"bytes_hex": cases[0][1].hex()}, {"byte_length": len(parent), "fill_byte":165}])
    require(released["status"] == "rejected" and released["result"]["code"] == "E_HIA_LEASE", "released consumer still executed")
    final = cold.call("inspect")["result"]
    require(final == head2 and final["reservation"] is None and final["state"] == "ready", "owner final state not clean")
    result = {"schema": "hepta.wsp.owner-integration-result.v2", "completed": True,
        "compiler_commit": COMPILER, "installation": identities, "sources": sources,
        "pinned_worker_processes": worker.sequence, "cold_consumer_processes": cold.sequence + alias.sequence + fault.sequence,
        "native_workload_cases": len(cases), "concurrent_publishers": 2, "concurrent_winners": 1,
        "parameter_words": 196, "modified_words": 49, "preserved_words": 147,
        "parameter_generations": [0,1,2], "code_generation_at_stage_and_inverse": "1",
        "future_code_generation_after_rollback": "0", "complete_parent_restored": True,
        "replay_native_attempts": replay["invoke_api_attempts"], "loser_native_attempts": losers[0]["invoke_api_attempts"],
        "typed_head_rejections": typed_heads,
        "completed_decision_replay": {k: decision_replay[k] for k in
            ("invoke_api_attempts", "artifact_reads", "quality_callback_calls")},
        "negative_checks": {"request_conflict": conflict["result"]["code"],
            "wrong_quality": wrong["result"]["code"], "stale_parent": stale["result"]["code"],
            "wrong_parent": wrong_parent["result"]["code"], "released_lease": released["result"]["code"],
            "unknown_original_request": unknown["result"]["code"], "unknown_new_request": busy["result"]["code"]},
        "caller_alias_after_admission_preserved": True, "fault_exit": 73,
        "unknown_parameter_identity_unchanged": True, "unknown_reservation_retained": True,
        "quality": quality, "new_model_forward_calls": 0, "new_backpropagation_steps": 0,
        "production_deployment": False, "self_hosted_controller": False,
        "live_default_backend_replaced": False, "wall_seconds": (time.monotonic_ns()-started)/1e9}
    save(output/"TRANSACTION.private.json", {"initial": head0, "race": raced, "stage": staged,
         "code_rollback": rolled_code, "parameter_rollback": restored, "final": final})
    save(output/"RESULT.json", result)
    print(wire(result).decode())


if __name__ == "__main__":
    if sys.argv[1:] == ["--consumer-worker"]:
        consumer_worker()
    else:
        main()
