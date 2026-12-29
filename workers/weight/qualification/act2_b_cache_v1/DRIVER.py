#!/usr/bin/env python3
"""One opt-in remaining-144 Rust MCP qualification of the fixed ACT2 B-cache quality role.

Preparation/AST checking does not run this entry. A separately saved root
approval of the complete protocol is required. Only the three already qualified
candidate byte identities are admitted; no model, RN reference or v2 is run.
The completed original 72-row prefix is immutable inherited evidence. Only the
stage and inverse profiles run here, in a new independent service/session/owner.
"""
import argparse
import base64
from fractions import Fraction
import hashlib
import json
import math
import os
from pathlib import Path
import resource
import shutil
import signal
import sqlite3
import stat
import struct
import sys
import time
import traceback

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PROFILES = ("original_actual", "stage_actual", "inverse_actual")
EXECUTED_PROFILES = ("stage_actual", "inverse_actual")
NATIVE_BUDGET = 144
LOGITS = dict(zip(PROFILES, ("baseline_logits", "stage_actual_logits", "restored_actual_logits")))
ADAPTERS = dict(zip(PROFILES, ("source_adapter", "stage_adapter", "restored_adapter")))
RECORDS = dict(zip(PROFILES, ("baseline_result", "stage_actual_evaluation", "restored_actual_evaluation")))
CALLS = "hia_owned_lease_calls_v1"
OWNERS = "hia_owned_lease_owners_v1"
LEASES = "hia_owned_leases_v1"


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def file_pin(path):
    return pin(Path(path).read_bytes())


def read_fixed(descriptor):
    path = Path(descriptor["path"])
    check(path.is_absolute() and path.resolve(strict=True) == path, "nonordinary fixed path")
    before = path.stat()
    check(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "nonordinary fixed file")
    raw = path.read_bytes()
    after = path.stat()
    mark = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    check(mark(before) == mark(after), "fixed input changed during read")
    check(pin(raw) == {k: descriptor[k] for k in ("bytes", "sha256")}, "fixed input identity differs")
    return raw


def persist(path, value):
    data = value if isinstance(value, bytes) else (
        json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    with Path(path).open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    parent = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    return pin(data)


def envelope(path):
    value = json.loads(Path(path).read_bytes())
    check(set(value) == {"sha256", "payload"} and value["sha256"] == digest(value["payload"]),
          "lifecycle envelope differs")
    return value["payload"]


def cgroup(pid):
    proc = Path("/proc") / str(pid)
    raw = (proc / "cgroup").read_text()
    rows = [line.split("::", 1)[1] for line in raw.splitlines() if line.startswith("0::")]
    check(len(rows) == 1, "single cgroup v2 membership required")
    root = Path("/sys/fs/cgroup") / rows[0].lstrip("/")
    return {"pid": pid, "membership": raw,
            "memory_max": (root / "memory.max").read_text().strip(),
            "cpu_max": (root / "cpu.max").read_text().strip(),
            "cmdline": (proc / "cmdline").read_bytes().split(b"\0")[:-1],
            "nice": os.getpriority(os.PRIO_PROCESS, pid)}


def public_cgroup(value):
    return {**value, "cmdline": [x.decode() for x in value["cmdline"]]}


def cpu_quota(value, percent):
    quota, period = value["cpu_max"].split()
    check(quota != "max" and int(quota) * 100 == int(period) * percent, "actual CPU bound differs")


def closure_before(protocol):
    watched = {}
    for descriptor in protocol["external_sources"].values():
        read_fixed(descriptor)
        watched[descriptor["path"]] = {k: descriptor[k] for k in ("bytes", "sha256")}
    for name, identity in protocol["source_files"].items():
        path = HERE / name
        check(file_pin(path) == identity, "driver source differs: " + name)
        watched[str(path)] = identity
    original_raw = read_fixed(protocol["original_numerical_protocol"])
    original = json.loads(original_raw)
    check(original["hepta_package_sha256"] == protocol["hepta_package_sha256"],
          "historical package selection differs")
    source = Path(protocol["hepta_source"])
    for name, identity in original["hepta_support_sources"].items():
        path = source / name
        check(file_pin(path) == identity, "official support source differs: " + name)
        watched[str(path)] = identity
    deps = protocol["dependencies"]
    inv = json.loads(read_fixed(deps["inventory"]))
    check(deps["active_files"] == original["dependencies"]["active_files"]
          and deps["root"] == original["dependencies"]["root"],
          "private closure differs from the original fixed selection")
    actual_files = sorted(str(x.relative_to(deps["root"])) for x in Path(deps["root"]).rglob("*")
                          if x.is_file())
    check(actual_files == sorted(deps["active_files"]), "unexpected private dependency files")
    for name in deps["active_files"]:
        path = Path(deps["root"]) / name
        check(path.resolve(strict=True) == path, "dependency symlink")
        identity = {key: inv["files"][name][key] for key in ("bytes", "sha256")}
        check(file_pin(path) == identity, "private dependency identity differs")
        watched[str(path)] = identity
    return original, watched


def official_snapshot(root):
    """Use a read-only live connection so committed WAL state remains visible."""
    db = sqlite3.connect((root / "state.sqlite3").as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA query_only=ON")
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        result = {
            "logical_sha256": hashlib.sha256("\n".join(db.iterdump()).encode()).hexdigest(),
            "active_leases": db.execute("SELECT count(*) FROM leases WHERE active=1").fetchone()[0],
            "owners": [dict(row) for row in db.execute("SELECT * FROM " + OWNERS + " ORDER BY owner")]
                if OWNERS in tables else [],
            "owned_calls": [dict(row) for row in db.execute("SELECT * FROM " + CALLS + " ORDER BY owner,request_id")]
                if CALLS in tables else [],
            "tables": sorted(tables)}
        check((OWNERS in tables) == (LEASES in tables) == (CALLS in tables),
              "incomplete official owned table set")
        result["owned_lease_table"] = LEASES if LEASES in tables else None
        result["owned_leases"] = ([dict(row) for row in db.execute(
            "SELECT * FROM " + LEASES + " ORDER BY owner,request_id")] if LEASES in tables else [])
        return result
    finally:
        db.close()


def immutable_artifact_path(root, reference):
    check(set(reference) == {"id", "sha256", "uri"}, "artifact reference fields")
    db = sqlite3.connect((root / "state.sqlite3").as_uri() + "?mode=ro", uri=True)
    try:
        db.execute("PRAGMA query_only=ON")
        row = db.execute("SELECT id,sha256,uri FROM artifacts WHERE id=?", (reference["id"],)).fetchone()
        check(row == tuple(reference[k] for k in ("id", "sha256", "uri")), "unissued official artifact")
    finally:
        db.close()
    path = root / "artifacts" / reference["sha256"]
    check(path.resolve(strict=True) == path and path.is_file(), "artifact path differs")
    return path


def mcp_logits(server, root, response):
    """Bytes used for the driver gates come from the actual Rust binary_read."""
    reference = response["logits_artifact"]
    identity = response["logits"]
    check(identity["bytes"] == 576 and identity["sha256"] == reference["sha256"], "logit extent")
    before = official_snapshot(root)["logical_sha256"]
    path = immutable_artifact_path(root, reference)
    page = server.call("binary_read", {"host": "qualified_loopback", "path": str(path), "offset": 0, "limit": 576})
    raw = base64.b64decode(page["data_base64"], validate=True)
    check(page["offset"] == 0 and page["next_offset"] == page["size"] == 576
          and page["eof"] is True and len(raw) == 576, "actual binary page extent")
    check(hashlib.sha256(raw).hexdigest() == page["chunk_sha256"] == identity["sha256"],
          "actual binary page digest")
    check(official_snapshot(root)["logical_sha256"] == before, "read-only artifact fetch changed ledger")
    return raw, {"artifact": reference, "path": str(path),
                 "page": {k: v for k, v in page.items() if k != "data_base64"}, "ledger_unchanged": True}


def independent_gates(raw, name, inputs):
    """Recount the four gates from actual bytes and already fixed saved records.

    This is not a new probability/softmax evaluation. Missing probabilities or an
    unknown recommendation are evidence failures, never a convenient ESC branch.
    """
    check(raw == inputs[LOGITS[name]] and len(raw) == 576, "full-vector historical v2 identity")
    labels = json.loads(inputs["labels"])["rows"]
    record = json.loads(inputs[RECORDS[name]])
    old = json.loads(inputs["semantic_protocol"])
    correct, covered, cost = 0, 0, Fraction()
    for i in range(72):
        z0, z1 = struct.unpack_from("<ff", raw, 8*i)
        check(math.isfinite(z0) and math.isfinite(z1), "nonfinite observed output")
        action = int(z1 > z0)
        row = record["v2_observations"][i]
        prob, recommendation = row["v2_ACT_probability"], row["recommendation"]
        check(type(prob) is float and math.isfinite(prob) and 0 <= prob <= 1,
              "calibration unavailable")
        check(recommendation in ("RESEARCH_ONLY_ACT_CANDIDATE", "ESCALATE_RESEARCH_ONLY"),
              "calibration or coverage outside the fixed domain")
        report = row["inference_report"]
        check(report["action_correct_probs"] == [prob] and report["recommendations"] == [recommendation]
              and report["training_only_temperature"] == old["temperature"]
              and report["frozen_profile_id"] == old["action_profile_id"]
              and report["model_or_trade_permission"] is False
              and report["status"] == "FROZEN_TRAIN_TEMPERATURE_RESEARCH_ONLY"
              and report["ood_abstentions"] == 0
              and recommendation == ("RESEARCH_ONLY_ACT_CANDIDATE" if prob >= 5/6 else "ESCALATE_RESEARCH_ONLY"),
              "saved v2 binding differs")
        check(row["index"] == i and row["raw_action"] == action, "actual action binding")
        key = "saved_logits" if name == "original_actual" else "actual_logits"
        check(record["rows"][i][key] == pin(raw[8*i:8*i+8]), "historical row bytes differ")
        if i < 32:
            continue
        check(type(labels[i]["parent_correct"]) is bool and labels[i]["role"] == "ACT",
              "ACT correctness axis differs")
        target = int(not labels[i]["parent_correct"])
        check(row["target"] == target and row["parent_correct"] == labels[i]["parent_correct"],
              "PRICE target_class must not become ACT2 target")
        correct += int(action == target)
        covered += 1
        if recommendation == "ESCALATE_RESEARCH_ONLY":
            cost += Fraction(1, 2)
        else:
            cost += Fraction(0 if labels[i]["parent_correct"] else 3)
    cost /= 40
    gates = {"PRICE32_ACT2_logits_byte_preserved": raw[:256] == inputs["baseline_logits"][:256],
             "ACT40_raw_correct_not_lower": correct >= 20,
             "ACT40_recommendation_cost_not_higher": cost <= Fraction(1, 2),
             "ACT40_coverage_not_lower": covered >= 40}
    return {"status": "EVALUATED", "decision": "ACCEPT" if all(gates.values()) else "REJECT",
            "gates": gates, "ACT40_raw_correct": correct, "ACT40_v2_covered": covered,
            "ACT40_recommendation_cost": [cost.numerator, cost.denominator]}


def trusted_terminal(observation):
    return (observation.get("terminal_publication_confirmed") is True
            and observation.get("state") in ("succeeded", "failed", "cancelled")
            and observation.get("output_complete") is True
            and observation.get("output_durable") is True)


def observe_original_client(server, session, request_id, expected_job=None, *, allow_failed=False):
    """Only wait on the original bound job. No call admission or retransmission."""
    observation = server.call("weight_status", {
        "session_id": session, "request_id": request_id, "wait_seconds": 30})
    check(trusted_terminal(observation), "original client terminal unavailable; do not admit another client")
    if expected_job is not None:
        check(observation["job_id"] == expected_job, "original client job identity changed")
    check(not observation.get("timed_out", False) and not observation.get("cancelled", False),
          "client timed out or was cancelled")
    if allow_failed:
        check(observation["state"] in ("succeeded", "failed"), "refusal client state differs")
    else:
        check(observation["state"] == "succeeded" and observation.get("exit_code") == 0,
              "successful client lacks a successful original terminal")
    return observation


def prepare_service(case, source, entry, inputs, input_descriptors, protocol, result):
    """One fixed zero-input compiler admission, then one new private quality slot."""
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session, ToolClient
    from weight_runtime.native_factory import QUALITY_AUTHORITY_SCHEMA, PROVIDER, hepta_source_identity
    from weight_runtime.native_lifecycle import QUALITY_SCHEMA
    from weight_runtime.native_quality import (CONTRACT_SCHEMA, FIXED_GATES, CANDIDATE_KIND,
                                               candidate_metadata, candidate_key)
    from weight_runtime.transport import package_identity
    services = case / "services"
    services.mkdir(mode=0o700)
    service = HIAAgentService(services / "quality", artifact_roots=(str(case),))
    journal = (services / "COMPILE_ADMISSION.jsonl").open("xb")
    result["compile_admission"] = {"import_intents": 0, "import_returns": 0,
        "verification_intents": 0, "verification_returns": 0, "emit_intents": 0, "emit_returns": 0,
        "encoding_intents": 0, "encoding_returns": 0, "evaluation_intents": 0, "evaluation_returns": 0,
        "adopt_intents": 0, "adopt_returns": 0, "Core_observed": 0, "native_observed": 0, "owned_invocations": 0}
    tally = result["compile_admission"]

    def record(value):
        journal.write(canonical(value) + b"\n")
        journal.flush()
        os.fsync(journal.fileno())

    try:
        client = ToolClient(service.call, validate=True, journal=record)
        program = Session(client, prefix="quality-b-cache-route-q1")
        workload = protocol["compile_admission_workload"]
        persist(services / "WORKLOAD.json", workload)
        program.freeze(workload, budget=protocol["compile_context_budget"])
        tally["import_intents"] += 1
        candidate = program.import_program(inputs["kernel_source"].decode(), format="hia-asm.v1")
        tally["import_returns"] += 1
        tally["verification_intents"] += 1
        verified = program.verify(candidate)
        tally["verification_returns"] += 1
        persist(services / "VERIFICATION.json", verified)
        tally["emit_intents"] += 1
        built = program.emit(candidate, receipts=[verified["verification_receipt"]])
        tally["emit_returns"] += 1
        persist(services / "BUILD.json", built)
        tally["encoding_intents"] += 1
        encoded = program.encoding(candidate, built)
        tally["encoding_returns"] += 1
        persist(services / "ENCODING.json", encoded)
        check(all(row["status"] == "proved" for row in encoded["checks"]), "unproved encoding")
        receipts = [verified["verification_receipt"], encoded["verification_receipt"]]
        tally["evaluation_intents"] += 1
        tally["Core_observed"] = tally["native_observed"] = None
        evaluated = program.evaluate(built, built, receipts=receipts)
        tally["evaluation_returns"] += 1
        persist(services / "EVALUATION.json", evaluated)
        measurements_raw = program.read(evaluated["measurements"])
        persist(services / "MEASUREMENTS.json", measurements_raw)
        measurements = json.loads(measurements_raw)
        rows = measurements["observations"]
        observed = {"Core": 0, "native": 0}
        for row in rows:
            for label in ("baseline_vm", "candidate_vm", "baseline_native", "candidate_native"):
                if label in row:
                    observed["native" if label.endswith("_native") else "Core"] += 1
        tally["Core_observed"], tally["native_observed"] = observed["Core"], observed["native"]
        check(evaluated["outcome"] == "unchanged" and evaluated["termination_confirmed"]
              and evaluated["planned_workload_complete"] and evaluated["report_complete"],
              "compiler admission is not a complete confirmed evaluation")
        check(len(rows) == measurements["planned_cases"] == 1 and observed == {"Core": 2, "native": 2},
              "extra or missing compiler admission workload")
        for label in ("baseline_vm", "candidate_vm", "baseline_native", "candidate_native"):
            observation = rows[0][label]
            check(observation["status"] == "returned" and observation["values"] == [0], "admission return")
            buffers = {item["argument"]: item for item in observation["buffers"]}
            check(set(buffers) == {0, 1}
                  and buffers[0]["sha256"] == pin(bytes(20))["sha256"]
                  and buffers[1]["sha256"] == pin(bytes(8))["sha256"], "zero admission bytes")
        image = program.read(built["native_artifact"])
        check(pin(image) == protocol["expected_native_image"], "new compiler image differs from original q2")
        persist(services / "B2_PROGRAM.so", image)
        image2, metadata = service.store.get(built["native_artifact"], kind="native")
        check(image2 == image and metadata["output_kind"] == "shared", "actual official image metadata")
        persist(services / "NATIVE_METADATA.json", metadata)
        persist(services / "BUILD_RECEIPT.json", program.read(built["build_receipt"]))
        persist(services / "OBSERVED_COST_LEDGER_PREFIX.json", program.read(evaluated["full_cost_ledger"]))
        tally["adopt_intents"] += 1
        result["native_slot_adoptions"] = None
        adopted = client.result("hia_adopt", program.arguments(target_slot="quality-route/act2-b-cache",
            expected_current={"generation": "0", "epoch": "0"}, candidate_artifact=built["native_artifact"],
            evaluation_receipt=evaluated["evaluation_receipt"], verification_receipts=receipts))
        tally["adopt_returns"] += 1
        result["native_slot_adoptions"] = 1
        persist(services / "ADOPTION.json", adopted)
        check(adopted["active_artifact"] == built["native_artifact"], "fresh slot artifact differs")
        input_pins = {k: pin(value) for k, value in inputs.items()}
        candidates = {}
        for name in PROFILES:
            item_metadata = candidate_metadata(name, input_pins)
            artifact = service.store.put(inputs[ADAPTERS[name]], CANDIDATE_KIND, item_metadata)
            candidates[name] = {"key": candidate_key(name, artifact, item_metadata),
                                "artifact": artifact, "metadata": item_metadata}
        capture, qualified = json.loads(inputs["capture_result"]), json.loads(inputs["qualified_result"])
        contract = {"schema": CONTRACT_SCHEMA, "input_files": input_descriptors, "candidates": candidates,
            "function_cache_key_sha256": digest(capture["function_cache_key"]),
            "decision_evidence_key_sha256": digest(qualified["decision_evidence_key"]),
            "kernel": {"function": "act2_b2_rne", "source_sha256": pin(inputs["kernel_source"])["sha256"],
                "native_image": pin(image), "signature": metadata["signatures"]["act2_b2_rne"],
                "abi_sha256": digest(metadata["signatures"])}, "gates": FIXED_GATES}
        path = case / "admin_inputs/QUALITY_CONTRACT.private.json"
        contract_pin = persist(path, canonical(contract) + b"\n")
        role = {"service": "quality", "target_slot": adopted["target_slot"],
                "expected_generation": adopted["current"]["generation"],
                "expected_artifact": adopted["active_artifact"], "functions": ["act2_b2_rne"]}
        profile = {"schema": QUALITY_SCHEMA, "worker_package_sha256": package_identity(entry)["package_sha256"],
            "program_manifest_sha256": pin(inputs["kernel_source"])["sha256"],
            "control_profile_sha256": qualified["decision_evidence_key"]["profile_id"],
            "parameter_sha256": pin(inputs["source_adapter"])["sha256"],
            "evidence_sha256": pin(inputs["qualified_result"])["sha256"],
            "quality_contract_sha256": contract_pin["sha256"], "roles": {"quality": role},
            "services": {"quality": {"state_root": str(service.store.root), "implementation": service.identities}},
            "max_native_invocations": NATIVE_BUDGET, "max_cleanup_attempts": 3}
        manifest = {"schema": QUALITY_AUTHORITY_SCHEMA, "provider": PROVIDER, "profile": profile,
                    "quality_contract": {"path": str(path), **contract_pin}}
        manifest_path = case / "ADMIN_MANIFEST.private.json"
        manifest_pin = persist(manifest_path, canonical(manifest) + b"\n")
        authority = {"native_manifest": str(manifest_path), "native_manifest_sha256": manifest_pin["sha256"],
            "hepta_source": str(source), "hepta_source_sha256": hepta_source_identity(source),
            "native_service_roots": [str(service.store.root)],
            "worker_package_sha256": profile["worker_package_sha256"]}
        result["prepared_contract"] = contract_pin
        result["prepared_manifest"] = manifest_pin
        result["one_quality_role_only"] = True
        result["native_slot_adoptions"] = 1
        return authority, profile, contract
    finally:
        # This closes the compiler connection only. No owned worker lease exists
        # until the later original Rust weight_open has completed.
        try:
            service.close()
        finally:
            journal.close()


def inherited_original_prefix(protocol, watched):
    """Validate immutable original-prefix evidence without replay or service access."""
    inherited = protocol["inherited_original_prefix"]
    raw = {}
    for name, descriptor in inherited["files"].items():
        raw[name] = read_fixed(descriptor)
        watched[descriptor["path"]] = pin(raw[name])
    audit = json.loads(raw["readonly_audit_result"])
    old = json.loads(raw["original_result"])
    terminal = json.loads(raw["readonly_audit_terminal"])
    original_terminal = json.loads(raw["original_terminal"])
    check(audit["passed"] is True and audit["completed_original_profile_rows"] == 72
          and audit["buffer_metadata_records"] == 144 and audit["actual_mcp_binary_pages"] == 1
          and audit["retained_native_batch"]["explicit_lifecycle_links"] == 72
          and audit["exact_allowed_wire_difference"] == ["cost"] and audit["negative_wrapper_cases"] == 3,
          "inherited full original prefix has not been verified")
    check(all(type(audit[k]) is int and audit[k] == 0 for k in
          ("new_model", "new_RN_reference", "new_Core", "new_native", "new_owned", "new_v2", "training_steps")),
          "saved-record audit cannot substitute new scientific calls")
    check(audit["input_bytes_unchanged"] is True and audit["kernel_complete_metadata_unchanged"] is True
          and audit["original_driver_still_failed"] is True
          and audit["original_single_session_216_not_qualified"] is True
          and audit["active_leases"] == audit["pending_owned_calls"] == 0
          and audit["closed_owners"] == audit["released_leases"] == 1,
          "original prefix scope or cleanup differs")
    check(trusted_terminal(terminal) and terminal["state"] == "succeeded" and terminal["exit_code"] == 0
          and terminal["job_id"] == inherited["audit_job_id"], "original read-only audit lacks trusted success")
    check(trusted_terminal(original_terminal) and original_terminal["state"] == "failed"
          and original_terminal["exit_code"] == 1 and original_terminal["job_id"] == inherited["original_job_id"],
          "original failed qualification identity changed")
    check(old["passed"] is False and old["owned_native_calls"] == 72
          and old["failure"]["message"] == "retained batch identity differs"
          and old["final_observed_ledger"] == {"active_leases": 0, "owned_calls": 72, "complete_calls": 72, "pending_calls": 0}
          and audit["gate_recount"]["decision"] == "ACCEPT", "original fixed-profile evidence differs")
    check(raw["record_bridge"] == (HERE/"reference/record_bridge.py").read_bytes(),
          "qualification must use the exact successfully audited record bridge")
    original_files = json.loads(raw["readonly_before_after_manifest"])
    check(len(original_files) == audit["audited_file_count"], "inherited original manifest extent")
    for path, identity in original_files.items():
        check(file_pin(path) == identity, "immutable original prefix file changed")
        watched[path] = identity
    return {"rows": 72, "profile": "original_actual", "decision": "ACCEPT",
            "original_job_id": inherited["original_job_id"], "audit_job_id": inherited["audit_job_id"],
            "original_result": pin(raw["original_result"]), "audit_result": pin(raw["readonly_audit_result"]),
            "original_session_id": old["open"]["admission"]["session_id"],
            "new_owned_calls_from_this_inheritance": 0, "original_failure_preserved": True,
            "single_session_216_success": False, "original_store_is_read_only_input": True}


def verify_batch_records(native_root, db, name, request, response, actual, inputs):
    from record_bridge import verify_batch_records as verify
    return verify(native_root, db, name, request, response, actual, inputs)


def run(args):
    started, cpu = time.perf_counter(), time.process_time()
    os.umask(0o077)
    raw_protocol = Path(args.protocol).read_bytes()
    protocol = json.loads(raw_protocol)
    check(pin(raw_protocol)["sha256"] == args.protocol_sha256, "protocol identity")
    check(protocol["status"] == "prepared_not_executed", "frozen preparation status")
    check(sys.flags.isolated and sys.flags.no_site, "coordinator must use -I -S")
    approval = json.loads(Path(args.approval).read_bytes())
    check(approval["approved"] is True and approval["protocol_sha256"] == args.protocol_sha256
          and approval["operation_key"] == protocol["operation_key"],
          "this unique execution needs exact separate root approval")
    case = Path(protocol["output"])
    check(case.parent == HERE and case.resolve() == case, "private output root differs")
    case.mkdir(mode=0o700, exist_ok=False)
    for name in ("tmp", "worker_tmp", "admin_inputs"):
        (case/name).mkdir(mode=0o700)
    os.environ.update(TMPDIR=str(case/"tmp"), TMP=str(case/"tmp"), TEMP=str(case/"tmp"))
    result = {"schema": "hepta.runtime.formal-quality-route-result.v1", "passed": False, "phase": "preflight",
        "protocol": pin(raw_protocol), "operation_key": protocol["operation_key"], "results": [],
        "model_calls": 0, "RN_reference_calls": 0, "v2_recomputed": 0, "training_steps": 0,
        "owned_native_calls": None, "native_slot_adoptions": 0, "client_terminals": [],
        "original_control_is_prespecified": True, "new_holdout": False, "arbitrary_B_admitted": False,
        "full_native_model": False, "native_softmax": False, "production_adoption": False,
        "live_model_modified": False, "operator_process_is_not_a_path_or_network_sandbox": True}
    persist(case/"ROOT_APPROVAL.json", Path(args.approval).read_bytes())
    server, session, native_root, store = None, None, None, None
    pending_client = None
    watched, source_pin, inputs = {}, None, {}

    def deadline(_signum, _frame):
        raise TimeoutError("fixed main-body alarm; cleanup is separately timed")

    try:
        check(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "ambient HIA authority present")
        check(shutil.disk_usage(HERE).free >= protocol["resources"]["minimum_free_bytes"], "private home free space")
        mem = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
        check(int(mem["MemAvailable"].split()[0])*1024 >= protocol["resources"]["minimum_available_memory"],
              "available host memory")
        result["resources_before"] = {"controller": public_cgroup(cgroup(os.getpid())),
            "home_disk": shutil.disk_usage(HERE)._asdict(), "MemAvailable_bytes": int(mem["MemAvailable"].split()[0])*1024}
        control = result["resources_before"]["controller"]
        check(control["memory_max"] == str(protocol["resources"]["coordinator"]["memory_max_bytes"])
              and control["nice"] == 19, "controller memory/nice differs")
        cpu_quota(control, 200)
        original, watched = closure_before(protocol)
        result["inherited_original_prefix"] = inherited_original_prefix(protocol, watched)
        result["qualification_spans_two_distinct_sessions"] = True
        result["planned_new_owned_calls"] = NATIVE_BUDGET
        watched[str(Path(args.protocol))] = pin(raw_protocol)
        read_fixed(protocol["runtime_binary"])
        watched[protocol["runtime_binary"]["path"]] = {k: protocol["runtime_binary"][k] for k in ("bytes", "sha256")}
        for key, descriptor in protocol["input_files"].items():
            data = read_fixed(descriptor)
            inputs[key] = data
            watched[descriptor["path"]] = pin(data)
        result["source_and_inputs_before"] = watched
        input_descriptors = {}
        for key, data in inputs.items():
            path = case/"admin_inputs"/(key+".private")
            identity = persist(path, data)
            input_descriptors[key] = {"path": str(path), **identity}
        sys.path.insert(0, protocol["dependencies"]["root"])
        sys.path.insert(0, protocol["hepta_source"])
        sys.path.insert(0, str(HERE/"worker_bundle"))
        sys.path.insert(0, str(HERE/"reference"))
        from qualify_native_route_mcp import Mcp, configuration
        from weight_runtime.native_factory import PROVIDER, hepta_source_identity
        from weight_runtime.transport import package_identity
        source = Path(protocol["hepta_source"])
        source_pin = hepta_source_identity(source)
        check(source_pin == protocol["hepta_package_sha256"], "official package differs")
        entry = HERE/"worker_bundle/worker_quality.py"
        check(package_identity(entry) == protocol["worker_package_identity"], "actual worker package differs")
        binary = Path(protocol["runtime_binary"]["path"])
        result["initialization_wall_seconds"] = time.perf_counter()-started
        signal.signal(signal.SIGALRM, deadline)
        signal.alarm(protocol["resources"]["main_alarm_seconds"])
        result["phase"] = "compile_admission_and_contract"
        authority, profile, contract = prepare_service(case, source, entry, inputs,
                                                       input_descriptors, protocol, result)
        store = Path(authority["native_service_roots"][0])
        before = official_snapshot(store)
        check(before["active_leases"] == 0 and before["owned_calls"] == [] and before["owners"] == [],
              "new quality store is not fresh")
        result["owned_native_calls"] = 0
        sessions = Path(protocol["sessions_root"])
        check(not sessions.exists() and sessions.parent == Path(protocol["sessions_parent"]),
              "unique private sessions root")
        check(len(os.fsencode(sessions))+40 <= 103, "AF_UNIX path bound")
        sessions.mkdir(mode=0o700)
        config = configuration(case, sessions, binary, source, entry, authority)
        host = config["hosts"]["qualified_loopback"]
        host["allowed_read_path_prefixes"] = [str(case), str(sessions), str(HERE/"worker_bundle"),
            str(source), str(binary), protocol["dependencies"]["root"]]
        worker = config["weight_workers"]["native_fixture"]
        worker.update(python_executable=str(HERE/"worker_bundle/python_isolated"),
                      max_lifetime_seconds=protocol["resources"]["worker"]["lifetime_seconds"],
                      max_request_ms=120000, max_requests_per_session=24, max_cpu_threads=1,
                      input_roots=[str(case/"admin_inputs")])
        config_path = case/"runtime.private.json"
        config_pin = persist(config_path, canonical(config)+b"\n")
        result["configuration"] = config_pin
        result["configuration_resource_semantics"] = protocol["resources"]
        server = Mcp(binary, config_path, case, "controller1")
        result["phase"] = "typed_open"
        open_args = {"profile":"native_fixture", "idempotency_key":"fixed-quality-b-cache-v3-q1",
            "params":{"provider":PROVIDER,"expected_profile_sha256":digest(profile),
                      "timeout_ms":30000,"idle_timeout_s":180,"cpu_threads":1}}
        result["original_open_request"] = persist(case/"OPEN_REQUEST.private.json", open_args)
        admission = server.call("weight_open", open_args)
        session = admission["session_id"]
        opened = server.worker_reply(session)
        check(opened["ok"] and opened["result"]["fresh_official_leases"] == 1
              and opened["result"]["torch_initialized"] is False, "typed quality-only open failed")
        result["open"] = {"admission":admission, "response":opened}
        native_root = sessions/session/"artifacts/native"
        plan = envelope(native_root/"role-plan.json")
        observed_worker = public_cgroup(cgroup(plan["process_id_at_admission"]))
        check(observed_worker["memory_max"] == str(2*1024**3) and observed_worker["nice"] == 10,
              "actual separately supervised worker memory/nice")
        cpu_quota(observed_worker, 100)
        check(observed_worker["cmdline"][:3] == ["/usr/bin/python3", "-I", "-S"]
              and observed_worker["cmdline"][3] == str(entry), "worker interpreter is not isolated")
        result["worker_resource_readback"] = observed_worker
        check(official_snapshot(store)["active_leases"] == 1, "one official quality lease")
        # The legacy generic invocation route is not made into quality authority.
        bad = {"session_id":session,"request_id":"deny-generic-probe","op":"probe",
               "params":{"role":"quality","function":"act2_b2_rne","arguments":[],"timeout_ms":30000}}
        pending_client = {"request_id":bad["request_id"],"job_id":None}
        bad_job = server.call("weight_call",bad)
        pending_client["job_id"] = bad_job["job_id"]
        denied = server.worker_reply(session,bad["request_id"])
        observed = observe_original_client(server,session,bad["request_id"],bad_job["job_id"],allow_failed=True)
        result["client_terminals"].append({"request_id":bad["request_id"],"observation":observed})
        pending_client = None
        persist(case/(bad["request_id"]+".CLIENT_TERMINAL.private.json"),observed)
        check(not denied["ok"] and len(official_snapshot(store)["owned_calls"]) == 0,
              "generic probe reached native execution")
        result["generic_probe_refused"] = denied
        private_request = {"session_id":session,"request_id":"deny-caller-private-data","op":"analyze",
            "params":{"analysis_kind":"act2_b_cache_quality.v1",
                      "expected_contract_sha256":profile["quality_contract_sha256"],
                      "candidate_ref":{"key":contract["candidates"]["original_actual"]["key"]},
                      "BASE":{"path":"caller-selection","bytes_hex":"00"},"timeout_ms":30000}}
        pending_client = {"request_id":private_request["request_id"],"job_id":None}
        private_job=server.call("weight_call",private_request)
        pending_client["job_id"]=private_job["job_id"]
        private_refusal=server.worker_reply(session,private_request["request_id"])
        observed=observe_original_client(server,session,private_request["request_id"],private_job["job_id"],allow_failed=True)
        result["client_terminals"].append({"request_id":private_request["request_id"],"observation":observed})
        pending_client=None
        persist(case/(private_request["request_id"]+".CLIENT_TERMINAL.private.json"),observed)
        check(not private_refusal["ok"] and private_refusal["error"]["code"]=="NATIVE_QUALITY_SCHEMA"
              and not official_snapshot(store)["owned_calls"],"caller private data reached quality execution")
        result["caller_private_data_refused"]=private_refusal
        result["phase"] = "remaining_stage_inverse_batches"
        for index, name in enumerate(EXECUTED_PROFILES):
            request = {"session_id":session,"request_id":"quality-"+name,"op":"analyze",
                "params":{"analysis_kind":"act2_b_cache_quality.v1",
                          "expected_contract_sha256":profile["quality_contract_sha256"],
                          "candidate_ref":{"key":contract["candidates"][name]["key"]},"timeout_ms":120000}}
            persist(case/(name+".REQUEST.private.json"),request)
            pending_client = {"request_id":request["request_id"],"job_id":None}
            job = server.call("weight_call",request)
            pending_client["job_id"] = job["job_id"]
            # Each original request is submitted exactly once. Reads may wait on
            # that original job; an unavailable reply never causes a new key.
            deadline_at = time.monotonic()+150
            reply = None
            while reply is None:
                read = server.call("weight_read",{"session_id":session,"request_id":request["request_id"],
                    "stdout_offset":0,"stderr_offset":0,"limit":65536})
                raw = bytes.fromhex(read["stdout"]["bytes_hex"])
                if b"\n" in raw:
                    reply=json.loads(raw.split(b"\n",1)[0])
                    break
                check(time.monotonic()<deadline_at,"original quality job reply unavailable")
                time.sleep(.1)
            persist(case/(name+".REPLY.private.json"),reply)
            observed=observe_original_client(server,session,request["request_id"],job["job_id"])
            result["client_terminals"].append({"request_id":request["request_id"],"observation":observed})
            pending_client=None
            persist(case/(request["request_id"]+".CLIENT_TERMINAL.private.json"),observed)
            check(reply["ok"],"typed analysis operation failed")
            response=reply["result"]
            check(response["status"]=="EVALUATED" and response["profile"]==name
                  and response["native_rows_confirmed"]==72,
                  "missing/UNKNOWN result is not a model quality decision")
            actual, readback=mcp_logits(server,store,response)
            persist(case/(name+".ACT2_LOGITS.private.f32le"),actual)
            wanted=independent_gates(actual,name,inputs)
            check(all(response[k]==v for k,v in wanted.items()),"actual independent gate recount differs")
            check(wanted["decision"]==protocol["expected_decisions"][name],"prespecified control decision")
            check(response["v2_recomputed"]==response["model_calls"]==response["reference_calls"]
                  ==response["training_steps"]==0,"unexpected scientific computation")
            db=official_snapshot(store)
            check(len(db["owned_calls"])==72*(index+1)
                  and all(r["state"]=="complete" for r in db["owned_calls"]),"actual owned count/state")
            trace=verify_batch_records(native_root,db,name,request,response,actual,inputs)
            before_replay=db["logical_sha256"]
            if index==0:
                server.stop()
                server=Mcp(binary,config_path,case,"controller2")
                reopened=server.call("weight_open",open_args)
                check(reopened["job_id"]==admission["job_id"],"controller restart replaced original worker")
                result["controller_restart_reused_original_worker"]=True
            duplicate=server.call("weight_call",request)
            check(duplicate["job_id"]==job["job_id"]
                  and server.worker_reply(session,request["request_id"])==reply,"same-key replay changed receipt")
            other=next(profile for profile in PROFILES if profile != name)
            conflict={**request,"params":{**request["params"],
                       "candidate_ref":{"key":contract["candidates"][other]["key"]}}}
            check(server.raw("weight_call",conflict).get("isError"),"changed same-key content not refused")
            check(official_snapshot(store)["logical_sha256"]==before_replay,"replay/conflict changed official ledger")
            result["owned_native_calls"]=72*(index+1)
            result["results"].append({"profile":name,"client_job":job,"reply":reply,
                "actual_readback":readback,"independent_gate":wanted,"retained_trace":trace,
                "same_client_job_replay":True,"replay_extra_owned_calls":0,
                "changed_content_same_key_refused":True})
        result["phase"]="budget_and_close"
        exhausted={"session_id":session,"request_id":"quality-budget-exhausted","op":"analyze",
            "params":{"analysis_kind":"act2_b_cache_quality.v1",
                      "expected_contract_sha256":profile["quality_contract_sha256"],
                      "candidate_ref":{"key":contract["candidates"]["original_actual"]["key"]},"timeout_ms":30000}}
        before=official_snapshot(store)
        pending_client={"request_id":exhausted["request_id"],"job_id":None}
        budget_job=server.call("weight_call",exhausted)
        pending_client["job_id"]=budget_job["job_id"]
        refused=server.worker_reply(session,exhausted["request_id"])
        observed=observe_original_client(server,session,exhausted["request_id"],budget_job["job_id"])
        result["client_terminals"].append({"request_id":exhausted["request_id"],"observation":observed})
        pending_client=None
        persist(case/(exhausted["request_id"]+".CLIENT_TERMINAL.private.json"),observed)
        check(refused["ok"] and refused["result"]["status"]=="NOT_EVALUATED"
              and refused["result"]["decision"] is None and refused["result"]["reason"]=="NATIVE_BUDGET"
              and refused["result"]["native_rows_confirmed"]==0,"whole-batch exhausted budget refusal")
        check(official_snapshot(store)["logical_sha256"]==before["logical_sha256"],
              "exhausted budget changed official ledger")
        result["exhausted_budget_refusal"]=refused
        closing=None
        pending_client={"request_id":"close","job_id":None}
        for _ in range(8):
            closing=server.call("weight_close",{"session_id":session})
            if closing.get("closed"):
                break
        check(closing and closing.get("closed") and closing["cleanup_confirmed"]
              and closing["worker_termination_confirmed"],"original close remains unconfirmed")
        observed=observe_original_client(server,session,"close")
        result["client_terminals"].append({"request_id":"close","observation":observed})
        pending_client=None
        persist(case/"close.CLIENT_TERMINAL.private.json",observed)
        check(len(result["client_terminals"])==6,"six serialized original client terminals in the new session")
        terminal=server.call("weight_status",{"session_id":session,"wait_seconds":30})
        check(terminal["state"] in ("succeeded","cancelled")
              and terminal.get("terminal_publication_confirmed") is True,"original worker lacks trusted terminal")
        ack= (native_root/"close.ack.json").read_bytes()
        check(envelope(native_root/"close.ack.json")["closed"] is True,"confirmed original close ACK")
        after_fence={**exhausted,"request_id":"quality-after-close"}
        check(server.raw("weight_call",after_fence).get("isError"),"post-close analyze escaped the Rust fence")
        check((native_root/"close.ack.json").read_bytes()==ack,"original close ACK changed")
        final=official_snapshot(store)
        check(final["active_leases"]==0 and len(final["owned_calls"])==NATIVE_BUDGET
              and len(final["owners"])==1 and final["owners"][0]["state"]=="closed"
              and len(final["owned_leases"])==1 and final["owned_leases"][0]["state"]=="released",
              "complete owner/lease cleanup or actual call count differs")
        persist(case/"OFFICIAL_LEDGER_FINAL.private.json",final)
        check(file_pin(config_path)==config_pin,"administrator runtime configuration changed")
        result.update(close=closing,worker_terminal=terminal,final_store_counts={
            "active_leases":0,"owned_calls":NATIVE_BUDGET,"complete_calls":NATIVE_BUDGET,"released":1,"closed_owners":1},
            all_completed_replay_extra_native_calls=0,
            configuration_unchanged=True,PRICE_gate_is_only_ACT2_on_PRICE_inputs=True)
        result["phase"]="source_after"
        result["source_and_inputs_after"]={path:file_pin(path) for path in watched}
        check(result["source_and_inputs_after"]==watched,"frozen source or inherited inputs changed")
        result["source_adapter_unchanged"] = True
        result["inherited_original_prefix_unchanged"] = True
        result["accounted_owned_calls_across_two_sessions"] = 72 + len(final["owned_calls"])
        result["single_session_216_qualified"] = False
        check(hepta_source_identity(source)==source_pin,"official package changed")
        check(not any(n in sys.modules for n in ("torch","numpy")),"scientific framework imported")
        result["loaded_scientific_frameworks"]=[]
        result["passed"]=True
        result["phase"]="complete"
    except BaseException as exc:
        result["failure"]={"phase":result["phase"],"type":type(exc).__name__,
                           "message":str(exc),"traceback":traceback.format_exc()}
    finally:
        signal.alarm(0)
        clean=time.perf_counter()
        can_start_close = pending_client is None
        if server is not None and session is not None and pending_client is not None:
            result["unfinished_original_client"] = dict(pending_client)
            try:
                observation=server.call("weight_status",{"session_id":session,
                    "request_id":pending_client["request_id"],"wait_seconds":30})
                result["failure_original_client_status"]=observation
                can_start_close=(trusted_terminal(observation)
                    and (pending_client["job_id"] is None or observation["job_id"]==pending_client["job_id"]))
            except BaseException as exc:
                can_start_close=False
                result["failure_original_client_status_error"]={"type":type(exc).__name__,"message":str(exc)}
            result["unknown_client_does_not_admit_concurrent_close"]=not can_start_close
        if server is not None and session is not None and not result["passed"] and can_start_close:
            try:
                # Only after the preceding original client has a trusted
                # terminal may the original close request be reconciled.
                result["failure_original_close_observation"]=server.raw("weight_close",{"session_id":session})
                result["failure_close_client_status"]=server.call("weight_status",{
                    "session_id":session,"request_id":"close","wait_seconds":30})
            except BaseException as exc:
                result["failure_close_error"]={"type":type(exc).__name__,"message":str(exc)}
        if server is not None:
            try:
                server.stop()
            except BaseException as exc:
                result["passed"]=False
                result["controller_stop_error"]={"type":type(exc).__name__,"message":str(exc)}
        if store is not None:
            try:
                observed=official_snapshot(store)
                result["final_observed_ledger"]={"active_leases":observed["active_leases"],
                    "owned_calls":len(observed["owned_calls"]),
                    "complete_calls":sum(row["state"]=="complete" for row in observed["owned_calls"]),
                    "pending_calls":sum(row["state"]=="pending" for row in observed["owned_calls"])}
                result["owned_call_intents_observed"] = len(observed["owned_calls"])
                result["owned_native_complete_observed"] = result["final_observed_ledger"]["complete_calls"]
                result["owned_native_calls"] = (result["owned_native_complete_observed"]
                    if result["final_observed_ledger"]["pending_calls"] == 0 else None)
                result["unknown_owned_calls_not_assumed_zero"] = True
                persist(case/"OFFICIAL_LEDGER_OBSERVED.private.json",observed)
            except BaseException as exc:
                result["final_ledger_observation_error"]={"type":type(exc).__name__,"message":str(exc)}
        if watched and "source_and_inputs_after" not in result:
            try:
                result["source_and_inputs_after"]={path:file_pin(path) for path in watched}
            except BaseException as exc:
                result["source_after_error"]={"type":type(exc).__name__,"message":str(exc)}
        result["cleanup_wall_seconds"]=time.perf_counter()-clean
        result["wall_seconds_through_pre_result"]=time.perf_counter()-started
        result["coordinator_CPU_seconds"]=time.process_time()-cpu
        result["coordinator_maxrss_KiB"]=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        child=resource.getrusage(resource.RUSAGE_CHILDREN)
        result["local_child_CPU_seconds"]=child.ru_utime+child.ru_stime
        result["local_child_cost_excludes_separately_supervised_worker"]=True
        total=sum(p.stat().st_size for p in case.rglob("*") if p.is_file() and not p.is_symlink())
        sessions_path=Path(protocol["sessions_root"])
        if sessions_path.exists():
            total+=sum(p.stat().st_size for p in sessions_path.rglob("*") if p.is_file() and not p.is_symlink())
        result["artifact_bytes_before_result"]=total
        if total>protocol["resources"]["artifact_acceptance_limit_bytes"]:
            result["passed"]=False
            result["artifact_limit_exceeded"]=True
        receipt=persist(case/"RESULT.private.json",result)
        print(json.dumps({"passed":result["passed"],"phase":result["phase"],
            "owned_native_calls":result["owned_native_calls"],"observed_ledger":result.get("final_observed_ledger"),
            "admission_counts":result.get("compile_admission"),"failure":result.get("failure"),
            "result":receipt},sort_keys=True),flush=True)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol",required=True,type=Path)
    parser.add_argument("--protocol-sha256",required=True)
    parser.add_argument("--approval",required=True,type=Path)
    raise SystemExit(run(parser.parse_args()))
