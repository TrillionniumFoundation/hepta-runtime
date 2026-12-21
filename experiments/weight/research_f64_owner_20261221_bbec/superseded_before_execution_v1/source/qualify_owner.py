"""Frozen owner qualification. Native/fault execution requires a root review."""
from pathlib import Path
from fractions import Fraction
import argparse
import ast
import json
import math
import os
import resource
import signal
import subprocess
import sys
import time
import traceback
from installed_profile import (PREPARATION, SOURCE, canonical, checked, decode, need,
                                read_regular, sha, write_once)

ARMS = ["restricted_raw_ridge", "restricted_raw_adam", "restricted_aligned_ridge", "restricted_aligned_adam"]
NORMAL_CASES = [
    *[{"id": "real_" + str(i), "kind": "real", "arm": arm} for i, arm in enumerate(ARMS)],
    {"id": "real_noop", "kind": "noop"},
    {"id": "request_authority", "kind": "request_authority"},
    {"id": "fixed_request", "kind": "fixed_request"},
    {"id": "stale_after_restore", "kind": "stale_after_restore"},
    {"id": "lease_0_1_2", "kind": "lease_0_1_2"},
    {"id": "lease_committed", "kind": "lease_committed", "restart": True},
    {"id": "inverse_plan_reuse", "kind": "inverse_plan_reuse", "restart": True},
    {"id": "inverse_process_alive", "kind": "inverse_process_alive", "restart": True},
    {"id": "parallel_cas", "kind": "parallel_cas"},
    {"id": "corrupt_owned_model", "kind": "corrupt_owned_model"},
    {"id": "corrupt_durable_native_page", "kind": "corrupt_durable_native_page"},
]
CRASH_POINTS = ["after_intent", "after_decision", "forward_after_native_intent",
    "forward_after_native", "forward_before_state_rename", "forward_after_state_rename",
    "forward_after_state_fsync", "rollback_after_intent", "rollback_after_native_intent",
    "rollback_after_native", "rollback_before_state_rename", "rollback_after_state_rename",
    "rollback_after_state_fsync"]
CASES = NORMAL_CASES + [{"id": "crash_%02d" % i, "kind": "crash", "point": point,
                        "restart": True} for i, point in enumerate(CRASH_POINTS)]


def file_pin(path):
    path = Path(path).resolve()
    raw = read_regular(path)
    return {"path": str(path), "bytes": len(raw), "sha256": sha(raw)}


def prepare_only():
    """Read existing inputs and syntax only; no owner/native/model evaluation."""
    base = PREPARATION.parent / "q147_joint_2x2_preparation"
    bridge = Path("/tmp/bbec3217471b-native-bridge").resolve()
    sources = {name: file_pin(bridge / "private/transaction" / (name + ".py"))
               for name in ["f64_layout", "f64_codec", "exact_f64_budget", "artifact_transaction"]}
    sources.update({name: file_pin(bridge / "src" / (name + ".py"))
                    for name in ["bridge_common", "research_transaction"]})
    models = {name: file_pin(base / "models" / (name + ".json.gz")) for name in ["parent", "e6"]}
    models.update({name: file_pin(base / "run_v1/candidates" / name / "MODEL.json.gz") for name in ARMS})
    candidate_freeze = decode(read_regular(base / "run_v1/CANDIDATES_FROZEN.json"))
    for name in ["parent", "e6"]:
        need(models[name]["sha256"] == candidate_freeze["baseline_identities"][name]["sha256"], "original baseline pin")
    for name in ARMS:
        original = next(row for row in candidate_freeze["files"] if row["relative_path"] ==
                        "candidates/" + name + "/MODEL.json.gz")
        need(models[name]["sha256"] == original["sha256"], "original actual candidate pin")
    protocol = {"schema": "hepta.research-f64-owner.qualification-protocol.v1", "cases": CASES,
        "CPU_seconds_max": 120, "wall_seconds_max": 180, "cooperative_CPU_cutoff": 116,
        "cooperative_wall_cutoff": 176, "one_actual_qualification_only": True,
        "native_and_fault_review_required": True, "source_and_ELF_unchanged": True,
        "original_scientific_protocol_unchanged": True, "new_Actor_fit_DP_candidates": 0,
        "trusted177_admission": "validation16 plus original49 guard, no audit selection, UNPRICED",
        "original_required_path_failure_count": 0, "original_R4_pass_preserved": True,
        "fixture_is_not_real_quality": True, "same_request_recovery_required": True,
        "maximum_inverse_attempts": 2, "maximum_reconcile_records": 8,
        "failures_and_unknown_attempts_retained": True, "native_exactly_once_claimed": False}
    protocol_raw = canonical(protocol)
    cap = Fraction(decode(read_regular(bridge / "attempt2/PROTOCOL_FROZEN.json"))[
        "step_squared_cap_from_all_frozen_domain_endpoints"])
    evidence = {key: file_pin(base / path) for key, path in {
        "protocol": "PROTOCOL_FROZEN.json", "source_freeze": "SOURCE_FROZEN.json",
        "candidate_freeze": "run_v1/CANDIDATES_FROZEN.json", "guards": "run_v1/ORIGINAL_GUARDS_ALL_ARMS.json",
        "development": "run_v1/DEVELOPMENT_CASE_SUMMARIES.json", "selection": "run_v1/SELECTION_FROZEN.json",
        "audit": "run_v1/AUDIT_FROZEN.json"}.items()}
    actor_sources = {name: file_pin(base / "inputs/original_source" / name)
                     for name in ["legacy_task.py", "joint_task.py", "joint_deploy.py"]}
    actor_sources["actual_actor.py"] = file_pin(base / "original_support/actual_actor.py")
    actor_sources["actor_and_guard.py"] = file_pin(base / "source/actor_and_guard.py")
    numeric = file_pin(base / "run_v1/NUMERIC_PROFILE.json")
    need(numeric["sha256"] == candidate_freeze["actual_profile_sha256"], "same177 numeric epoch")
    spec = {"schema": "hepta.research-f64-owner.installed-profile.v1",
        "protocol_sha256": sha(protocol_raw), "main_fit_arms": ARMS, "core_sources": sources,
        "models": models, "evidence": evidence, "numeric_profile": numeric, "ndu_pricing": None,
        "native_inputs_root": str(bridge / "private"),
        "native_elf": file_pin(bridge / "private/original/preparation/inputs59/native_elf__native_elf.so"),
        "native_profile": file_pin(bridge / "private/original/preparation/inputs59/native_profile__native_profile.json"),
        "step_squared_cap": {"numerator": cap.numerator, "denominator": cap.denominator},
        "legacy_original_R3_field_means": "request_parent_not_reference_R3",
        "reference_R3_sha256": candidate_freeze["baseline_identities"]["reference_r3"]["sha256"],
        "actor_identity": {"sources": actor_sources, "expected_numeric_profile": numeric,
            "architecture": "85->48tanh->4, 4324 learned parameters, fixed physical and decoder artifacts",
            "head_expression": "original full4x48 GEMV plus4bias", "new_full_Actor_execution": False},
        "production_route_installed": False, "MCP_registered": False,
        "fixture_admission": "Synthetic exact distance to existing E6; not actual task/NDU quality"}
    source_records = []
    for path in sorted(SOURCE.glob("*.py")):
        ast.parse(path.read_text())
        pin = file_pin(path)
        source_records.append({"relative_path": str(path.relative_to(PREPARATION)),
                               "bytes": pin["bytes"], "sha256": pin["sha256"]})
    need(len(source_records) == 7, "seven implementation modules")
    preparation = {"schema": "hepta.research-f64-owner.source-preparation.v1",
        "status": "SYNTAX_AND_EXISTING_INPUT_IDENTITIES_CHECKED",
        "source_files": source_records, "actual_owner_created": False, "native_calls": 0,
        "Actor_calls": 0, "fit_calls": 0, "DP_recomputations": 0, "new_candidate_generation": 0,
        "native_or_fault_qualification_executed": False,
        "scope": "AST syntax, original hashes and metadata only; actual qualifications require root review"}
    write_once(PREPARATION / "PROTOCOL_FROZEN.json", protocol_raw)
    write_once(PREPARATION / "PROFILE_FROZEN.json", canonical(spec))
    write_once(PREPARATION / "PREPARATION_CHECKS.json", canonical(preparation))
    for name in ["PROTOCOL_FROZEN.json", "PROFILE_FROZEN.json", "PREPARATION_CHECKS.json"]:
        p = file_pin(PREPARATION / name)
        source_records.append({"relative_path": name, "bytes": p["bytes"], "sha256": p["sha256"]})
    freeze = {"schema": "hepta.research-f64-owner.source-freeze.v1", "files": source_records,
              "actual_native_or_fault_execution": False, "root_review_required": True}
    write_once(PREPARATION / "SOURCE_FROZEN.json", canonical(freeze))
    print(json.dumps({"source_freeze": file_pin(PREPARATION / "SOURCE_FROZEN.json"),
                      "cases": len(CASES), "actual_execution": False}))


def installation(mode):
    return {"mode": mode, "profile_pin": file_pin(PREPARATION / "PROFILE_FROZEN.json"),
            "source_freeze_pin": file_pin(PREPARATION / "SOURCE_FROZEN.json")}


def reviewed(path):
    review = decode(read_regular(path))
    need(review["schema"] == "hepta.research-f64-owner.review.v1" and
         review["native_and_fault_qualification_authorized"] is True and review["one_actual_run_only"] is True,
         "root native/fault qualification review required")
    need(review["source_freeze_sha256"] == file_pin(PREPARATION / "SOURCE_FROZEN.json")["sha256"] and
         review["protocol_sha256"] == file_pin(PREPARATION / "PROTOCOL_FROZEN.json")["sha256"],
         "root reviewed exact frozen source/protocol")
    need(review["maximum_CPU_seconds"] == 120 and review["maximum_wall_seconds"] == 180, "original reviewed budget")
    frozen = decode(read_regular(PREPARATION / "SOURCE_FROZEN.json"))
    for item in frozen["files"]:
        checked({"path": str(PREPARATION / item["relative_path"]),
                 "bytes": item["bytes"], "sha256": item["sha256"]})
    return review


def expect_rejection(operation, label):
    try:
        operation()
    except (ValueError, OSError, KeyError) as error:
        return {"label": label, "rejected": True, "type": type(error).__name__, "message": str(error)}
    raise AssertionError("expected rejection: " + label)


def plan_count(owner_root, direction=None):
    pattern = "requests/*/" + (direction + "_*" if direction else "*") + "/PLAN.json"
    return len(list(Path(owner_root).glob(pattern)))


def child_case(case, phase, case_dir):
    from durable_owner import ResearchF64Owner
    from lease_reader import LeaseReader
    kind = case["kind"]
    mode = "trusted177" if kind in {"real", "noop", "request_authority"} else "fixture_transaction"
    owner_path = case_dir / "owner"
    if phase == "start":
        owner = ResearchF64Owner.initialize(owner_path, installation(mode))
        arm = case.get("arm", "parent" if kind in {"noop", "request_authority"} else "e6")
        request = owner.request(arm, "request_1")
        write_once(case_dir / "REQUEST.json", canonical(request))
    else:
        owner = ResearchF64Owner(owner_path)
        request = decode(read_regular(case_dir / "REQUEST.json"))
    digest = sha(canonical(request))
    initial = owner.store.read_version(owner.registry["parent"])
    if phase != "start":
        return child_resume(case, phase, case_dir, owner, request)
    if kind == "real":
        result = owner.submit(request)
        need(result["status"] == "REJECTED_UNCHANGED" and owner.state()["epoch"] == 0, "real bad candidate rejected")
        decision = decode(read_regular(owner_path / "requests/request_1/DECISION.json"))
        need(decision["original_selection_reasons"] == ["original46686_failure", "original_Fraction_outer_box_failure",
             "validation_any_state_value_regression", "validation_actual_original_structural_or_path_failure"],
             "original four exact reasons reconstructed")
        need(decision["guard"]["original_R4_passed"] is True and
             decision["validation_required_path_failure_count"] == 0, "R4 and required paths preserved individually")
        need(plan_count(owner_path) == 0, "no native call on known real quality rejection")
        return {"status": "PASS_REAL_REJECTION", "outcome": result, "decision": decision}
    if kind == "noop":
        result = owner.submit(request)
        need(result["status"] == "RETAINED_NOOP" and owner.state()["epoch"] == 0 and plan_count(owner_path) == 0,
             "retained no-op has no native call or publication")
        decision = decode(read_regular(owner_path / "requests/request_1/DECISION.json"))
        need(not decision["retained_original_guard"]["original46686_passed"], "parent failure not cleared")
        return {"status": "PASS_RETAINED_UNQUALIFIED_NOOP", "outcome": result}
    if kind == "request_authority":
        controls = []
        for field, value in [("accepted", True), ("publish_atomic", "callback"), ("profile", "fixture_transaction"),
                             ("evidence_path", "/untrusted"), ("expected_epoch", True),
                             ("owner_id", "0" * 64), ("request_id", "../escape"),
                             ("registered_candidate_id", "/arbitrary/model"),
                             ("registered_candidate_id", []), ("expected_model_version", None)]:
            bad = dict(request)
            bad[field] = value
            controls.append(expect_rejection(lambda bad=bad: owner.submit(bad), field))
        controls.append(expect_rejection(lambda: decode(b'{"x":1,"x":2}'), "duplicate_JSON"))
        controls.append(expect_rejection(lambda: decode(b'{"x":NaN}'), "nonfinite_JSON"))
        need(owner.state()["epoch"] == 0 and not owner.pending() and plan_count(owner_path) == 0,
             "untrusted fields cannot reach native or authority")
        return {"status": "PASS_OWNER_REQUEST_AUTHORITY", "controls": controls}
    if kind == "parallel_cas":
        for name in ["race_a", "race_b"]:
            write_once(case_dir / (name + ".json"), canonical(owner.request("e6", name)))
        return {"status": "READY_FOR_PARALLEL_CAS", "epoch": 0}
    if kind == "corrupt_owned_model":
        path = owner.store.root / owner.registry["e6"] / "MODEL.json.gz"
        raw = bytearray(path.read_bytes())
        original_sha = sha(bytes(raw))
        raw[-1] ^= 1
        path.write_bytes(raw)
        write_once(case_dir / "FAULT.json", canonical({"scope": "owned copied fixture only", "offset": len(raw) - 1,
                   "old_sha256": original_sha, "corrupted_sha256": sha(bytes(raw))}))
        result = owner.submit(request)
        need(result["status"] == "FAILED_UNPUBLISHED" and owner.state()["epoch"] == 0 and plan_count(owner_path) == 0,
             "complete-model corruption rejected without publication")
        return {"status": "PASS_FULL_MODEL_IDENTITY_REJECTION", "outcome": result}
    old_token = None
    if kind in {"lease_0_1_2", "lease_committed", "inverse_plan_reuse", "inverse_process_alive"}:
        reader = LeaseReader(owner)
        old_token = reader.acquire_lease()
        write_once(case_dir / "OLD_LEASE.json", canonical(old_token))
        held = reader.read_lease(old_token)
        need(held["gzip"] == initial["gzip"] and held["lease"]["epoch"] == 0, "initial whole-model lease")
        write_once(case_dir / "LEASE_OBSERVATION_0.json", canonical({"owner_epoch": 0,
                   "lease_epoch": 0, "full_gzip_sha256": sha(held["gzip"]), "full_head_sha256": sha(held["head"])}))
    needs_rollback = kind in {"stale_after_restore", "lease_0_1_2", "inverse_plan_reuse", "inverse_process_alive"}
    needs_rollback = needs_rollback or (kind == "crash" and case["point"].startswith("rollback_"))

    def hook(point):
        if old_token is not None and point in {"forward_after_publish", "rollback_after_publish"}:
            held = LeaseReader(owner)._read_lease_locked(old_token)
            current_epoch = owner.state()["epoch"]
            need(held["gzip"] == initial["gzip"] and held["head"] == initial["head"] and
                 held["lease"]["epoch"] == 0, "old lease retains entire model across publication epochs")
            write_once(case_dir / ("LEASE_OBSERVATION_%d.json" % current_epoch), canonical({
                "owner_epoch": current_epoch, "lease_epoch": 0, "full_gzip_sha256": sha(held["gzip"]),
                "full_head_sha256": sha(held["head"]), "complete_model_checked": True}))
        if kind == "crash" and point == case["point"]:
            write_once(case_dir / "KILL_POINT.json", canonical({"point": point, "pid": os.getpid(),
                       "owner_state": owner.state(), "qualification_only": True}))
            os.kill(os.getpid(), signal.SIGKILL)
        if point == "forward_after_publish" and needs_rollback:
            write_once(case_dir / "FORCED_FAILURE.json", canonical({"point": point,
                       "reason": "frozen fixture post-publication verification failure"}))
            raise RuntimeError("qualification injected post-publication verification failure")
        failure_point = {"inverse_plan_reuse": "rollback_after_native",
                         "inverse_process_alive": "rollback_after_native_intent"}.get(kind)
        if point == failure_point:
            write_once(case_dir / "INVERSE_FORCED_FAILURE.json", canonical({"point": point}))
            raise RuntimeError("qualification injected inverse interruption")
        if kind == "corrupt_durable_native_page" and point == "forward_after_native":
            path = owner_path / "requests/request_1/forward_0/call_patch/after_3.bin"
            raw = bytearray(path.read_bytes())
            before = sha(bytes(raw))
            raw[0] ^= 1
            path.write_bytes(raw)
            write_once(case_dir / "FAULT.json", canonical({"scope": "owned saved native page only",
                       "offset": 0, "old_sha256": before, "corrupted_sha256": sha(bytes(raw))}))
    owner = ResearchF64Owner(owner_path, qualification_hook=hook)
    result = owner.submit(request)
    if kind == "fixed_request":
        need(result["status"] == "COMPLETED_FIXTURE" and owner.state()["epoch"] == 1, "fixture completion")
        path = owner_path / "requests/request_1/OUTCOME.json"
        before = read_regular(path)
        again = owner.submit(request)
        need(read_regular(path) == before and again["request_digest"] == digest and plan_count(owner_path) == 1,
             "same request is an immutable historical result, no native replay")
        wrong = dict(request, registered_candidate_id="parent")
        control = expect_rejection(lambda: owner.submit(wrong), "same_id_different_payload")
        return {"status": "PASS_FIXED_REQUEST_IDEMPOTENCE_AND_CONFLICT", "control": control, "outcome": result}
    if kind == "stale_after_restore":
        need(result["status"] == "RESTORED_AFTER_FAILURE" and owner.state()["epoch"] == 2, "actual inverse restore")
        stale = dict(request, request_id="stale_after_aba")
        control = expect_rejection(lambda: owner.submit(stale), "same_parent_bytes_but_stale_epoch")
        need(owner.state()["active_model_version"] == request["expected_model_version"], "same immutable version after ABA")
        return {"status": "PASS_EPOCH_ABA_REJECTION", "outcome": result, "control": control}
    if kind == "lease_0_1_2":
        need(result["status"] == "RESTORED_AFTER_FAILURE", "lease case actual forward/inverse")
        for epoch in [0, 1, 2]:
            observation = decode(read_regular(case_dir / ("LEASE_OBSERVATION_%d.json" % epoch)))
            need(observation["owner_epoch"] == epoch and observation["lease_epoch"] == 0 and
                 observation["full_gzip_sha256"] == sha(initial["gzip"]), "lease all three epochs")
        token = LeaseReader(owner).acquire_lease()
        write_once(case_dir / "NEW_LEASE.json", canonical(token))
        new_owner = ResearchF64Owner(owner_path)
        readback = LeaseReader(new_owner).read_model_for_actor(token)
        need(readback["lease"]["epoch"] == 2 and readback["gzip"] == initial["gzip"], "new epoch2 whole Actor lease")
        LeaseReader(new_owner).release_lease(old_token)
        control = expect_rejection(lambda: LeaseReader(new_owner).read_lease(old_token), "released_lease")
        return {"status": "PASS_COMPLETE_OLD_LEASE_ACROSS_0_1_2", "outcome": result, "control": control}
    if kind == "lease_committed":
        need(result["status"] == "COMPLETED_FIXTURE", "lease committed fixture")
        token = LeaseReader(owner).acquire_lease()
        write_once(case_dir / "NEW_LEASE.json", canonical(token))
        held = LeaseReader(owner).read_lease(token)
        need(held["lease"]["epoch"] == 1 and sha(held["gzip"]) == owner.profile.spec["models"]["e6"]["sha256"],
             "new lease sees complete candidate version")
        return {"status": "READY_FOR_LEASE_PROCESS_RESTART", "outcome": result}
    if kind in {"inverse_plan_reuse", "inverse_process_alive"}:
        need(result["status"] == "RECOVERY_BLOCKED" and owner.state()["epoch"] == 1, "inverse incomplete retained")
        control = expect_rejection(lambda: LeaseReader(owner).acquire_lease(), "new_lease_blocked_while_unresolved")
        if kind == "inverse_process_alive":
            same_process = owner.reconcile(request["request_id"], digest)
            need(same_process["status"] == "RECOVERY_BLOCKED" and
                 "prior inverse process still exists" in same_process["message"], "live PID/start_ticks blocks retry")
            write_once(case_dir / "LIVE_PROCESS_BLOCKED.json", canonical(same_process))
        else:
            need(plan_count(owner_path, "rollback") == 1, "actual inverse PLAN retained before restart")
        write_once(case_dir / "BEFORE_RESTART.json", canonical({"plans": plan_count(owner_path),
                   "forward_plans": plan_count(owner_path, "forward"), "inverse_plans": plan_count(owner_path, "rollback")}))
        return {"status": "READY_FOR_SAME_REQUEST_RECOVERY", "blocked": result, "control": control}
    if kind == "corrupt_durable_native_page":
        need(result["status"] == "FAILED_UNPUBLISHED" and owner.state()["epoch"] == 0,
             "corrupt retained native evidence cannot publish")
        need(plan_count(owner_path) == 1, "original actual kernel output record retained")
        return {"status": "PASS_NATIVE_DURABLE_EVIDENCE_REJECTION", "outcome": result}
    raise AssertionError("case did not reach expected frozen fault: " + case["id"])


def child_resume(case, phase, case_dir, owner, request):
    from lease_reader import LeaseReader
    kind = case["kind"]
    if kind == "lease_committed":
        for filename, expected in [("OLD_LEASE.json", "parent"), ("NEW_LEASE.json", "e6")]:
            token = decode(read_regular(case_dir / filename))
            model = LeaseReader(owner).read_model_for_actor(token)
            need(sha(model["gzip"]) == owner.profile.spec["models"][expected]["sha256"],
                 "durable full Actor lease after process restart")
        need(owner.state()["epoch"] == 1 and plan_count(owner.root) == 1, "restart has no native replay")
        return {"status": "PASS_DURABLE_FULL_ACTOR_LEASE_RESTART", "Actor_calls": 0}
    if kind == "parallel_cas":
        return child_race(phase, case_dir, owner)
    before = plan_count(owner.root)
    result = owner.reconcile(request["request_id"], sha(canonical(request)))
    if kind == "crash":
        point = case["point"]
        if point.startswith("rollback_"):
            expected = "RESTORED_AFTER_FAILURE"
        elif point in {"forward_after_state_rename", "forward_after_state_fsync"}:
            expected = "COMPLETED_FIXTURE"
        else:
            expected = "ABORTED_UNPUBLISHED"
        need(result["status"] == expected, "frozen crash recovery result: " + point)
        if not point.startswith("rollback_"):
            need(plan_count(owner.root) == before, "recovery never reexecutes forward")
    else:
        need(result["status"] == "RESTORED_AFTER_FAILURE", "same-request inverse recovery")
        saved = decode(read_regular(case_dir / "BEFORE_RESTART.json"))
        if kind == "inverse_plan_reuse":
            need(plan_count(owner.root) == saved["plans"], "recovery consumes retained actual PLAN")
        if kind == "inverse_process_alive":
            need(result["inverse_attempts"] == 2 and plan_count(owner.root, "rollback") == 1,
                 "bounded continuation after old process ended, unknown intent retained")
    return {"status": "PASS_SAME_REQUEST_RECOVERY", "outcome": result,
            "plans_before": before, "plans_after": plan_count(owner.root)}


def child_race(phase, case_dir, owner):
    if phase in {"race_a", "race_b"}:
        request = decode(read_regular(case_dir / (phase + ".json")))
        try:
            result = owner.submit(request)
        except ValueError as error:
            need(str(error) == "stale epoch/version CAS" and owner.state()["epoch"] == 1,
                 "only expected stale CAS is a passing race rejection")
            return {"status": "PASS_STALE_RACE_REJECTION", "stale": True, "message": str(error)}
        need(result["status"] == "COMPLETED_FIXTURE", "race winner must complete actual fixture")
        return {"status": "PASS_RACE_WINNER", "stale": False, "outcome": result}
    rows = [decode(read_regular(case_dir / ("RESULT_" + name + ".json")))["result"]
            for name in ["race_a", "race_b"]]
    need(sum(row["stale"] for row in rows) == 1 and owner.state()["epoch"] == 1 and plan_count(owner.root) == 1,
         "one exact publication under two-process race")
    return {"status": "PASS_ONE_PUBLICATION_PARALLEL_CAS", "results": rows}


def child_main(args):
    reviewed(args.review)
    run = PREPARATION / "run_v1"
    started = decode(read_regular(run / "STARTED.json"))
    need(started["review"]["sha256"] == file_pin(args.review)["sha256"], "child belongs to reviewed whole run")
    need(1 <= args.cpu_limit <= 8, "bounded child CPU allowance")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (args.cpu_limit, args.cpu_limit))
    case = next(case for case in CASES if case["id"] == args.child)
    case_dir = run / "cases" / case["id"]
    cpu0, wall0 = time.process_time(), time.monotonic()
    try:
        result = child_case(case, args.phase, case_dir)
        receipt = {"passed": True, "result": result}
        code = 0
    except BaseException as error:
        receipt = {"passed": False, "error_type": type(error).__name__, "message": str(error),
                   "traceback": traceback.format_exc()}
        code = 2
    receipt.update(case_id=case["id"], phase=args.phase,
                   CPU_seconds=time.process_time() - cpu0, wall_seconds=time.monotonic() - wall0,
                   peak_rss_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    write_once(case_dir / ("RESULT_" + args.phase + ".json"), canonical(receipt))
    print(json.dumps({"case_id": case["id"], "phase": args.phase, "passed": receipt["passed"]}))
    return code


def total_cpu():
    own, children = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
    return own.ru_utime + own.ru_stime + children.ru_utime + children.ru_stime


def start_process(case, phase, run, review, cpu_limit):
    folder = run / "cases" / case["id"]
    folder.mkdir(parents=True, exist_ok=True)
    stdout = (folder / ("stdout_" + phase + ".txt")).open("xb")
    stderr = (folder / ("stderr_" + phase + ".txt")).open("xb")
    command = [sys.executable, "-B", str(Path(__file__).resolve()), "--child", case["id"],
               "--phase", phase, "--review", str(Path(review).resolve()), "--cpu-limit", str(cpu_limit)]
    write_once(folder / ("LAUNCH_" + phase + ".json"), canonical({"command": command,
               "case": case, "phase": phase, "expected_SIGKILL": case["kind"] == "crash" and phase == "start"}))
    started = time.monotonic()
    process = subprocess.Popen(command, cwd=PREPARATION, stdout=stdout, stderr=stderr, start_new_session=True)
    return {"process": process, "stdout": stdout, "stderr": stderr, "started": started,
            "folder": folder, "case": case, "phase": phase}


def live_cpu(entries):
    ticks = os.sysconf("SC_CLK_TCK")
    result = 0.0
    for item in entries:
        process = item["process"]
        if process.returncode is not None:
            continue
        try:
            fields = Path("/proc/%d/stat" % process.pid).read_text().rsplit(")", 1)[1].split()
            result += (int(fields[11]) + int(fields[12])) / ticks
        except FileNotFoundError:
            pass
    return result


def terminate_entries(entries):
    for item in entries:
        if item["process"].returncode is None:
            try:
                os.killpg(item["process"].pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def collect_process(item, entries, wall_start, enforce_budget=True):
    process, reason = item["process"], None
    while True:
        pid, status, usage = os.wait4(process.pid, os.WNOHANG)
        if pid:
            process.returncode = os.waitstatus_to_exitcode(status)
            break
        if enforce_budget and (total_cpu() + live_cpu(entries) >= 116 or time.monotonic() - wall_start >= 176):
            reason = "frozen aggregate CPU/wall cutoff"
            terminate_entries(entries)
        time.sleep(0.01)
    item["stdout"].close()
    item["stderr"].close()
    receipt = {"schema": "hepta.research-owner.process-receipt.v1",
        "case_id": item["case"]["id"], "phase": item["phase"], "pid": process.pid,
        "returncode": process.returncode, "CPU_seconds": usage.ru_utime + usage.ru_stime,
        "wall_seconds": time.monotonic() - item["started"], "peak_rss_KiB": usage.ru_maxrss,
        "budget_stop_reason": reason, "intentional_fault_case": item["case"]["kind"] == "crash",
        "stdout": file_pin(item["folder"] / ("stdout_" + item["phase"] + ".txt")),
        "stderr": file_pin(item["folder"] / ("stderr_" + item["phase"] + ".txt"))}
    write_once(item["folder"] / ("PROCESS_" + item["phase"] + ".json"), canonical(receipt))
    item["receipt"] = receipt
    if reason:
        raise TimeoutError(reason)
    expected = -signal.SIGKILL if item["case"]["kind"] == "crash" and item["phase"] == "start" else 0
    need(process.returncode == expected, "child exit differs from frozen qualification expectation")
    if expected == -signal.SIGKILL:
        record = decode(read_regular(item["folder"] / "KILL_POINT.json"))
        need(record["point"] == item["case"]["point"] and record["pid"] == process.pid, "actual frozen SIGKILL boundary")
    else:
        result = decode(read_regular(item["folder"] / ("RESULT_" + item["phase"] + ".json")))
        need(result["passed"], "child reported qualification failure")
    return receipt


def run_qualification(review_path):
    wall0 = time.monotonic()
    reviewed(review_path)
    run = PREPARATION / "run_v1"
    run.mkdir(exist_ok=False, mode=0o700)
    write_once(run / "STARTED.json", canonical({"review": file_pin(review_path),
               "source_freeze": file_pin(PREPARATION / "SOURCE_FROZEN.json"),
               "protocol": file_pin(PREPARATION / "PROTOCOL_FROZEN.json"), "cases": len(CASES),
               "all_scientific_models_preexisting": True, "one_qualification_run": True}))
    entries, completed = [], []
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (118, 120))
    def deadline(signum, frame):
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.alarm(2)
        raise TimeoutError("whole qualification wall deadline")
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(178)
    def launch(case, phase):
        need(total_cpu() < 116 and time.monotonic() - wall0 < 176, "frozen aggregate execution budget")
        cap = min(8, max(1, int((116 - total_cpu()) / 3)))
        item = start_process(case, phase, run, review_path, cap)
        entries.append(item)
        return item
    try:
        for case in CASES:
            collect_process(launch(case, "start"), entries, wall0)
            if case["kind"] == "parallel_cas":
                races = [launch(case, phase) for phase in ["race_a", "race_b"]]
                for item in races:
                    collect_process(item, entries, wall0)
                collect_process(launch(case, "recover"), entries, wall0)
            elif case.get("restart"):
                collect_process(launch(case, "recover"), entries, wall0)
            completed.append(case["id"])
        result = summarize_run(run, entries, completed, wall0)
        write_once(run / "RESULT.json", canonical(result))
    except BaseException as error:
        terminate_entries(entries)
        for item in entries:
            if item["process"].returncode is None:
                try:
                    collect_process(item, entries, wall0, enforce_budget=False)
                except BaseException:
                    pass
        write_once(run / "FAILED.json", canonical({"type": type(error).__name__, "message": str(error),
            "traceback": traceback.format_exc(), "completed_cases": completed,
            "CPU_seconds_before_failure_report": total_cpu(), "wall_seconds": time.monotonic() - wall0,
            "automatic_qualification_retry": False, "partial_evidence_retained": True}))
        raise
    finally:
        signal.alarm(0)
    print(json.dumps({"status": result["status"], "cases": len(completed),
                      "CPU_seconds": result["CPU_seconds_before_final_report"],
                      "wall_seconds": result["wall_seconds_before_final_report"]}))
    return 0


def summarize_run(run, entries, completed, wall0):
    need(len(completed) == len(CASES), "all frozen qualification cases completed")
    spec = decode(read_regular(PREPARATION / "PROFILE_FROZEN.json"))
    input_pins = [*spec["core_sources"].values(), *spec["models"].values(), *spec["evidence"].values(),
                  *spec["actor_identity"]["sources"].values(), spec["numeric_profile"],
                  spec["native_elf"], spec["native_profile"]]
    for pin in input_pins:
        checked(pin)
    real = []
    for case in CASES:
        if case["kind"] == "real":
            row = decode(read_regular(run / "cases" / case["id"] / "RESULT_start.json"))["result"]
            need(row["status"] == "PASS_REAL_REJECTION", "all real bad candidates rejected")
            decision = row["decision"]
            real.append({"arm": case["arm"], "original_selection_reasons": decision["original_selection_reasons"],
                         "R4_passed": decision["guard"]["original_R4_passed"],
                         "required_path_failure_count": decision["validation_required_path_failure_count"],
                         "structural_failed_cases": decision["validation_structural_failed_cases"],
                         "NDU_price_status": decision["NDU_price_status"], "accepted": False})
    call_files = sorted(run.glob("cases/*/owner/requests/*/*/call_patch/CALL.json"))
    calls = [{"pin": file_pin(path), **decode(read_regular(path))} for path in call_files]
    intents = sorted(run.glob("cases/*/owner/requests/*/*/NATIVE_INTENT.json"))
    unknown = [file_pin(path) for path in intents if not (path.parent / "call_patch/CALL.json").exists()]
    output_pins = [{"relative_path": str(path.relative_to(run)), **{k: v for k, v in file_pin(path).items() if k != "path"}}
                   for path in sorted(run.rglob("*")) if path.is_file()]
    write_once(run / "OUTPUTS_BEFORE_RESULT.json", canonical({"files": output_pins}))
    return {"schema": "hepta.research-f64-owner.qualification-result.v1",
        "status": "QUALIFICATION_COMPLETED", "frozen_cases": len(CASES), "completed_cases": completed,
        "real_bad_candidates": real, "real_quality_accepted": False,
        "synthetic_transaction_qualification_only": True, "production_publications": 0, "MCP_registration_changes": 0,
        "new_scientific_candidates": 0, "Actor_calls": 0, "fit_calls": 0, "DP_recomputations": 0,
        "native_completed_call_receipts": calls, "native_intents_without_completed_call_receipt": unknown,
        "unrecorded_native_completion_inferred": False, "all_original_input_pins_still_match": True,
        "input_pins_rechecked": len(input_pins), "process_receipts": [item["receipt"] for item in entries],
        "CPU_seconds_before_final_report": total_cpu(), "wall_seconds_before_final_report": time.monotonic() - wall0,
        "peak_controller_rss_KiB": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "peak_child_rss_KiB": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
        "outer_call_receipt_needed_for_cost_through_exit": True, "automatic_qualification_retry": False,
        "profile": file_pin(PREPARATION / "PROFILE_FROZEN.json"),
        "source_freeze": file_pin(PREPARATION / "SOURCE_FROZEN.json"),
        "protocol": file_pin(PREPARATION / "PROTOCOL_FROZEN.json")}


def main():
    os.umask(0o077)
    sys.dont_write_bytecode = True
    sys.set_int_max_str_digits(50000)
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--prepare", action="store_true")
    modes.add_argument("--run", action="store_true")
    modes.add_argument("--child", choices=[case["id"] for case in CASES])
    parser.add_argument("--phase", choices=["start", "recover", "race_a", "race_b"], default="start")
    parser.add_argument("--review", type=Path)
    parser.add_argument("--cpu-limit", type=int, default=8)
    args = parser.parse_args()
    if args.prepare:
        prepare_only()
        return 0
    need(args.review is not None, "explicit root review required for native and fault execution")
    if args.child:
        return child_main(args)
    return run_qualification(args.review)


if __name__ == "__main__":
    raise SystemExit(main())
