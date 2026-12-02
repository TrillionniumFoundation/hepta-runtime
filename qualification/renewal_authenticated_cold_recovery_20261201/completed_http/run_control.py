# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One public F32 completed-transaction HTTP cold-reconcile control; no crash-position claim."""
import importlib.util
import json
import os
from pathlib import Path
import resource
import secrets
import struct
import sys
import time

import control_support as C


def fixture():
    header = C.encoded({
        "readout.weight": dict(dtype="F32", shape=[2, 2], data_offsets=[0, 16]),
        "readout.bias": dict(dtype="F32", shape=[2], data_offsets=[16, 24]),
        "physics": dict(dtype="F64", shape=[1], data_offsets=[24, 32])}).rstrip(b"\n")
    header += b" " * (-len(header) % 8)
    weights, bias = struct.pack("<4f", 1, 0, 0, 1), struct.pack("<2f", 0.5, -0.5)
    raw = struct.pack("<Q", len(header)) + header + weights + bias + struct.pack("<d", 0.25)
    at = 8 + len(header)
    candidate = raw[:at] + struct.pack("<f", 2) + raw[at + 4:]
    scope = dict(weight_tensor="readout.weight", weight_payload_sha256=C.digest(weights),
        bias_tensor="readout.bias", bias_payload_sha256=C.digest(bias), outputs=2, columns=2)
    guard = dict(edits=[dict(index=0, expected_hex="0000803f", replacement_hex="00000040")],
        inputs=[[1.0, 2.0]], bias=[0.5, -0.5], objective=dict(kind="squared_error", targets=[[2.5, 1.5]]),
        minimum_gain=0.0, constraints=[], maximum_update_l2_norm=1.0)
    return raw, candidate, scope, guard


def checked_artifact(root, record, expected):
    path = Path(record["artifact_path"])
    C.require(path.is_absolute() and path.is_relative_to(root / "state/weight-artifacts-v1"),
              "returned artifact outside owned state")
    raw = C.read(path, dict(bytes=len(expected), sha256=C.digest(expected)), cap=65536)
    C.require(raw == expected and record["sha256"] == C.digest(expected), "actual artifact bytes")
    return dict(bytes=len(raw), sha256=C.digest(raw), artifact_id=record["artifact_id"])


def main():
    C.require(len(sys.argv) == 4 and sys.dont_write_bytecode, "fixed -B entry arguments")
    request_path, request_sha, protocol_sha = sys.argv[1:]
    here = Path(__file__).resolve().parent
    raw = C.read(request_path, cap=65536)
    C.require(C.digest(raw) == request_sha, "whole request SHA")
    request = json.loads(raw)
    C.checked_request(request, here, protocol_sha)
    protocol_raw = C.read(here / "PROTOCOL.json", cap=65536)
    C.require(C.digest(protocol_raw) == protocol_sha, "whole protocol SHA")
    p = json.loads(protocol_raw)
    C.require(p["status"] == "SEALED_FOR_ONE_PUBLIC_COMPLETED_COLD_RECONCILE", "DRAFT refuses execution")
    for name, pin in p["source_files"].items():
        C.read(here / name, pin, cap=131072)
    C.read(request["runtime"], p["runtime"], cap=32 << 20)
    resource.setrlimit(resource.RLIMIT_CPU, (45, 50))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    root = Path(request["output"]) / "control"
    root.mkdir(mode=0o700)
    for name in ("workspace", "state", "fence", "credentials"):
        (root / name).mkdir(mode=0o700)
    C.put(root / "REQUEST.json", raw)
    C.put(root / "PROTOCOL.json", protocol_raw)
    spec = importlib.util.spec_from_file_location("_qualified_cold_owner", here / "vendor/owned_process.py")
    owner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(owner)
    owner.become_subreaper()
    budget = C.Budget(cpu=45, wall=150)
    original, expected_candidate, scope, guard = fixture()
    C.require(dict(bytes=len(original), sha256=C.digest(original)) == p["fixture"]["original"], "fixed public fixture")
    C.require(dict(bytes=len(expected_candidate), sha256=C.digest(expected_candidate)) == p["fixture"]["candidate"], "fixed fixture candidate")
    source = root / "workspace/original.safetensors"
    C.put(source, original)
    C.save(root / "FIXTURE.json", dict(original=p["fixture"]["original"], candidate=p["fixture"]["candidate"],
        readout=scope, request=guard, protected_physics_f64=0.25))
    policy = dict(state_dir=str(root / "state"), controller_workspace_roots=[str(root / "workspace")],
        hosts={"denied": dict(ssh_target="never-connect-public-cold-control",
            remote_state_dir=str(root / "no-remote"), allow_execute=False, allow_pty=False,
            allow_write=False, allow_job_network=False)})
    policy_path = root / "POLICY.json"
    C.save(policy_path, policy)
    C.put(root / "fence/.owner.lock", b"")
    C.save(root / "fence/.owner.json", dict(schema="hepta-effect-owner-fence-v1", owner="v4",
        epoch=1, phase="admitting", state_root=str(root / "state"), predecessor_state_root=None))
    tokens = {label: secrets.token_hex(32) for label in ("A", "B")}
    C.require(tokens["A"] != tokens["B"], "whole control refusal on credential collision; no redraw")
    for label, token in tokens.items():
        C.put(root / f"credentials/{label}.token", token.encode())
    report = dict(schema="hepta-public-completed-http-cold-reconcile-v1", status="STARTED", servers=[],
        protocol_sha256=protocol_sha, source_commit=p["runtime_source_commit"], root_elf=p["runtime"],
        stages=[], gates={}, work=dict(rpc_submissions_attempted=0, rpc_responses_completed=0,
            tool_calls_attempted=0, tool_calls_completed=0, denials_observed=0,
            original_checkpoints=0, original_graphs=0, original_models=0, graph_builds=0, DP_calls=0,
            solver_calls=0, full_model_calls=0, public_roundtrips_attempted=0, public_roundtrips_completed=0,
            public_f32_recoveries_attempted=0, public_f32_recoveries_completed=0,
            credential_entropy_calls=2, scientific_entropy_calls=0))
    servers = C.Servers(root / "servers", request["runtime"], policy_path, root / "fence", owner, budget, report)

    def stage(name):
        report["stages"].append(name)
        C.save(root / (f"PREFIX_{len(report['stages']):02d}.json"), report)

    error = None
    try:
        stage("before_initial_server")
        client = servers.start("A_initial", root / "credentials/A.token", tokens["A"], report["work"])
        opened = client.call("rea_model_session_open", dict(path=str(source), expected_sha256=C.digest(original)))
        C.save(root / "OPENED.json", opened)
        params = dict(session_id=opened["session_id"], parent_sha256=C.digest(original), readout=scope)
        prepared = client.call("rea_model_session_weight", dict(params, operation=dict(kind="f32_prepare", request=guard)))
        C.save(root / "PREPARED.json", prepared)
        journal = prepared["result"]["journal_id"]
        C.require(prepared["result"]["expected_candidate_sha256"] == C.digest(expected_candidate), "prepared candidate SHA")
        report["work"]["public_roundtrips_attempted"] += 1
        stage("before_unique_roundtrip")
        completed = client.call("rea_model_session_weight", dict(params,
            operation=dict(kind="f32_roundtrip", request=guard, expected_journal_id=journal)))
        C.save(root / "COMPLETED.json", completed)
        report["work"]["public_roundtrips_completed"] += 1
        result = completed["result"]
        C.require(result["research_roundtrip_verified"] is True and result["guard"]["accepted"] is True,
                  "complete public roundtrip required before cold transition")
        C.require(completed["credential_metadata_resume"] is True, "verified HTTP credential scope")
        C.require(result["new_request"]["forward"]["outputs"] == [[1.5, 1.5]], "fresh restored fixture readout")
        candidate_pin = checked_artifact(root, result["candidate"], expected_candidate)
        inverse_pin = checked_artifact(root, result["restoration"], original)
        C.require(C.read(source, cap=65536) == original, "public source changed")
        report["gates"].update(complete_roundtrip_before_stop=True, full_candidate_bytes=True, full_inverse_bytes=True)
        report["artifact_pins"] = dict(candidate=candidate_pin, inverse=inverse_pin)
        recover = dict(params, operation=dict(kind="f32_recover", journal_id=journal,
            expected_candidate_sha256=C.digest(expected_candidate), candidate_artifact_id=result["candidate"]["artifact_id"]))
        C.save(root / "FROZEN_RECOVER_REQUEST.json", recover)
        servers.stop()
        before = C.retained_inventory(root / "state")
        C.save(root / "RETAINED_BEFORE_COLD.json", before)
        source.unlink()
        fd = os.open(source.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        stage("complete_writer_reaped_source_path_deleted")
        foreign = servers.start("B_foreign", root / "credentials/B.token", tokens["B"], report["work"])
        C.save(root / "FOREIGN_REFUSAL.json", foreign.call("rea_model_session_weight", recover, denied=True))
        servers.stop()
        C.require(C.retained_inventory(root / "state") == before, "foreign request modified retained state")
        report["gates"]["foreign_credential_refused_without_retained_change"] = True
        stage("foreign_writer_reaped")
        resumed = servers.start("A_cold", root / "credentials/A.token", tokens["A"], report["work"])
        for index in (1, 2):
            report["work"]["public_f32_recoveries_attempted"] += 1
            stage(f"before_same_credential_recovery_{index}")
            restored = resumed.call("rea_model_session_weight", recover)
            C.save(root / f"RECOVERED_{index}.json", restored)
            report["work"]["public_f32_recoveries_completed"] += 1
            value = restored["result"]
            C.require(restored["session_authority_sha256"] == completed["session_authority_sha256"], "authority changed after restart")
            C.require(value["restoration_verified"] is True and value["original_completion_present"] is True,
                      "complete original intent not recovered")
            C.require(value["restored_head_forward_allowance"] == 1
                      and value["new_request"]["forward"]["outputs"] == [[1.5, 1.5]],
                      "one fresh restored fixture readout")
            for key in ("original_source_path_opened", "parent_forward_replayed", "candidate_forward_replayed", "new_candidate_published", "original_guard_records_modified"):
                C.require(value[key] is False, "forbidden recovery behavior " + key)
            C.require(checked_artifact(root, value["restoration"], original) == inverse_pin, "inverse artifact identity changed")
            C.require(not source.exists(), "source path was reconstructed")
        servers.stop()
        after = C.retained_inventory(root / "state")
        C.save(root / "RETAINED_AFTER_COLD.json", after)
        C.require(after == before, "reconciliation altered retained artifacts or original journal")
        C.require(report["work"]["tool_calls_attempted"] == 6, "fixed six tool submissions")
        C.require(report["work"]["tool_calls_completed"] == 5
                  and report["work"]["denials_observed"] == 1, "fixed success/refusal sequence")
        report["gates"].update(same_credential_new_process_authority_equal=True,
            original_completed_journal_reconciled=True, duplicate_recovery_stable_artifact_identity=True,
            source_path_still_absent=True, all_retained_bytes_unchanged=True, all_three_servers_reaped=True)
        report["work"]["public_small_readouts_source_bound_on_complete"] = 5
        budget.check()
        report["status"] = "COMPLETE"
    except BaseException as exc:
        error = dict(type=type(exc).__name__, message_sha256=C.digest(str(exc).encode()))
        report["status"] = "FAILED_OR_UNKNOWN"
    finally:
        try:
            servers.stop()
        except BaseException as exc:
            report["cleanup_error"] = dict(type=type(exc).__name__, message_sha256=C.digest(str(exc).encode()))
        report.update(error=error, measured_prefix=budget.observe(), cleanup_certain=servers.clean and owner.no_children(),
            scope="Completed public F32 transaction; workspace source absent, retained session snapshot required",
            public_small_readout_calls_planned=5,
            interrupted_publication_undo_qualified=False, fixed_b_cold_recovery_qualified=False,
            abrupt_process_crash_qualified=False, terminated_after_completed_transaction=True,
            live_rollback_qualified=False, full_model_quality_verified=False, production_adoption=False,
            automatic_retry=False, math_or_runtime_source_changed=False)
        C.save(root / "RESULT.json", report)
    if report["status"] != "COMPLETE" or report["cleanup_certain"] is not True:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
