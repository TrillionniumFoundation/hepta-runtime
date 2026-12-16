# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""UNEXECUTED bounded control tests; fixtures are synthetic, not live receipts.

Reads only exact public scientific source text, never imports those modules.
No provider/authentication, model, graph, DP, optimizer, native or seed calls.
Run only after root reviews this source and its frozen closure.
"""
from pathlib import Path
from types import SimpleNamespace
import argparse
import contextlib
import copy
import hashlib
import json
import os
import shutil
import tempfile
import time
import sys
import colab_input_stage
import hepta_compute_base as actual_router
import fresh32_output_contract as p
import fresh32_raw_custody as c
import fresh32_collect_gate as g
from colab_input_stage import remote_root

EXPECTED = 55


def fail_if_accept(fn):
    try:
        fn()
    except (ValueError, OSError, KeyError, TypeError):
        return
    raise AssertionError("invalid fixture unexpectedly accepted")


def check(ok):
    if not ok:
        raise AssertionError("fixture condition failed")


def intent():
    return {"requested_provider": "colab", "requested_account": "qiqian",
        "accelerator": "cpu", "timeout": 600, "colab_job_release": p.LABEL,
        "artifacts": list(p.ARTIFACTS), "source_sha256": "a" * 64,
        "private_input_files": [{"name": p.INPUT_NAME, "bytes": 1024, "sha256": "b" * 64}],
        "private_input_total_bytes": 1024, "private_input_manifest_sha256": "c" * 64}


def record():
    job = {"job_id": "00000000-0000-4000-8000-000000000001", "submit_attempts": 0,
        "state": "queued", "code_sha256": "e" * 64, "payload_sha256": "f" * 64,
        "endpoint": "fixture-owned-endpoint", "kernel_id": "fixture-kernel",
        "session_id": "00000000-0000-4000-8000-000000000002"}
    bind = {"endpoint": job["endpoint"], "kernel_id": job["kernel_id"], "profile_hash": "1" * 64}
    r = {"request_id": p.REQUEST_ID, "provider": "colab", "account": "qiqian",
        "account_identity_sha256": p.ACCOUNT_ID, "provider_request_id": p.PROVIDER_KEY,
        "provision_key": p.PROVIDER_KEY, "adapter_job_id": job["job_id"],
        "digest": "d" * 64, "intent": intent(), "execution_source": {"sha256": "e" * 64},
        "effects": {"input_stage": {"status": "confirmed"}},
        "receipts": {"submit_local": job, "bind": bind}}
    ctx = {"schema": "hepta-colab-private-input-context-v1",
        "task_id": r["request_id"], "provider_request_id": p.PROVIDER_KEY,
        "provision_key": p.PROVIDER_KEY, "account_identity_sha256": p.ACCOUNT_ID,
        "task_intent_sha256": r["digest"], "manifest_sha256": "c" * 64,
        "profile_hash": bind["profile_hash"],
        **{k: job[k] for k in ("job_id", "code_sha256", "payload_sha256", "endpoint", "kernel_id", "session_id")},
        "router_account_lock": {"path": "/fixture/lock", "device": 1, "inode": 2}}
    names = ["__directory__", "OWNER.json", p.INPUT_NAME]
    r["receipts"]["input_stage"] = {"schema": "hepta-colab-private-input-receipt-v1",
        "status": "READY_FOR_EXECUTION", "context": ctx,
        "remote_root": remote_root(p.REQUEST_ID, "c" * 64), "manifest_sha256": "c" * 64,
        "files": r["intent"]["private_input_files"], "total_bytes": 1024,
        "effects": {n: {"status": "confirmed", "write_attempts": 1} for n in names},
        "remote_effect_unknown": False, "no_kernel_execution": True, "no_remote_delete": True,
        "namespace_precondition": "exclusive owner", "atomic_conditional_PUT_claimed": False}
    return r


def put(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(data)


def obj(path, value):
    put(path, c.canonical(value))


def bundle(root, science):
    """Exact31 source text plus explicitly fictitious owner and evidence."""
    r = record()
    source = root / "inputs/extracted/source"
    source.mkdir(parents=True)
    seal_raw = (science / "SOURCE_SEAL.json").read_bytes()
    check(c.identity(seal_raw) == {"bytes": 4291, "sha256": p.SCIENCE_SEAL})
    seal = c.parse(seal_raw)
    check(set(x.name for x in science.iterdir()) == set(seal["files"]) | {"SOURCE_SEAL.json"})
    for name, pin in {**seal["files"], "SOURCE_SEAL.json": c.identity(seal_raw)}.items():
        data = (science / name).read_bytes()
        check(c.identity(data) == pin)
        put(source / name, data)
    control = root / "control"
    owner = root / "attempt"
    evidence = owner / "evidence"
    control.mkdir()
    evidence.mkdir(parents=True)
    request = {"schema": "fresh-holdout-single-phase-request-v1", "phase": "EVALUATE",
        "source_seal": c.identity(seal_raw),
        "protocol": seal["files"]["PROTOCOL_FROZEN.json"],
        "source_directory": str(source), "run_root": str(owner),
        "evidence_directory": str(evidence),
        "execution_context": {"kind": "heptacompute-colab", "production_adoption": False}}
    request_raw = c.canonical(request)
    put(control / "PHASE_REQUEST.json", request_raw)
    request_pin = c.identity(request_raw)
    workflow = {"schema": "fresh32-evaluate-workflow-terminal-v1", "request_id": p.REQUEST_ID,
        "source_seal_sha256": p.SCIENCE_SEAL, "protocol_sha256": p.SCIENCE_PROTOCOL,
        "new_attempt_allowed": False, "owner_call_attempted": True,
        "owner_call_returned": True, "owner_returncode": 1}
    owner_result = {"status": "CHILD_FAILED_OR_INDETERMINATE", "stage": "EVALUATE",
        "request": request_pin, "child_evidence_directory": str(evidence),
        "new_key_retry": False, "partial_files_retained": True,
        "child_started": True, "child_pid": 123, "reaped": True, "exit_code": 1,
        "error": "synthetic control fixture"}
    obj(control / "WORKFLOW_RESULT.json", workflow)
    obj(owner / "OWNER_RESULT.json", owner_result)
    obj(owner / "OWNER_INTENT.json", {"request": request_pin, "stage": "EVALUATE",
        "child_evidence_directory": str(evidence), "maximum_children": 1, "no_retry": True})
    obj(owner / "CHILD_STARTED.json", {"stage": "EVALUATE", "identity": {"pid": 123}})
    put(owner / "science.stdout", b"synthetic stdout\n")
    put(owner / "science.stderr", b"synthetic stderr\n")
    put(evidence / "PARTIAL_ORIGINAL.bin", bytes(range(256)))
    obj(evidence / "FAILURE.json", {"scope": "synthetic fixture only"})
    binding = {"request_id": p.REQUEST_ID, "phase": "EVALUATE",
        "source_seal_sha256": p.SCIENCE_SEAL, "protocol_sha256": p.SCIENCE_PROTOCOL,
        "managed_context": r["receipts"]["input_stage"]["context"],
        "original_owner_state": "REAPED_FAILED",
        "original_request": request_pin,
        "original_owner_result": c.identity((owner / "OWNER_RESULT.json").read_bytes()),
        "workflow_result": c.identity((control / "WORKFLOW_RESULT.json").read_bytes()),
        "new_seed_retry_allowed": False, "production_adoption": False}
    output = root / "outputs"
    artifacts = output / "artifacts"
    artifacts.mkdir(parents=True)
    scopes = [{"root": str(root / "inputs"), "prefix": "inputs", "bucket": "inputs"},
              {"root": str(control), "prefix": "control", "bucket": "control"},
              {"root": str(owner), "prefix": "attempt", "bucket": "owner"}]
    manifest, mpin = c.pack(scopes, artifacts, binding)
    receipt = {"schema": "fresh32-evaluate-raw-custody-complete-v1",
        "manifest": mpin, "tar": {k: manifest["tar"][k] for k in ("bytes", "sha256")},
        "binding": binding, "original_member_count": manifest["member_count"],
        "all64_static_artifacts_declared": True, "custody_complete": True,
        "scientific_success": False, "science_failure_originals_preserved": True,
        "reseed_allowed": False}
    obj(artifacts / p.RECEIPT, receipt)
    job = r["receipts"]["submit_local"]
    attest = {"schema": "hepta-colab-input-attestation-v1", "request_id": p.REQUEST_ID,
        "intent_sha256": r["digest"], "manifest_sha256": "c" * 64,
        "remote_root": remote_root(p.REQUEST_ID, "c" * 64),
        "files": r["intent"]["private_input_files"], "all_file_bytes_verified": True,
        "before_task_execution": True, "exclusive_namespace_required": True,
        **{k: job[k] for k in ("job_id", "payload_sha256", "endpoint", "kernel_id", "session_id")}}
    obj(artifacts / p.ATTESTATION, attest)
    r["outputs"] = {"directory": str(output), "files":
        [{"name": n, "path": str(artifacts / n), **c.identity((artifacts / n).read_bytes())}
         for n in p.ARTIFACTS], "logs": {}, "missing_expected_artifacts": []}
    return r, output, scopes, manifest


def successful_fixture(root, science):
    """Fictitious successful originals, with the real completed-manifest schema."""
    r, old_output, scopes, old_manifest = bundle(root, science)
    evidence = root / "attempt/evidence"
    (evidence / "FAILURE.json").unlink()
    (evidence / "PARTIAL_ORIGINAL.bin").rename(evidence / "ORIGINAL.bin")
    obj(evidence / "RESULTS.json", {"status": "SYNTHETIC_CONTROL_SUCCESS"})
    files = {p.name: c.identity(p.read_bytes()) for p in sorted(evidence.iterdir())}
    obj(evidence / "MANIFEST.json", {"files": files,
        "stored_bytes": sum(pin["bytes"] for pin in files.values())})
    obj(evidence / "COMPLETE.json", {"status": "SYNTHETIC_CONTROL_SUCCESS",
        "results": files["RESULTS.json"],
        "manifest": c.identity((evidence / "MANIFEST.json").read_bytes()),
        "scientific_acceptance_elapsed_seconds": 0, "counts": {},
        "COMPLETE_fsync_is_in_finalization_window_not_science_deadline": True})
    owner = c.parse((root / "attempt/OWNER_RESULT.json").read_bytes())
    owner.update(status="CHILD_SUCCEEDED", exit_code=0, error=None)
    obj(root / "attempt/OWNER_RESULT.json", owner)
    flow = c.parse((root / "control/WORKFLOW_RESULT.json").read_bytes())
    flow["owner_returncode"] = 0
    obj(root / "control/WORKFLOW_RESULT.json", flow)
    binding = dict(old_manifest["binding"], original_owner_state="REAPED_SUCCEEDED",
        original_owner_result=c.identity((root / "attempt/OWNER_RESULT.json").read_bytes()),
        workflow_result=c.identity((root / "control/WORKFLOW_RESULT.json").read_bytes()))
    template = c.parse((old_output / "artifacts" / p.RECEIPT).read_bytes())
    attestation = (old_output / "artifacts" / p.ATTESTATION).read_bytes()
    return r, scopes, binding, template, attestation


def repack_fixture(root, name, r, scopes, binding, template, attestation):
    # Rebuild every outer part/hash/receipt after a fixture tree mutation.
    # Thus missing-original cases cannot be rejected only by outer SHA mismatch.
    output = root / name / "outputs"
    artifacts = output / "artifacts"
    artifacts.mkdir(parents=True)
    manifest, mpin = c.pack(scopes, artifacts, binding)
    receipt = dict(template, manifest=mpin,
        tar={k: manifest["tar"][k] for k in ("bytes", "sha256")},
        binding=binding, original_member_count=manifest["member_count"],
        scientific_success=binding["original_owner_state"] == "REAPED_SUCCEEDED")
    obj(artifacts / p.RECEIPT, receipt)
    put(artifacts / p.ATTESTATION, attestation)
    rr = copy.deepcopy(r)
    rr["outputs"] = {"directory": str(output), "files":
        [{"name": n, "path": str(artifacts / n), **c.identity((artifacts / n).read_bytes())}
         for n in p.ARTIFACTS], "logs": {}, "missing_expected_artifacts": []}
    return rr, output


def no_provider_reconcile_on_bad_custody(record, directory):
    """Execute the real Router.collect release-pending branch with fake I/O.

    Only the Store locks/account observation are synthetic. The original
    retained-byte verification and new custody gate execute unchanged. This is
    a control-order test, not authenticated live account/ownership evidence.
    """
    rec = copy.deepcopy(record)
    rec["state"] = "RELEASE_PENDING"
    rec["effects"]["release"] = {"status": "started"}
    rec["receipts"]["observation"] = {"state": "succeeded",
                                     "cloud_execution_stopped": True}
    calls, events = [], []
    class FixtureStore:
        def request_lock(self, _):
            return contextlib.nullcontext()
        def account_lock(self, *_):
            return contextlib.nullcontext()
        def get(self, _):
            return rec
        def job_dir(self, _):
            return directory.parent
        def save(self, _, event):
            events.append(event)
    class FixtureRouter(actual_router.Router):
        def __init__(self):
            # No real Store, Launcher, account configuration or credentials.
            self.store = FixtureStore()
        def try_retire_absent_locked(self, *_args, **_kwargs):
            return False
        def call(self, *_args, **_kwargs):
            calls.append("provider_or_release_reconcile")
            raise AssertionError("invalid custody reached a provider call")
        def effect(self, *_args, **_kwargs):
            calls.append("provider_effect")
            raise AssertionError("invalid custody reached an effect")
    actor = FixtureRouter()
    try:
        actor.collect(p.REQUEST_ID, max_bytes=p.COLLECTION_BYTES)
    except actual_router.RouterError as exc:
        check(exc.code == "FRESH32_ORIGINAL_CUSTODY_UNCONFIRMED")
    else:
        raise AssertionError("invalid custody unexpectedly returned")
    check(calls == [] and events[-1]["event"] == "fresh32_original_custody_unconfirmed")


def altered(path, transform, action):
    before = path.read_bytes()
    try:
        path.write_bytes(transform(before))
        action()
    finally:
        path.write_bytes(before)


def run(science, result_path):
    began = time.monotonic()
    results = []
    checked_paths = {"qualify_transport.py": Path(__file__),
        "fresh32_output_contract.py": Path(p.__file__), "fresh32_raw_custody.py": Path(c.__file__),
        "fresh32_collect_gate.py": Path(g.__file__), "colab_input_router.py": Path(g.inputs.__file__),
        "colab_input_stage.py": Path(colab_input_stage.__file__),
        "hepta_compute_base.py": Path(actual_router.__file__)}
    source_before = {n: c.identity(path.read_bytes()) for n, path in checked_paths.items()}
    fatal_error = None
    def test(name, fn):
        try:
            fn()
        except BaseException as exc:
            results.append({"name": name, "status": "FAIL", "error_type": type(exc).__name__, "error": str(exc)})
            raise
        else:
            results.append({"name": name, "status": "PASS"})
    def bad_intent(name, change):
        def trial():
            i = intent()
            change(i)
            fail_if_accept(lambda: p.check_intent("colab", i))
        test(name, trial)
    try:
        test("legacy32_limit_unchanged", lambda: check(p.artifact_limit("colab", {}) == 32))
        test("legacy33_not_admitted", lambda: check(33 > p.artifact_limit("colab", {})))
        test("fresh_exact64_scope", lambda: check(p.artifact_limit("colab", intent()) == 64))
        test("wrong_request", lambda: fail_if_accept(lambda: p.check_plan("other", "colab", intent())))
        bad_intent("wrong_account", lambda i: i.update(requested_account="other"))
        bad_intent("wrong_provider", lambda i: i.update(requested_provider="kaggle"))
        bad_intent("wrong_accelerator", lambda i: i.update(accelerator="T4"))
        bad_intent("wrong_timeout", lambda i: i.update(timeout=601))
        bad_intent("artifact_subset", lambda i: i.update(artifacts=i["artifacts"][:-1]))
        bad_intent("input_name", lambda i: i["private_input_files"][0].update(name="other"))
        bad_intent("input_over8MiB", lambda i: i["private_input_files"][0].update(bytes=p.INPUT_BYTES + 1))
        bad_intent("manifest_nonhex", lambda i: i.update(private_input_manifest_sha256="z" * 64))
        test("legacy_collect1GiB", lambda: check(p.record_limit({"intent": {}}) == 1024**3))
        test("fresh_collect2GiB", lambda: check(p.record_limit(record()) == 2 * 1024**3))
        test("record_wrong_account_identity", lambda: fail_if_accept(lambda:
            p.record_limit(dict(record(), account_identity_sha256="0" * 64))))
        test("adapter_scope_matching_digest", lambda: check(p.adapter_scope(
            p.ACCOUNT_ID, p.PROVIDER_KEY, list(p.ARTIFACTS), 600, 32 * p.MIB, 8 * p.MIB)))
        test("adapter_scope_wrong_key", lambda: check(not p.adapter_scope(
            p.ACCOUNT_ID, "other", list(p.ARTIFACTS), 600, 32 * p.MIB, 8 * p.MIB)))
        test("adapter_scope_FSIZE_change_refused", lambda: check(not p.adapter_scope(
            p.ACCOUNT_ID, p.PROVIDER_KEY, list(p.ARTIFACTS), 600, 64 * p.MIB, 8 * p.MIB)))
        test("adapter_scope_output_change_refused", lambda: check(not p.adapter_scope(
            p.ACCOUNT_ID, p.PROVIDER_KEY, list(p.ARTIFACTS), 600, 32 * p.MIB, 32 * p.MIB)))
        def capacity():
            overhead = c.MAX_FILES * (512 + 511) + 1024 + 10239
            check(c.RAW_CAP == 1880 * p.MIB)
            check(c.RAW_CAP + overhead < p.PART_COUNT * p.PART_BYTES)
            check(c.RAW_CAP + overhead + c.MANIFEST_CAP + c.RECEIPT_CAP + 131072
                  + 2 * 32 * p.MIB < p.COLLECTION_BYTES)
            check(2048 * 16384 == 32 * p.MIB)
        test("integer_capacity_all_maxima", capacity)
        with tempfile.TemporaryDirectory(prefix="fresh32-custody-fixture-") as temp:
            root = Path(temp)
            r, output, scopes, manifest = bundle(root, science)
            artifacts = output / "artifacts"
            binding = manifest["binding"]
            test("raw61_roundtrip_includes_failed_partial", lambda: check(
                c.verify(artifacts)["members"] == manifest["member_count"]
                and all(x["bytes"] == 0 for x in manifest["tar"]["parts"][1:])))
            def boundary():
                d = root / "tiny-volume-boundary"; d.mkdir()
                v = c.Volumes(d, ("p0", "p1", "p2"), 512)
                v.write(b"a" * 513); v.close()
                check(v.result()["parts"][0]["bytes"] == 512
                      and v.result()["parts"][1]["bytes"] == 1
                      and v.result()["parts"][2]["bytes"] == 0)
            test("stream_crosses_exact_volume_boundary", boundary)
            test("owner_unresolved_binding_refused", lambda: fail_if_accept(lambda:
                c.bind_ok(dict(binding, original_owner_state="UNKNOWN"))))
            def symlink():
                d = root / "symlink-scope"; d.mkdir()
                (d / "link").symlink_to(root / "attempt/science.stdout")
                fail_if_accept(lambda: c.scan([{"root": str(d), "prefix": "x", "bucket": "control"}]))
            test("symlink_original_refused", symlink)
            test("path_traversal_refused", lambda: fail_if_accept(lambda: c.name_ok("../x")))
            def unknown_owner():
                path = root / "attempt/OTHER"
                put(path, b"x")
                try: fail_if_accept(lambda: c.scan(scopes))
                finally: path.unlink()
            test("unknown_owner_file_refused", unknown_owner)
            def hardlink():
                d = root / "hardlinks"; d.mkdir(); put(d / "a", b"x"); os.link(d / "a", d / "b")
                fail_if_accept(lambda: c.scan([{"root": str(d), "prefix": "x", "bucket": "control"}]))
            test("hardlink_original_refused", hardlink)
            def manifest_change(change):
                def transform(b):
                    obj = c.parse(b); change(obj); return c.canonical(obj)
                altered(artifacts / p.MANIFEST, transform,
                        lambda: fail_if_accept(lambda: c.verify(artifacts)))
            test("nonempty_tail_refused", lambda: manifest_change(
                lambda m: m["tar"]["parts"][-1].update(bytes=1)))
            test("part_content_tamper_refused", lambda: altered(artifacts / p.PARTS[0],
                lambda b: bytes([b[0] ^ 1]) + b[1:], lambda: fail_if_accept(lambda: c.verify(artifacts))))
            test("canonical_header_tamper_refused", lambda: altered(artifacts / p.PARTS[0],
                lambda b: b[:257] + b"x" + b[258:], lambda: fail_if_accept(lambda: c.verify(artifacts))))
            test("member_SHA_tamper_refused", lambda: manifest_change(
                lambda m: m["members"][0].update(sha256="0" * 64)))
            def missing():
                src = artifacts / p.PARTS[-1]; hidden = root / "hidden-part"
                src.rename(hidden)
                try: fail_if_accept(lambda: c.verify(artifacts))
                finally: hidden.rename(src)
            test("missing_empty_volume_refused", missing)
            def existing():
                d = root / "existing-output"; d.mkdir(); put(d / "p0", b"original")
                fail_if_accept(lambda: c.Volumes(d, ("p0",), 512))
                check((d / "p0").read_bytes() == b"original")
            test("create_only_preserves_existing_volume", existing)
            test("owner_state_cannot_be_guessed", lambda: fail_if_accept(lambda:
                c.bind_ok(dict(binding, original_owner_state="ABSENT_MEANS_SUCCESS"))))
            test("complete64_declared_count", lambda: check(len(p.ARTIFACTS) == 64 and
                len(set(p.ARTIFACTS)) == 64 and len(p.PARTS) == 61))
            test("managed_context_mismatch_refused", lambda: fail_if_accept(lambda:
                g.verify_collection(dict(r, digest="2" * 64), output)))
            bad = copy.deepcopy(r); bad["outputs"]["files"] = bad["outputs"]["files"][:-1]
            test("missing_formal_artifact_refused", lambda: fail_if_accept(lambda: g.verify_collection(bad, output)))
            test("reaped_failed_science_custody_complete", lambda: check(
                g.verify_collection(r, output)["original_owner"]["state"] == "REAPED_FAILED"))
            captured = {n: (root / n).read_bytes() for n in g.CAPTURE_NAMES
                        if (root / n).is_file()}
            members = {row["name"]: row for row in manifest["members"]}
            def unreaped():
                altered_capture = dict(captured)
                owner = c.parse(altered_capture[g.OWNER_MEMBER]); owner["reaped"] = False
                altered_capture[g.OWNER_MEMBER] = c.canonical(owner)
                b = dict(binding, original_owner_result=c.identity(altered_capture[g.OWNER_MEMBER]))
                fail_if_accept(lambda: g.verify_owner(b, members, altered_capture))
            test("unreaped_original_child_refused", unreaped)
            test("input_attestation_tamper_refused", lambda: altered(artifacts / p.ATTESTATION,
                lambda b: c.canonical(dict(c.parse(b), before_task_execution=False)),
                lambda: fail_if_accept(lambda: g.verify_collection(r, output))))
            test("custody_receipt_tamper_refused", lambda: altered(artifacts / p.RECEIPT,
                lambda b: c.canonical(dict(c.parse(b), reseed_allowed=True)),
                lambda: fail_if_accept(lambda: g.verify_collection(r, output))))
            def source_pin():
                altered_capture = dict(captured); altered_capture[g.SOURCE_MEMBER] += b" "
                fail_if_accept(lambda: g.verify_owner(binding, members, altered_capture))
            test("original31_source_pin_tamper_refused", source_pin)
            def success_without_results():
                altered_capture = dict(captured)
                owner = c.parse(altered_capture[g.OWNER_MEMBER])
                owner.update(status="CHILD_SUCCEEDED", exit_code=0, error=None)
                altered_capture[g.OWNER_MEMBER] = c.canonical(owner)
                flow = c.parse(altered_capture[g.WORKFLOW_MEMBER]); flow["owner_returncode"] = 0
                altered_capture[g.WORKFLOW_MEMBER] = c.canonical(flow)
                b = dict(binding, original_owner_state="REAPED_SUCCEEDED",
                    original_owner_result=c.identity(altered_capture[g.OWNER_MEMBER]),
                    workflow_result=c.identity(altered_capture[g.WORKFLOW_MEMBER]))
                fail_if_accept(lambda: g.verify_owner(b, members, altered_capture))
            test("success_requires_original_COMPLETE_RESULTS", success_without_results)
            test("legacy_collection_gate_unchanged", lambda: check(
                g.verify_collection({"intent": {}}, root / "absent") is None))
            # v2: original scientific completion authority, not only outer hashes.
            goodroot = root / "completed-scientific-fixture"
            sr, ss, sb, st, sa = successful_fixture(goodroot, science)
            gr, gd = repack_fixture(goodroot, "complete-output", sr, ss, sb, st, sa)
            test("completed_scientific_manifest_chain_exact", lambda: check(
                g.verify_collection(gr, gd)["original_owner"]["scientific_manifest_chain"]
                    ["successful_evidence_namespace_exact"] is True))
            original = goodroot / "attempt/evidence/ORIGINAL.bin"
            original_bytes = original.read_bytes()
            def missing_original():
                hidden = goodroot / "hidden-original"
                original.rename(hidden)
                try:
                    br, bd = repack_fixture(goodroot, "missing-original-output", sr, ss, sb, st, sa)
                    # Verify transport itself is self-consistent before the gate.
                    check(c.verify(bd / "artifacts")["all_original_and_volume_SHA_verified"])
                    fail_if_accept(lambda: g.verify_collection(br, bd))
                    no_provider_reconcile_on_bad_custody(br, bd)
                finally:
                    hidden.rename(original)
            test("self_consistent_outer_missing_scientific_member_refused", missing_original)
            def wrong_original():
                original.write_bytes(bytes([original_bytes[0] ^ 1]) + original_bytes[1:])
                try:
                    br, bd = repack_fixture(goodroot, "wrong-original-output", sr, ss, sb, st, sa)
                    check(c.verify(bd / "artifacts")["all_original_and_volume_SHA_verified"])
                    fail_if_accept(lambda: g.verify_collection(br, bd))
                    no_provider_reconcile_on_bad_custody(br, bd)
                finally:
                    original.write_bytes(original_bytes)
            test("self_consistent_outer_wrong_scientific_member_refused", wrong_original)
            failed_owner = c.parse((goodroot / "attempt/OWNER_RESULT.json").read_bytes())
            failed_owner.update(status="CHILD_FAILED_OR_INDETERMINATE", exit_code=1,
                                error="synthetic failure after completed originals")
            obj(goodroot / "attempt/OWNER_RESULT.json", failed_owner)
            failed_flow = c.parse((goodroot / "control/WORKFLOW_RESULT.json").read_bytes())
            failed_flow["owner_returncode"] = 1
            obj(goodroot / "control/WORKFLOW_RESULT.json", failed_flow)
            fb = dict(sb, original_owner_state="REAPED_FAILED",
                original_owner_result=c.identity((goodroot / "attempt/OWNER_RESULT.json").read_bytes()),
                workflow_result=c.identity((goodroot / "control/WORKFLOW_RESULT.json").read_bytes()))
            def failed_declared_missing():
                hidden = goodroot / "hidden-failed-original"
                original.rename(hidden)
                try:
                    br, bd = repack_fixture(goodroot, "failed-missing-original-output", sr, ss, fb, st, sa)
                    check(c.verify(bd / "artifacts")["all_original_and_volume_SHA_verified"])
                    fail_if_accept(lambda: g.verify_collection(br, bd))
                    no_provider_reconcile_on_bad_custody(br, bd)
                finally:
                    hidden.rename(original)
            test("failed_COMPLETE_cannot_hide_missing_declared_original", failed_declared_missing)
            def failed_partial():
                (goodroot / "attempt/evidence/COMPLETE.json").rename(goodroot / "held-COMPLETE")
                manifest_path = goodroot / "attempt/evidence/MANIFEST.json"
                manifest_before = manifest_path.read_bytes()
                manifest_path.write_bytes(b"{")
                try:
                    br, bd = repack_fixture(goodroot, "failed-partial-manifest-output", sr, ss, fb, st, sa)
                    actual = g.verify_collection(br, bd)
                    check(actual["original_owner"]["state"] == "REAPED_FAILED"
                          and actual["original_owner"]["scientific_manifest_chain"]
                              ["manifest_state"] == "partial_original_retained")
                finally:
                    manifest_path.write_bytes(manifest_before)
                    (goodroot / "held-COMPLETE").rename(goodroot / "attempt/evidence/COMPLETE.json")
            test("failed_unparsable_partial_manifest_preserved", failed_partial)
            def close_error():
                d = root / "close-error"; d.mkdir()
                volumes = c.Volumes(d, ("a", "b", "c"), 512)
                fds = [stream.fileno() for stream in volumes.streams]
                original_stream = volumes.streams[0]
                class Fault:
                    @property
                    def closed(self):
                        return original_stream.closed
                    def flush(self):
                        original_stream.flush()
                        raise OSError("synthetic flush error")
                    def fileno(self):
                        return original_stream.fileno()
                    def close(self):
                        original_stream.close()
                        raise OSError("synthetic close error after actual FD closure")
                volumes.streams[0] = Fault()
                fail_if_accept(volumes.close)
                check(all(stream.closed for stream in volumes.streams))
                for fd in fds:
                    try:
                        os.fstat(fd)
                    except OSError as exc:
                        check(exc.errno == 9)
                    else:
                        raise AssertionError("later real FD remained open")
            test("close_error_still_closes_all_later_real_FDs", close_error)
            test("reordered_volume_names_refused", lambda: manifest_change(
                lambda m: m["tar"]["parts"].__setitem__(slice(0, 2), m["tar"]["parts"][1::-1])))
            test("duplicate_volume_name_refused", lambda: manifest_change(
                lambda m: m["tar"]["parts"][1].update(name=m["tar"]["parts"][0]["name"])))
            test("duplicate_original_member_name_refused", lambda: manifest_change(
                lambda m: m["members"][1].update(name=m["members"][0]["name"])))
            def nonzero_padding():
                path = artifacts / p.PARTS[0]
                original_part = path.read_bytes()
                original_manifest = (artifacts / p.MANIFEST).read_bytes()
                mutated = original_part[:-1] + bytes([1])
                m = c.parse(original_manifest)
                m["tar"]["parts"][0]["sha256"] = c.identity(mutated)["sha256"]
                m["tar"]["sha256"] = c.identity(mutated)["sha256"]
                try:
                    path.write_bytes(mutated)
                    (artifacts / p.MANIFEST).write_bytes(c.canonical(m))
                    fail_if_accept(lambda: c.verify(artifacts))
                finally:
                    path.write_bytes(original_part)
                    (artifacts / p.MANIFEST).write_bytes(original_manifest)
            test("nonzero_last_padding_despite_consistent_SHA_refused", nonzero_padding)
            test("duplicate_JSON_keys_refused", lambda: fail_if_accept(
                lambda: c.parse(b'{"a":1,"a":2}')))
        check(len(results) == EXPECTED)
        status = "PASS_CONTROL_FIXTURES_ONLY"
    except BaseException as exc:
        status = "FAIL_CONTROL_FIXTURES_ONLY"
        fatal_error = {"type": type(exc).__name__, "message": str(exc)}
    source_after = {n: c.identity(path.read_bytes()) for n, path in checked_paths.items()}
    if source_after != source_before:
        status = "FAIL_CONTROL_FIXTURES_ONLY"
        fatal_error = {"type": "SourceChanged", "message": "qualified source changed during one attempt"}
    receipt = {"schema": "fresh32-large-output-control-qualification-v1",
        "status": status, "expected_checks": EXPECTED, "checks": results,
        "fatal_error": fatal_error, "source_before": source_before, "source_after": source_after,
        "python": list(sys.version_info[:3]), "affinity": sorted(os.sched_getaffinity(0)),
        "source_corpus_is_text_only": True,
        "scientific_source_seal": {"bytes": 4291, "sha256": p.SCIENCE_SEAL},
        "passed": sum(x["status"] == "PASS" for x in results),
        "wall_seconds": time.monotonic() - began,
        "synthetic_control_fixtures": True, "live_authentication_qualified": False,
        "provider_calls": 0, "scientific_imports": 0, "model_DP_solver_native_calls": 0,
        "new_seed_draws": 0, "production_deployments": 0}
    c.create(result_path, c.canonical(receipt), c.MIB)
    if status != "PASS_CONTROL_FIXTURES_ONLY":
        raise SystemExit(1)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--science-source", type=Path, required=True)
    parser.add_argument("--result", type=Path, required=True)
    args = parser.parse_args()
    run(args.science_source.resolve(), args.result.resolve())


if __name__ == "__main__":
    main()
