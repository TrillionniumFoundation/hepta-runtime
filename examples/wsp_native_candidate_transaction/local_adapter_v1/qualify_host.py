"""Fixed host-only admission/journal qualification, never a scientific PASS.

All data are tiny synthetic bytes and manifests. A deliberately mocked operator
profile is used only to exercise read-only duplicate/query dispatch. The real
backend is never imported; original native qualification is not repeated.
"""
import argparse
import copy
import os
from pathlib import Path
import sys
import time
import adapter
from journal import Journal
from pipeline import COMPONENTS, validate_pipeline
from registry import load_profile, effect_admission
from request_contract import PROFILE, SCHEMA, RECIPES, envelope, bind_to_profile
from support import (Conflict, Indeterminate, NotReady, canonical, digest, need,
                     open_dir, parse, sha, write_new_at)

EXPECTED = (
    "strict_patch_envelope", "reject_duplicate_key", "reject_caller_metric", "reject_caller_owner",
    "reject_training", "reject_objective_disagreement", "reject_scope_binding", "reject_unregistered_recipe",
    "complete_toy_pipeline_binding", "reject_missing_pipeline_component", "reject_missing_pipeline_proof",
    "reject_typed_na_substitution", "reject_generation_change", "reject_pipeline_authority",
    "not_ready_profile_refuses", "exact_effect_admission", "reject_different_admitted_request",
    "first_request_claim", "same_incomplete_request_no_dispatch", "different_request_bytes_conflict",
    "complete_journal_readback", "duplicate_handler_zero_backend", "query_handler_read_only",
    "missing_terminal_indeterminate", "altered_member_indeterminate", "symlink_member_indeterminate",
    "claim_without_request_indeterminate", "wrong_query_identity_indeterminate",
)


def _toy_profile():
    identity = {name: sha(name.encode()) for name in ("code_sha256", "tensor_map_sha256",
        "data_manifest_sha256", "objective_sha256", "dependency_manifest_sha256")}
    goal = identity["objective_sha256"]
    recipe = {"kind": "Q26", "goal_sha256": goal,
              "parent_triplet": [sha(b"parent"), sha(b"canonical"), sha(b"payload")], "identity": identity}
    profile = {"session_id": "ws_" + "1" * 24, "profile_sha256": sha(b"toy profile"),
        "registry_sha256": sha(b"toy registry"), "pipeline_sha256": sha(b"toy pipeline"),
        "adapter_protocol_sha256": sha(b"toy adapter"), "input_binding_sha256": sha(b"toy input"),
        "registry": {"recipes": {RECIPES[0]: recipe}},
        "identity": {"scope": "synthetic control fixture only", "profile_sha256": sha(b"toy profile")}}
    request = {"session_id": profile["session_id"], "request_id": sha(b"toy request id"), "op": "patch",
        "params": {"schema": SCHEMA, "profile_id": PROFILE, "registry_sha256": profile["registry_sha256"],
            "recipe_id": RECIPES[0], "input_binding_sha256": profile["input_binding_sha256"],
            "parent_artifact_sha256": recipe["parent_triplet"][0], "expected_goal_sha256": goal,
            "identity": identity, "feature_pipeline_manifest_sha256": profile["pipeline_sha256"],
            "training": {"policy": "inference_only"}}}
    return profile, request


def _toy_pipeline():
    proofs = {k: ("synthetic proof: " + k).encode() for k in ("parent", "code", "config", "runtime", "archive")}
    worlds = [{"world_id": "toy/" + str(i), "states": 1, "H_sha256": sha(bytes([i]))} for i in range(2)]
    inp = {"world_identity_sha256": sha(b"worlds"), "snapshot_archive_sha256": sha(b"snapshot"),
           "value_semantics": "toy, no actual graph"}
    gen = {"source_snapshot_sha256": inp["snapshot_archive_sha256"],
           "numeric_profile_sha256": sha(proofs["runtime"]), "H_worlds_sha256": sha(canonical(worlds))}
    gen["generation_id"] = sha(canonical(gen))
    components = {}
    def component(name, kind, binding, roles):
        components[name] = {"kind": kind, "binding": binding,
                            "binding_sha256": sha(canonical(binding)), "proof_roles": roles}
    component("weights", "complete_checkpoint_conservative_identity",
              {"artifact_sha256": sha(proofs["parent"]), "canonical_sha256": sha(b"toy canonical")}, ["parent"])
    for name in ("encoder", "preprocessor", "projection"):
        component(name, "reviewed_code_and_configuration",
            {"code_manifest_sha256": sha(canonical({k: sha(proofs[k]) for k in ("code", "config")})),
             "configuration_sha256": sha(proofs["config"]), "semantics": "mock control claim, not actual provenance"},
            ["code", "config"])
    component("tokenizer", "typed_not_applicable",
        {"reason": "numeric_causal_state_without_text_tokenization", "source_contract_sha256": sha(proofs["code"])}, ["code"])
    component("features", "retained_full_hidden_bytes", {"dtype": "binary64_little_endian", "width": 49, "worlds": worlds}, ["archive"])
    component("input_world_law", "fixed_world_law_and_causal_state_manifest", inp, ["archive"])
    component("numeric_profile", "retained_complete_runtime_profile",
        {"retained_runtime_sha256": sha(proofs["runtime"]), "original_execution_archive_sha256": sha(proofs["archive"])},
        ["runtime", "archive"])
    component("generation", "immutable_retained_snapshot_generation", gen, ["archive", "runtime"])
    scope = {"scope_id": sha(b"toy scope"), "principal_uid": os.getuid(), "generation_id": gen["generation_id"]}
    pipeline = {"schema": "wsp-local-retained-feature-pipeline-v1", **scope, "components": components,
                "authority_granted": False, "scientific_truth_mode": "retained_original_execution"}
    review = {"feature_pipeline_sha256": sha(canonical(pipeline)), "claims_reviewed": True,
              "not_a_signature": True, "reviewed_components": list(COMPONENTS), "typed_na_claims": ["tokenizer"]}
    return pipeline, scope, proofs, review


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    os.umask(0o077)
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    outfd = open_dir(str(args.output), private=True)
    results = []
    started = time.monotonic()
    def record(name, fn, expected=None):
        need(name == EXPECTED[len(results)], "FROZEN_CONTROL_CHECK_ORDER")
        observed = None
        try:
            fn()
        except BaseException as error:
            if expected is None or not isinstance(error, expected):
                raise
            observed = type(error).__name__
        else:
            need(expected is None, "EXPECTED_REFUSAL_WAS_ACCEPTED")
        results.append({"name": name, "passed": True, "expected_exception": observed,
                        "synthetic_control_only": True})
        write_new_at(outfd, "CHECK_" + str(len(results)).zfill(2) + ".json", canonical(results[-1]))
    try:
        profile, request = _toy_profile()
        raw = canonical(request)
        record("strict_patch_envelope", lambda: bind_to_profile(envelope(raw), profile))
        record("reject_duplicate_key", lambda: envelope(b'{"op":"patch","op":"query"}'), ValueError)
        for name, key, value in (("reject_caller_metric", "metric", 100), ("reject_caller_owner", "owner", "PASS")):
            bad = copy.deepcopy(request); bad["params"][key] = value
            record(name, lambda b=bad: envelope(canonical(b)), ValueError)
        bad = copy.deepcopy(request); bad["params"]["training"]["policy"] = "train"
        record("reject_training", lambda: envelope(canonical(bad)), ValueError)
        bad = copy.deepcopy(request); bad["params"]["expected_goal_sha256"] = sha(b"different goal")
        record("reject_objective_disagreement", lambda: envelope(canonical(bad)), ValueError)
        wrong = dict(profile, session_id="ws_" + "2" * 24)
        record("reject_scope_binding", lambda: bind_to_profile(envelope(raw), wrong), ValueError)
        bad = copy.deepcopy(request); bad["params"]["recipe_id"] = "arbitrary_live_checkpoint"
        record("reject_unregistered_recipe", lambda: envelope(canonical(bad)), ValueError)
        pipeline, scope, proofs, review = _toy_pipeline()
        def pipecheck(p, pf=proofs):
            return validate_pipeline(p, sha(canonical(p)), scope, pf,
                                     dict(review, feature_pipeline_sha256=sha(canonical(p))))
        record("complete_toy_pipeline_binding", lambda: pipecheck(pipeline))
        bad = copy.deepcopy(pipeline); del bad["components"]["tokenizer"]
        record("reject_missing_pipeline_component", lambda: pipecheck(bad), ValueError)
        record("reject_missing_pipeline_proof", lambda: pipecheck(pipeline, {k: v for k, v in proofs.items() if k != "code"}), NotReady)
        bad = copy.deepcopy(pipeline); bad["components"]["tokenizer"]["kind"] = "not_needed"
        record("reject_typed_na_substitution", lambda: pipecheck(bad), ValueError)
        bad = copy.deepcopy(pipeline); bad["generation_id"] = sha(b"different generation")
        record("reject_generation_change", lambda: pipecheck(bad), ValueError)
        bad = copy.deepcopy(pipeline); bad["authority_granted"] = True
        record("reject_pipeline_authority", lambda: pipecheck(bad), ValueError)
        pending = {"schema": "wsp-local-hia-operator-profile-v1", "profile_id": PROFILE,
            "status": "NOT_READY", "unresolved": ["unreviewed source proof"], "session_id": profile["session_id"],
            "scope": {}, "paths": {}, "files": {}, "training": {"policy": "inference_only"}, "production_eligible": False}
        pending_raw = canonical(pending); write_new_at(outfd, "NOT_READY_PROFILE.json", pending_raw)
        record("not_ready_profile_refuses", lambda: load_profile(str(args.output / "NOT_READY_PROFILE.json"), sha(pending_raw)), NotReady)
        admission = {"schema": "wsp-local-hia-effect-admission-v1", "request_sha256": sha(raw),
            "profile_sha256": profile["profile_sha256"], "adapter_protocol_sha256": profile["adapter_protocol_sha256"],
            "effect": "one_isolated_retained_transaction", "native_hard_cap": {"controller": 11, "patch": 2},
            "retry": 0, "production_eligible": False}
        admission_raw = canonical(admission); write_new_at(outfd, "TOY_ADMISSION.json", admission_raw)
        adm_path = str(args.output / "TOY_ADMISSION.json")
        record("exact_effect_admission", lambda: effect_admission(adm_path, sha(admission_raw), envelope(raw), profile))
        record("reject_different_admitted_request", lambda: effect_admission(adm_path, sha(admission_raw),
            dict(envelope(raw), raw_sha256=sha(b"different request")), profile), ValueError)
        journal_root = args.output / "journal"; journal_root.mkdir(mode=0o700)
        profile["paths"] = {"journal_root": str(journal_root)}
        def new_journal(rid=request["request_id"]):
            return Journal(str(journal_root), request["session_id"], rid)
        j = new_journal()
        record("first_request_claim", lambda: need(j.reserve(raw, profile["identity"]) is True, "CLAIM"))
        j.close()
        def incomplete():
            q = new_journal()
            try:
                need(q.reserve(raw, profile["identity"]) is False, "DUPLICATE_MAY_NOT_EXECUTE")
                q.read_complete(sha(raw), profile["identity"])
            finally:
                q.close()
        record("same_incomplete_request_no_dispatch", incomplete, Indeterminate)
        def conflict():
            q = new_journal()
            try: q.reserve(raw + b"\n", profile["identity"])
            finally: q.close()
        record("different_request_bytes_conflict", conflict, Conflict)
        j = new_journal(); need(j.reserve(raw, profile["identity"]) is False, "ORIGINAL_CLAIM_REUSE_FOR_CONTROL_FIXTURE")
        j.event("SYNTHETIC_HOST_ONLY", {"not_a_native_or_scientific_result": True})
        j.write("TOY_DATA.bin", b"original synthetic bytes")
        toy_result = {"schema": "explicit-synthetic-host-result", "scientific_pass": False}
        record("complete_journal_readback", lambda: need(j.finish(toy_result)["result"] == toy_result, "FULL_READBACK"))
        j.close()
        original_loader = adapter.load_profile
        adapter.load_profile = lambda *_: profile
        try:
            need("backend" not in sys.modules, "NATIVE_BACKEND_NEVER_IMPORTED")
            record("duplicate_handler_zero_backend", lambda: need(adapter.handle(raw, "mock", "mock", adm_path,
                sha(admission_raw))["native_dispatched_by_this_call"] is False and "backend" not in sys.modules, "DUPLICATE_DISPATCH"))
            query = {"session_id": request["session_id"], "request_id": sha(b"query id"), "op": "query",
                "params": {"schema": SCHEMA, "profile_id": PROFILE, "registry_sha256": profile["registry_sha256"],
                    "target_request_id": request["request_id"], "expected_request_sha256": sha(raw)}}
            def query_read_only():
                before = {str(p.relative_to(journal_root)): p.read_bytes() for p in journal_root.rglob("*") if p.is_file()}
                value = adapter.handle(canonical(query), "mock", "mock")
                after = {str(p.relative_to(journal_root)): p.read_bytes() for p in journal_root.rglob("*") if p.is_file()}
                need(value["native_dispatched_by_this_call"] is False and before == after and "backend" not in sys.modules,
                     "QUERY_MUST_ONLY_READ")
            record("query_handler_read_only", query_read_only)
        finally:
            adapter.load_profile = original_loader
        root = journal_root / request["session_id"] / request["request_id"]
        def read_original(identity=profile["identity"]):
            q = new_journal()
            try: return q.read_complete(sha(raw), identity)
            finally: q.close()
        terminal = (root / "COMPLETE.json").read_bytes(); (root / "COMPLETE.json").unlink()
        record("missing_terminal_indeterminate", read_original, Indeterminate)
        (root / "COMPLETE.json").write_bytes(terminal)
        original = (root / "TOY_DATA.bin").read_bytes(); (root / "TOY_DATA.bin").write_bytes(b"altered")
        record("altered_member_indeterminate", read_original, Indeterminate)
        (root / "TOY_DATA.bin").unlink(); (root / "TOY_DATA.bin").symlink_to(args.output / "TOY_ADMISSION.json")
        record("symlink_member_indeterminate", read_original, Indeterminate)
        (root / "TOY_DATA.bin").unlink(); (root / "TOY_DATA.bin").write_bytes(original)
        empty_id = sha(b"empty crash claim"); (journal_root / request["session_id"] / empty_id).mkdir(mode=0o700)
        def empty_claim():
            q = new_journal(empty_id)
            try: q.reserve(b"missing original request", profile["identity"])
            finally: q.close()
        record("claim_without_request_indeterminate", empty_claim, Indeterminate)
        record("wrong_query_identity_indeterminate", lambda: read_original({"scope": "different"}), Indeterminate)
        need(tuple(x["name"] for x in results) == EXPECTED and len(results) == 28, "ALL_FROZEN_CHECKS")
        need(not {"backend", "ctypes", "numpy", "scipy", "native_ledger", "api", "controller"} & set(sys.modules),
             "HOST_ONLY_IMPORT_BOUNDARY")
        result = {"schema": "wsp-local-hia-host-boundary-qualification-v1", "status": "PASS",
            "checks": results, "count": len(results), "native_calls": 0, "model_calls": 0, "solver_calls": 0,
            "original_checkpoint_decodes": 0, "original_execution_arrays_decoded": 0, "DP_calls": 0,
            "pipeline_provenance_qualification": False, "scientific_acceptance_qualification": False,
            "original_native_qualification_repeated": False, "wall_seconds": time.monotonic() - started}
        write_new_at(outfd, "RESULTS.json", canonical(result))
        print(canonical({"status": "PASS", "checks": len(results), "native_calls": 0}).decode())
    except BaseException as error:
        write_new_at(outfd, "FAILURE.json", canonical({"type": type(error).__name__, "message": str(error),
            "completed_checks": results, "native_calls": 0, "retry_permitted": False}))
        raise
    finally:
        os.close(outfd)


if __name__ == "__main__":
    main()
