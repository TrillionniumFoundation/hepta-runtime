"""Metadata-only proposal and explicit reviewed activation of a local profile.

No checkpoint JSON, NPZ array, model, solver, native image or DP is decoded or
executed. Proposal status is always NOT_READY. Activation requires a separately
reviewed, exact-byte operator receipt; hashes alone do not confer authority.
"""
import argparse
import io
import os
from pathlib import Path
import zipfile
from pipeline import COMPONENTS
from registry import FIXED, GOALS, PATHS
from request_contract import PROFILE
from support import (absolute, canonical, digest, keys, need, open_dir, parse,
                     read_bound, read_file, sha, write_new_at)

HISTORICAL = {
    "original_deploy": "vendor/frozen_joint/joint_deploy.py",
    "original_task": "vendor/frozen_joint/joint_task.py",
    "original_legacy_features": "vendor/frozen_joint/legacy_task.py",
    "original_loader": "vendor/frozen_joint/run_head_edit.py",
    "original_checked_arithmetic": "vendor/frozen_joint/checked_replay.py",
    "original_planning": "vendor/planning.py",
    "original_task_protocol": "vendor/frozen_joint/joint_protocol.json",
}
RESEARCH = {
    "original_policy_class_loader": "guard_weight_compile/run_compile.py",
    "original_audit_loader": "fresh_law_audit/run_audit.py",
    "original_followup": "robust_law_followup/run_followup.py",
    "original_public_schedule": "fresh_law_audit/FRESH_SCHEDULES.json",
}


def propose(a):
    source = Path(__file__).resolve().parent
    protocol_raw = read_file(str(source / "SOURCE_PROTOCOL.json"), 262144)
    need(sha(protocol_raw) == a.protocol_sha256, "FROZEN_ADAPTER_PROTOCOL")
    protocol = parse(protocol_raw)
    for name, spec in protocol["files"].items():
        need(Path(name).name == name, "FLAT_ADAPTER_SOURCE")
        read_bound(str(source / name), spec)
    paths = {name: str(absolute(getattr(a, name))) for name in PATHS}
    proof_specs, proof_raw = {}, {}
    total_read = 0
    def proof(role, path, expected=None):
        nonlocal total_read
        path = str(absolute(str(path)))
        raw = read_file(path, 33554432)
        total_read += len(raw)
        need(total_read <= 33554432, "METADATA_PROPOSAL_TOTAL_READ_CAP")
        if expected is not None:
            need(sha(raw) == expected, "PROPOSAL_INPUT_IDENTITY:" + role)
        proof_specs[role] = {"path": path, "bytes": len(raw), "sha256": sha(raw)}
        proof_raw[role] = raw
        return raw
    roles = {
        "core_protocol": ("core_root", "SOURCE_PROTOCOL.json"),
        "wiring_protocol": ("wiring_root", "QUALIFICATION_PROTOCOL.json"),
        "input_binding": ("prepared_root", "INPUT_BINDING.json"),
        "controller_binding": ("controller_target", "BUILD_BINDING.json"),
        "controller_image": ("controller_target", "transaction.so"),
        "patch_receipt": ("patch_target", "build.json"),
        "patch_image": ("patch_target", "word_patch.so"),
    }
    for role, (directory, name) in roles.items():
        proof(role, Path(paths[directory]) / name, FIXED[role])
    qualified = parse(proof_raw["wiring_protocol"])
    binding = parse(proof_raw["input_binding"])
    pin_path = Path(paths["wiring_root"]) / "INPUT_PINS.json"
    pins = parse(proof("qualified_input_pins", pin_path, qualified["files"]["INPUT_PINS.json"]["sha256"]))
    need(binding["qualification_protocol_sha256"] == FIXED["wiring_protocol"] and
         binding["input_pins_sha256"] == sha(proof_raw["qualified_input_pins"]), "QUALIFIED_INPUT_LINEAGE")
    lineage = pins["historical_source_binding"]
    for role, rel in HISTORICAL.items():
        proof(role, Path(a.historical_sources) / rel, lineage["historical_files"][rel])
    for role, rel in RESEARCH.items():
        proof(role, Path(a.research_sources) / rel, lineage["research_files"][rel])
    for role, name in (("parent_artifact", "private/A.json.gz"),
                       ("q26_execution_archive", "private/Q26_ARCHIVE.zip"),
                       ("complete_owner_source_bundle", "private/AUTHORITY_SOURCES.zip")):
        spec = binding["prepared_private_files"][name]
        raw = proof(role, Path(paths["prepared_root"]) / name, spec["sha256"])
        need(len(raw) == spec["bytes"], "PROPOSAL_INPUT_EXTENT")
    # A single metadata member, never CANDIDATE_FORWARD.npz or model JSON.
    with zipfile.ZipFile(io.BytesIO(proof_raw["q26_execution_archive"])) as archive:
        info = archive.getinfo("private/RUNTIME_BEFORE.json")
        need(info.file_size <= 262144, "RETAINED_RUNTIME_METADATA_SIZE")
        runtime_raw = archive.read(info)
    need(sha(runtime_raw) == pins["numeric_profile"]["private_report_sha256"], "RETAINED_RUNTIME_METADATA_IDENTITY")
    out = Path(absolute(a.output)); out.mkdir(mode=0o700, exist_ok=False)
    outfd = open_dir(str(out), private=True)
    try:
        write_new_at(outfd, "RETAINED_RUNTIME_PRIVATE.json", runtime_raw)
        proof_specs["retained_numeric_profile"] = {"path": str(out / "RETAINED_RUNTIME_PRIVATE.json"),
            "bytes": len(runtime_raw), "sha256": sha(runtime_raw)}
        proof_raw["retained_numeric_profile"] = runtime_raw
        proof_specs["adapter_protocol"] = {"path": str(source / "SOURCE_PROTOCOL.json"),
            "bytes": len(protocol_raw), "sha256": sha(protocol_raw)}
        worlds = [{"world_id": w["world_id"], "states": w["states"], "H_sha256": w["snapshot_H_sha256"]}
                  for w in pins["world_identity"]]
        gen = {"source_snapshot_sha256": pins["snapshot_archive_sha256"],
               "numeric_profile_sha256": sha(runtime_raw), "H_worlds_sha256": sha(canonical(worlds))}
        gen["generation_id"] = sha(canonical(gen))
        scope = {"scope_id": digest(a.scope_id), "principal_uid": os.getuid(), "generation_id": gen["generation_id"]}
        components = {}
        def component(name, kind, body, roles):
            components[name] = {"kind": kind, "binding": body, "binding_sha256": sha(canonical(body)), "proof_roles": roles}
        parent = binding["fixtures"]["Q26"]["facts"]["parent_triplet"]
        component("weights", "complete_checkpoint_conservative_identity",
                  {"artifact_sha256": parent[0], "canonical_sha256": parent[1]}, ["parent_artifact", "input_binding"])
        code_roles = sorted(list(HISTORICAL) + list(RESEARCH) + ["parent_artifact", "complete_owner_source_bundle"])
        code_manifest = sha(canonical({k: sha(proof_raw[k]) for k in code_roles}))
        descriptions = {
            "encoder": "Complete retained parent artifact, including family, coordinates, transition tables/confusion, representation and W1/b1. No unproved encoder-subset reuse.",
            "preprocessor": "Pinned selected joint/legacy public_features: 36 numerical causal-state/public entries plus 6 drives and prior distance; fixed public schedule and source loaders bound. No text tokenization in this inference path.",
            "projection": "Original complete-forward tanh(W1 @ concat(public43,mass33,bank9)+b1), followed by bias1, width49 binary64. Context loader's checked arithmetic and original @ path are both bound and remain distinct.",
        }
        for name, description in descriptions.items():
            component(name, "reviewed_code_and_configuration", {"code_manifest_sha256": code_manifest,
                "configuration_sha256": sha(proof_raw["parent_artifact"]), "semantics": description}, code_roles)
        component("tokenizer", "typed_not_applicable", {"reason": "numeric_causal_state_without_text_tokenization",
            "source_contract_sha256": sha(proof_raw["original_legacy_features"])},
            ["original_legacy_features", "original_task", "original_deploy", "original_loader", "original_policy_class_loader"])
        component("features", "retained_full_hidden_bytes", {"dtype": "binary64_little_endian", "width": 49, "worlds": worlds},
            ["q26_execution_archive", "qualified_input_pins", "complete_owner_source_bundle"])
        component("input_world_law", "fixed_world_law_and_causal_state_manifest",
            {"world_identity_sha256": sha(canonical(pins["world_identity"])),
             "snapshot_archive_sha256": pins["snapshot_archive_sha256"],
             "value_semantics": "stored_binary64_normalized_point_graph_exact_fraction"},
            ["qualified_input_pins", "q26_execution_archive", "original_public_schedule", "complete_owner_source_bundle"])
        component("numeric_profile", "retained_complete_runtime_profile",
            {"retained_runtime_sha256": sha(runtime_raw),
             "original_execution_archive_sha256": sha(proof_raw["q26_execution_archive"])},
            ["retained_numeric_profile", "q26_execution_archive"])
        component("generation", "immutable_retained_snapshot_generation", gen,
            ["qualified_input_pins", "q26_execution_archive", "retained_numeric_profile"])
        pipeline = {"schema": "wsp-local-retained-feature-pipeline-v1", **scope, "components": components,
                    "authority_granted": False, "scientific_truth_mode": "retained_original_execution"}
        pipeline_raw = canonical(pipeline); pipeline_sha = sha(pipeline_raw)
        recipes = {}
        for recipe_id, (kind, goal) in GOALS.items():
            facts = binding["fixtures"][kind]["facts"]
            need(goal == binding["fixtures"][kind]["goal_sha256"], "REGISTERED_GOAL_IDENTITY")
            recipes[recipe_id] = {"kind": kind, "goal_sha256": goal,
                "parent_triplet": facts["parent_triplet"], "candidate_triplet": facts["candidate_triplet"],
                "allowed_support_sha256": facts["support_sha256"], "forward_patch_sha256": facts["forward_patch_sha256"],
                "inverse_patch_sha256": facts["inverse_patch_sha256"], "identity": {
                    "code_sha256": sha(canonical({"adapter_protocol": sha(protocol_raw),
                        "qualified_source_protocol": FIXED["wiring_protocol"], "core_protocol": FIXED["core_protocol"]})),
                    "tensor_map_sha256": sha(canonical({"model_schema": qualified["model_schema"],
                        "support_sha256": facts["support_sha256"]})),
                    "data_manifest_sha256": pipeline_sha, "objective_sha256": goal,
                    "dependency_manifest_sha256": sha(canonical({"fixed": FIXED,
                        "input_binding_sha256": FIXED["input_binding"], "feature_pipeline_sha256": pipeline_sha}))}}
        registry = {"schema": "wsp-local-hia-owner-registry-v1", "input_binding_sha256": FIXED["input_binding"],
            "feature_pipeline_sha256": pipeline_sha, "adapter_protocol_sha256": sha(protocol_raw), "recipes": recipes}
        registry_raw = canonical(registry)
        review = {"schema": "wsp-local-hia-operator-source-review-v1", "feature_pipeline_sha256": pipeline_sha,
            "registry_sha256": sha(registry_raw), "adapter_protocol_sha256": sha(protocol_raw), "claims_reviewed": False,
            "reviewed_components": [], "typed_na_claims": [], "trust_original_executor": True,
            "not_a_signature": True, "production_eligible": False}
        for role, name, raw in (("pipeline", "FEATURE_PIPELINE.json", pipeline_raw),
                               ("registry", "OWNER_REGISTRY.json", registry_raw),
                               ("review", "REVIEW_REQUIRED.json", canonical(review))):
            write_new_at(outfd, name, raw)
            proof_specs[role] = {"path": str(out / name), "bytes": len(raw), "sha256": sha(raw)}
        proposal = {"schema": "wsp-local-hia-operator-profile-v1", "profile_id": PROFILE,
            "status": "NOT_READY", "unresolved": ["independent operator review of all pipeline semantics and typed NA is required"],
            "session_id": a.session_id, "scope": scope, "paths": paths, "files": proof_specs,
            "training": {"policy": "inference_only"}, "production_eligible": False}
        write_new_at(outfd, "PROFILE_NOT_READY.json", canonical(proposal))
        receipt = {"schema": "wsp-local-hia-profile-proposal-v1", "status": "NOT_READY",
            "source_protocol_sha256": sha(protocol_raw), "pipeline_sha256": pipeline_sha,
            "registry_sha256": sha(registry_raw), "profile_sha256": sha(canonical(proposal)),
            "proof_file_count": len(proof_specs), "proof_bytes_read": total_read,
            "execution_zip_metadata_members_read": 1, "checkpoint_json_decodes": 0,
            "NPZ_arrays_decoded": 0, "native_model_solver_DP_calls": 0,
            "automatically_claimed_operator_review": False, "production_adoption": False}
        write_new_at(outfd, "PROPOSAL_RECEIPT.json", canonical(receipt))
        print(canonical(receipt).decode())
    finally:
        os.close(outfd)


def activate(a):
    proposal_raw = read_file(a.proposal, 262144, owned=True)
    need(sha(proposal_raw) == digest(a.proposal_sha256), "EXACT_UNREVIEWED_PROPOSAL")
    proposal = parse(proposal_raw)
    need(proposal["status"] == "NOT_READY", "ACTIVATE_ONLY_ORIGINAL_PENDING_PROPOSAL")
    raw = read_file(a.review, 65536, owned=True)
    need(sha(raw) == digest(a.review_sha256), "EXPLICIT_OPERATOR_REVIEW_BYTES")
    review = parse(raw)
    template = parse(read_bound(proposal["files"]["review"]["path"],
                      {k: proposal["files"]["review"][k] for k in ("bytes", "sha256")}))
    expected = dict(template, claims_reviewed=True, reviewed_components=list(COMPONENTS), typed_na_claims=["tokenizer"])
    need(review == expected, "COMPLETE_EXPLICIT_REVIEW_REQUIRED")
    proposal["files"]["review"] = {"path": str(absolute(a.review)), "bytes": len(raw), "sha256": sha(raw)}
    proposal.update(status="READY", unresolved=[])
    output = absolute(a.output)
    candidate = output.with_name(output.name + ".activation_candidate.json")
    fd = open_dir(str(output.parent), private=True)
    try:
        write_new_at(fd, candidate.name, canonical(proposal))
    finally:
        os.close(fd)
    # Recheck complete source, proof, registry and pipeline identities. This is
    # admission metadata only; a READY profile still grants no native effect.
    from registry import load_profile
    load_profile(str(candidate), sha(canonical(proposal)))
    fd = open_dir(str(output.parent), private=True)
    try:
        write_new_at(fd, output.name, canonical(proposal))
    finally:
        os.close(fd)
    print(canonical({"status": "READY", "profile_sha256": sha(canonical(proposal)),
                     "native_model_solver_DP_calls": 0, "effect_admission_still_required": True}).decode())


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="mode", required=True)
    p = sub.add_parser("propose")
    for name in PATHS:
        p.add_argument("--" + name.replace("_", "-"), required=True)
    for name in ("protocol-sha256", "historical-sources", "research-sources", "scope-id", "session-id", "output"):
        p.add_argument("--" + name, required=True)
    p = sub.add_parser("activate")
    for name in ("proposal", "proposal-sha256", "review", "review-sha256", "output"):
        p.add_argument("--" + name, required=True)
    a = ap.parse_args()
    os.umask(0o077)
    propose(a) if a.mode == "propose" else activate(a)


if __name__ == "__main__":
    main()
