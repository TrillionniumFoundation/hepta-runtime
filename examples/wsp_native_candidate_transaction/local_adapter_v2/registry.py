"""Operator-owned local profile; missing provenance remains NOT_READY."""
import os
from pathlib import Path
import re
from pipeline import COMPONENTS, validate_pipeline
from request_contract import PROFILE, RECIPES
from support import (NotReady, absolute, canonical, digest, keys, need, open_dir,
                     parse, read_bound, read_file, sha)

FIXED = {
    "core_protocol": "c55cf6aba63e68658d8ce1d742e1e76dd25e329fe40433e8bf5ac2039e4f85ce",
    "wiring_protocol": "1c0b64eb20ae3b579c39079d5ed6c07d2c75faa9c3f5c698a0ed3849f4f8361b",
    "input_binding": "8b543328a1aba47c4be2b470014fd5d1dc2bff687fc9d53630f09d64518aa881",
    "controller_binding": "a2eeca3c1b88c2291d0b54ebc5cad1e062a53eef092b753e560bcaaf7b6babf9",
    "controller_image": "5f0530d42120251ff3a884b707240dbe0464204275a920abf911e5bf35877e2c",
    "patch_receipt": "97d92c0033eff970b614749edf4ced101b036a71a7418089c0b986450b14013c",
    "patch_image": "a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225",
}
GOALS = {
    "q26_wsp32_current_profile": ("Q26", "2245dee79d88530803e255c651f8e645a25eba5e2c0d06f22a31153f51131941"),
    "b35_fourarm_v4_allstate_non_drop": ("B35", "9e20fbec1c99ffa9e0b5bdbd13345d309733527a67e0bde63379c15b1da07e57"),
}
PATHS = ("core_root", "wiring_root", "controller_target", "patch_target", "prepared_root", "journal_root")


def load_profile(path, expected_sha):
    digest(expected_sha)
    raw = read_file(path, 262144, owned=True)
    need(sha(raw) == expected_sha, "OPERATOR_PROFILE_IDENTITY")
    p = parse(raw)
    keys(p, ("schema", "status", "unresolved", "profile_id", "session_id", "scope", "paths", "files",
             "training", "production_eligible"))
    need(p["schema"] == "wsp-local-hia-operator-profile-v1" and p["profile_id"] == PROFILE,
         "OPERATOR_PROFILE_SCHEMA")
    need(p["status"] in ("READY", "NOT_READY") and isinstance(p["unresolved"], list) and
         all(isinstance(x, str) for x in p["unresolved"]), "EXPLICIT_READINESS_STATE")
    if p["status"] != "READY" or p["unresolved"]:
        raise NotReady("LOCAL_PROFILE_NOT_READY")
    need(p["training"] == {"policy": "inference_only"} and p["production_eligible"] is False,
         "ISOLATED_INFERENCE_ONLY")
    need(isinstance(p["session_id"], str) and re.fullmatch(r"ws_[0-9a-f]{24}", p["session_id"]),
         "PROFILE_SESSION_SPELLING")
    scope = p["scope"]
    keys(scope, ("scope_id", "principal_uid", "generation_id"))
    digest(scope["scope_id"])
    digest(scope["generation_id"])
    need(type(scope["principal_uid"]) is int and scope["principal_uid"] == os.getuid(),
         "LOCAL_PRINCIPAL_MISMATCH")
    keys(p["paths"], PATHS)
    for value in p["paths"].values():
        absolute(value)
    fd = open_dir(p["paths"]["journal_root"], private=True)
    os.close(fd)
    files = p["files"]
    need(isinstance(files, dict) and 11 <= len(files) <= 128, "PROFILE_PROOF_FILE_BUDGET")
    required = set(FIXED) | {"registry", "pipeline", "review", "adapter_protocol"}
    if not required <= set(files):
        raise NotReady("MISSING_PROFILE_PROOF_ROLES")
    observed, total = {}, 0
    for role, item in files.items():
        need(isinstance(role, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", role), "PROOF_ROLE")
        keys(item, ("path", "bytes", "sha256"))
        try:
            value = read_bound(item["path"], {k: item[k] for k in ("bytes", "sha256")},
                               cap=33554432, owned=role in ("registry", "pipeline", "review", "adapter_protocol"))
        except FileNotFoundError as error:
            raise NotReady("MISSING_RETAINED_PROOF:" + role) from error
        total += len(value)
        need(total <= 33554432, "TOTAL_PROFILE_PROOF_BYTE_LIMIT")
        observed[role] = value
    for role, expected in FIXED.items():
        need(sha(observed[role]) == expected, "QUALIFIED_CORE_OR_INPUT_CHANGED:" + role)
    locations = {
        "core_protocol": ("core_root", "SOURCE_PROTOCOL.json"),
        "wiring_protocol": ("wiring_root", "QUALIFICATION_PROTOCOL.json"),
        "input_binding": ("prepared_root", "INPUT_BINDING.json"),
        "controller_binding": ("controller_target", "BUILD_BINDING.json"),
        "controller_image": ("controller_target", "transaction.so"),
        "patch_receipt": ("patch_target", "build.json"),
        "patch_image": ("patch_target", "word_patch.so"),
    }
    for role, (directory, name) in locations.items():
        need(files[role]["path"] == str(Path(p["paths"][directory]) / name), "PROFILE_PATH_ROLE_MISMATCH")
    return _bind_documents(p, expected_sha, observed)


def _bind_documents(profile, profile_sha, files):
    protocol = parse(files["adapter_protocol"])
    keys(protocol, ("schema", "files", "fixed_dependencies", "native_hard_cap", "production_eligible"))
    need(protocol["schema"] == "wsp-local-hia-adapter-source-protocol-v1" and
         protocol["fixed_dependencies"] == FIXED and
         protocol["native_hard_cap"] == {"controller": 11, "patch": 2} and
         protocol["production_eligible"] is False, "ADAPTER_SOURCE_PROTOCOL")
    source_root = Path(__file__).resolve().parent
    need(profile["files"]["adapter_protocol"]["path"] == str(source_root / "SOURCE_PROTOCOL.json"),
         "ADAPTER_PROTOCOL_LOCATION")
    need(isinstance(protocol["files"], dict) and 1 <= len(protocol["files"]) <= 32,
         "ADAPTER_SOURCE_COUNT")
    for name, spec in protocol["files"].items():
        need(Path(name).name == name, "FLAT_ADAPTER_SOURCE")
        read_bound(str(source_root / name), spec, cap=1048576)
    registry, pipeline, review = (parse(files[k]) for k in ("registry", "pipeline", "review"))
    registry_sha, pipeline_sha, protocol_sha = (sha(files[k]) for k in ("registry", "pipeline", "adapter_protocol"))
    keys(review, ("schema", "feature_pipeline_sha256", "registry_sha256", "adapter_protocol_sha256",
                  "claims_reviewed", "reviewed_components", "typed_na_claims", "trust_original_executor",
                  "not_a_signature", "production_eligible"))
    need(review["schema"] == "wsp-local-hia-operator-source-review-v1" and
         review["registry_sha256"] == registry_sha and
         review["adapter_protocol_sha256"] == protocol_sha and
         review["reviewed_components"] == list(COMPONENTS) and
         review["trust_original_executor"] is True and review["production_eligible"] is False,
         "OPERATOR_REVIEW_SCOPE")
    validate_pipeline(pipeline, pipeline_sha, profile["scope"], files, review)
    keys(registry, ("schema", "input_binding_sha256", "feature_pipeline_sha256",
                    "adapter_protocol_sha256", "recipes"))
    need(registry["schema"] == "wsp-local-hia-owner-registry-v1" and
         registry["input_binding_sha256"] == FIXED["input_binding"] and
         registry["feature_pipeline_sha256"] == pipeline_sha and
         registry["adapter_protocol_sha256"] == protocol_sha, "REGISTRY_CONTEXT")
    keys(registry["recipes"], RECIPES)
    binding, wiring = parse(files["input_binding"]), parse(files["wiring_protocol"])
    need(binding["qualification_protocol_sha256"] == FIXED["wiring_protocol"], "PREPARED_BINDING_LINEAGE")
    for recipe_id, recipe in registry["recipes"].items():
        keys(recipe, ("kind", "goal_sha256", "parent_triplet", "candidate_triplet",
                      "allowed_support_sha256", "forward_patch_sha256", "inverse_patch_sha256", "identity"))
        kind, goal = GOALS[recipe_id]
        f = binding["fixtures"][kind]
        facts = f["facts"]
        need(recipe["kind"] == kind and recipe["goal_sha256"] == goal == f["goal_sha256"],
             "FROZEN_GOAL_CHANGED")
        for actual, expected in (("parent_triplet", "parent_triplet"), ("candidate_triplet", "candidate_triplet"),
                                 ("allowed_support_sha256", "support_sha256"),
                                 ("forward_patch_sha256", "forward_patch_sha256"),
                                 ("inverse_patch_sha256", "inverse_patch_sha256")):
            need(recipe[actual] == facts[expected], "REGISTERED_PHYSICAL_VIEW_CHANGED")
        identity = {
            "code_sha256": sha(canonical({"adapter_protocol": protocol_sha,
                                           "qualified_source_protocol": FIXED["wiring_protocol"],
                                           "core_protocol": FIXED["core_protocol"]})),
            "tensor_map_sha256": sha(canonical({"model_schema": wiring["model_schema"],
                                                 "support_sha256": facts["support_sha256"]})),
            "data_manifest_sha256": pipeline_sha,
            "objective_sha256": goal,
            "dependency_manifest_sha256": sha(canonical({"fixed": FIXED,
                                                          "input_binding_sha256": FIXED["input_binding"],
                                                          "feature_pipeline_sha256": pipeline_sha})),
        }
        need(recipe["identity"] == identity, "DERIVED_IDENTITY_MANIFEST")
        weight_binding = pipeline["components"]["weights"]["binding"]
        need(weight_binding == {"artifact_sha256": facts["parent_triplet"][0],
                                "canonical_sha256": facts["parent_triplet"][1]},
             "PIPELINE_PARENT_CHECKPOINT")
    goal_raw = read_bound(str(Path(profile["paths"]["wiring_root"]) / "GOAL_Q26.json"),
                          wiring["files"]["GOAL_Q26.json"])
    goal = parse(goal_raw)
    worlds = [{"world_id": w["world_id"], "states": w["states"], "H_sha256": w["snapshot_H_sha256"]}
              for w in goal["world_identity"]]
    need(pipeline["components"]["features"]["binding"]["worlds"] == worlds,
         "COMPLETE_CURRENT_H_IDENTITY")
    input_binding = pipeline["components"]["input_world_law"]["binding"]
    need(input_binding == {"world_identity_sha256": sha(canonical(goal["world_identity"])),
                            "snapshot_archive_sha256": goal["source_snapshot_sha256"],
                            "value_semantics": "stored_binary64_normalized_point_graph_exact_fraction"},
         "FIXED_WORLD_LAW_SEMANTICS")
    return {"document": profile, "profile_sha256": profile_sha,
            "session_id": profile["session_id"], "scope": profile["scope"], "paths": profile["paths"],
            "registry": registry, "registry_sha256": registry_sha, "pipeline": pipeline,
            "pipeline_sha256": pipeline_sha, "adapter_protocol_sha256": protocol_sha,
            "input_binding_sha256": FIXED["input_binding"], "retained_proofs": files,
            "identity": {"profile_sha256": profile_sha, "registry_sha256": registry_sha,
                          "pipeline_sha256": pipeline_sha, "adapter_protocol_sha256": protocol_sha,
                          "scope": profile["scope"]}}


def effect_admission(path, expected_sha, parsed_request, profile):
    """Explicit operator-pinned exact-request admission, never caller params."""
    raw = read_file(path, 65536, owned=True)
    need(sha(raw) == digest(expected_sha), "OPERATOR_ADMISSION_IDENTITY")
    value = parse(raw)
    keys(value, ("schema", "request_sha256", "profile_sha256", "adapter_protocol_sha256",
                 "effect", "native_hard_cap", "retry", "production_eligible"))
    need(value == {
        "schema": "wsp-local-hia-effect-admission-v1",
        "request_sha256": parsed_request["raw_sha256"], "profile_sha256": profile["profile_sha256"],
        "adapter_protocol_sha256": profile["adapter_protocol_sha256"],
        "effect": "one_isolated_retained_transaction", "native_hard_cap": {"controller": 11, "patch": 2},
        "retry": 0, "production_eligible": False}, "EFFECT_ADMISSION_SCOPE")
    return sha(raw)
