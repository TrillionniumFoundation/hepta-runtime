"""Complete retained-feature identities; compatibility never grants authority."""
from support import NotReady, canonical, digest, keys, need, sha

COMPONENTS = ("weights", "encoder", "tokenizer", "preprocessor", "projection", "features",
              "input_world_law", "numeric_profile", "generation")


def validate_pipeline(pipeline, expected_sha, scope, proof_files, review):
    keys(pipeline, ("schema", "scope_id", "principal_uid", "generation_id", "components",
                    "authority_granted", "scientific_truth_mode"))
    need(pipeline["schema"] == "wsp-local-retained-feature-pipeline-v1", "PIPELINE_SCHEMA")
    need(pipeline["authority_granted"] is False, "PIPELINE_MUST_NOT_GRANT_AUTHORITY")
    need(pipeline["scientific_truth_mode"] == "retained_original_execution",
         "PIPELINE_NOT_A_NEW_FORWARD_PROOF")
    for name in ("scope_id", "principal_uid", "generation_id"):
        need(pipeline[name] == scope[name], "PIPELINE_SCOPE_OR_GENERATION_MISMATCH")
    need(review["feature_pipeline_sha256"] == expected_sha and
         review["claims_reviewed"] is True and review["not_a_signature"] is True,
         "PIPELINE_REVIEW_BINDING")
    components = pipeline["components"]
    keys(components, COMPONENTS, "INCOMPLETE_FEATURE_PIPELINE")
    for name, component in components.items():
        keys(component, ("kind", "binding", "binding_sha256", "proof_roles"))
        digest(component["binding_sha256"])
        need(sha(canonical(component["binding"])) == component["binding_sha256"],
             "PIPELINE_COMPONENT_DIGEST")
        roles = component["proof_roles"]
        need(isinstance(roles, list) and 1 <= len(roles) <= 32 and
             all(isinstance(role, str) for role in roles) and len(set(roles)) == len(roles),
             "PIPELINE_COMPONENT_PROOF_ROLES")
        if not all(role in proof_files for role in roles):
            raise NotReady("PIPELINE_PROOF_FILE_MISSING:" + name)
        need(not set(roles) & {"pipeline", "registry", "review", "adapter_protocol"},
             "PIPELINE_CANNOT_CITE_ITS_OWN_CLAIM_AS_PROOF")
        # Proof files have already been fully authenticated by the registry.
        # The operator's review binds the meaning of each claim; content hashes
        # alone are neither signatures nor proof that arbitrary code is correct.
        need(name in review["reviewed_components"], "UNREVIEWED_PIPELINE_COMPONENT")
    need(components["weights"]["kind"] == "complete_checkpoint_conservative_identity",
         "NO_UNPROVED_ENCODER_SUBSET_IDENTITY")
    weights = components["weights"]["binding"]
    keys(weights, ("artifact_sha256", "canonical_sha256"))
    for value in weights.values():
        digest(value)
    need(weights["artifact_sha256"] in
         {sha(proof_files[r]) for r in components["weights"]["proof_roles"]},
         "FULL_PARENT_ARTIFACT_PROOF_REQUIRED")
    for name in ("encoder", "preprocessor", "projection"):
        need(components[name]["kind"] == "reviewed_code_and_configuration",
             "CODE_AND_CONFIGURATION_IDENTITY_REQUIRED")
        binding = components[name]["binding"]
        keys(binding, ("code_manifest_sha256", "configuration_sha256", "semantics"))
        digest(binding["code_manifest_sha256"])
        digest(binding["configuration_sha256"])
        proof_map = {r: sha(proof_files[r]) for r in components[name]["proof_roles"]}
        need(binding["code_manifest_sha256"] == sha(canonical(proof_map)) and
             binding["configuration_sha256"] in proof_map.values(),
             "COMPLETE_CODE_AND_CONFIGURATION_PROOFS")
        need(isinstance(binding["semantics"], str) and 1 <= len(binding["semantics"]) <= 4096,
             "EXPLICIT_COMPONENT_SEMANTICS")
    tokenizer = components["tokenizer"]
    need(tokenizer["kind"] == "typed_not_applicable", "FIXED_NUMERIC_PROFILE_NO_TOKENIZER")
    keys(tokenizer["binding"], ("reason", "source_contract_sha256"))
    need(tokenizer["binding"]["reason"] == "numeric_causal_state_without_text_tokenization",
         "TOKENIZER_NA_REASON")
    digest(tokenizer["binding"]["source_contract_sha256"])
    need(tokenizer["binding"]["source_contract_sha256"] in
         {sha(proof_files[r]) for r in tokenizer["proof_roles"]}, "TOKENIZER_NA_SOURCE_PROOF")
    need(review["typed_na_claims"] == ["tokenizer"], "TOKENIZER_NA_NOT_REVIEWED")
    features = components["features"]
    need(features["kind"] == "retained_full_hidden_bytes", "RETAINED_FEATURE_KIND")
    keys(features["binding"], ("dtype", "width", "worlds"))
    need(features["binding"]["dtype"] == "binary64_little_endian" and
         type(features["binding"]["width"]) is int and features["binding"]["width"] == 49,
         "FEATURE_DTYPE_OR_WIDTH")
    need(isinstance(features["binding"]["worlds"], list) and
         len(features["binding"]["worlds"]) == 2, "FEATURE_WORLD_POPULATION")
    for world in features["binding"]["worlds"]:
        keys(world, ("world_id", "states", "H_sha256"))
        need(type(world["states"]) is int and world["states"] > 0, "FEATURE_STATE_COUNT")
        digest(world["H_sha256"])
    need(components["input_world_law"]["kind"] == "fixed_world_law_and_causal_state_manifest",
         "CAUSAL_INPUT_IDENTITY")
    need(components["numeric_profile"]["kind"] == "retained_complete_runtime_profile",
         "NUMERIC_PROFILE_IDENTITY")
    numeric = components["numeric_profile"]["binding"]
    keys(numeric, ("retained_runtime_sha256", "original_execution_archive_sha256"))
    for value in numeric.values():
        digest(value)
    numeric_proofs = {sha(proof_files[r]) for r in components["numeric_profile"]["proof_roles"]}
    need(set(numeric.values()) <= numeric_proofs, "COMPLETE_NUMERIC_PROFILE_AND_EXECUTION_PROOFS")
    generation = components["generation"]["binding"]
    keys(generation, ("generation_id", "source_snapshot_sha256", "numeric_profile_sha256", "H_worlds_sha256"))
    need(components["generation"]["kind"] == "immutable_retained_snapshot_generation" and
         generation["generation_id"] == scope["generation_id"], "FEATURE_GENERATION_IDENTITY")
    need(generation["numeric_profile_sha256"] == numeric["retained_runtime_sha256"] and
         generation["H_worlds_sha256"] == sha(canonical(features["binding"]["worlds"])) and
         generation["source_snapshot_sha256"] == components["input_world_law"]["binding"]["snapshot_archive_sha256"],
         "GENERATION_SOURCE_IDENTITIES")
    need(generation["generation_id"] == sha(canonical({k: v for k, v in generation.items()
                                                       if k != "generation_id"})),
         "LOCAL_GENERATION_DERIVATION")
    return pipeline
