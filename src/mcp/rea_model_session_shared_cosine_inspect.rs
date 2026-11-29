// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Owner-bound fixed-profile structural inspection; no NPZ decoding or model computation.
use super::{hash, not_cancelled, source, Params};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::sync::oneshot;

const REFERENCE_COMMIT: &str = "a13c89fa3cd77462eabff1d0b05ae9bb80322595";
const REFERENCE_MAP_SOURCE_SHA256: &str = "f8580487a9d397ccdd412c4698b29da8f90d5dbdd5213ca79dbbbd42adeaff7d";

pub(super) async fn run(
	params: &Params,
	owner: &str,
	credential_bound: bool,
	cancel: &mut oneshot::Receiver<()>,
) -> Result<Value> {
	not_cancelled(cancel)?;
	let admitted = tokio::time::timeout(
		Duration::from_secs(60),
		source::admit(params, owner, credential_bound),
	)
	.await
	.context("fixed inspection source admission exceeded sixty seconds")??;
	not_cancelled(cancel)?;
	let result = describe(&admitted, &params.capsule_sha256)?;
	source::revalidate(params, owner, &admitted).await?;
	not_cancelled(cancel)?;
	Ok(result)
}

fn describe(source: &source::Source, capsule_sha256: &str) -> Result<Value> {
	ensure!(
		source.authenticated.head.len() == 96 * 256 * 4,
		"authenticated shared projection extent differs"
	);
	let mut squared_norm = 0.0f64;
	for word in source.authenticated.head.chunks_exact(4) {
		let value = f64::from(f32::from_le_bytes(word.try_into()?));
		ensure!(value.is_finite(), "nonfinite authenticated projection");
		squared_norm += value * value;
	}
	ensure!(squared_norm.is_finite(), "nonfinite descriptive norm");
	let mut result = json!({
		"schema":"hepta.runtime.shared-cosine.inspection.v1",
		"profile":"shared96x256-cosine72-beta12",
		"evidence_kind":"fixed structural descriptor bound to owned authenticated original bytes",
		"source_binding":source.identity(),
		"session_binding":{
			"capsule_sha256":capsule_sha256,"owner_sha256":source.owner_sha256,
			"policy_sha256":source.policy_sha256,"credential_bound":source.credential_bound,
			"owner_policy_and_source_revalidated":true
		},
		"authentication_scope":{
			"complete_original_checkpoint_and_basis_sha256":true,
			"original_head_storage_and_transpose_bytes":true,
			"known_profile_selected_by_complete_original_allowlist":true,
			"runtime_source_admit_used":true,"compiler_source_load_executed":false,
			"npz_arrays_decoded_by_this_call":false,
			"basis_member_array_hashes_recomputed":false,
			"unknown_fields_are_not_profile_measurements":true
		},
		"tensor":{
			"name":"out.1.weight","dtype":"F32","byte_order":"little",
			"stored_shape":[256,96],"logical_shape":[96,256],
			"storage_offset":2493568,"storage_bytes":98304,"coordinates":24576,
			"logical_transposed_bytes_sha256":hash(&source.authenticated.head),
			"descriptive_squared_frobenius_f64":squared_norm,
			"view":"logical W[i,j] equals stored tensor[j,i]",
			"other_tensor_roles":"unclassified and protected",
			"raw_parameter_words_returned":false
		},
		"known_profile_constants":{
			"provenance":"fixed profile contract selected by whole-file SHA; not newly inferred from NPZ",
			"keys_feature_dimension":96,"train_rows":4984,"dev_rows":1147,
			"text_class_rows":72,"text_feature_dimension":96,
			"target_predicate":"label < 36","retained_predicate":"label >= 36",
			"normalization_epsilon":1e-12,"score_gain":12.0
		},
		"not_measured_by_this_call":{
			"target_train_rows":null,"retained_train_rows":null,
			"individual_basis_array_sha256":null,"actual_parent_rank":null,
			"projected_norm_domain_valid":null,"upstream_feature_semantics":null,
			"accuracy":null,"nll":null,"quality_gain":null
		},
		"nodes":nodes(),"edges":edges(),
		"shared_parameter_consumers":["keys_projection","text_projection"],
		"functional_form":{
			"factor":"S[i,c] = 12 * dot(K[i] W, T[c] W) / (max(norm(K[i] W),epsilon) * max(norm(T[c] W),epsilon))",
			"metric":"G = W W^T; S[i,c] = 12 * K[i] G T[c]^T / sqrt((K[i] G K[i]^T) * (T[c] G T[c]^T))",
			"native_domain":"all projected squared norms exceed epsilon^2; otherwise abstain",
			"domain_evaluated_by_this_call":false,
			"native_arithmetic":"F64 quotient of stored F32 inputs; no general F32 backend equivalence claim",
			"bias":"none in this fixed cached-head function"
		},
		"differential_dependencies":{
			"metric_differential":"dG = dW W^T + W dW^T",
			"score_paths":["shared numerator","key norm denominator","text norm denominator"],
			"all_shared_consumers_required":true,"differential_evaluated":false
		},
		"algebraic_structure":{
			"right_orthogonal":"W -> W O with O O^T = I preserves the real-valued function",
			"nonzero_global_scale":"preserves scores only while all projected norms stay above epsilon",
			"metric_coordinates":4656,"at_most_score_identifiable_metric_coordinates":4655,
			"full_row_rank_conditional_factor_nullity":19920,
			"parent_rank_measured":false,"floating_point_exact_invariance_claimed":false
		},
		"compiler_recipe":{
			"method":"one analytic target-CE gradient plus sixteen exact two-sided JVPs",
			"target":"mean target cross-entropy on label < 36",
			"retained":"parent-distribution KL on label >= 36",
			"weight_penalty":0.001,"local_hessian_diagonal_addition":0.002,
			"subspace_dimension":16,"relative_frobenius_radius":"1/5",
			"represented_radius_rule":"25 * sum((W_candidate - W_parent)^2) <= sum(W_parent^2), exact stored-F32 arithmetic",
			"dev_candidate_scales":[0.0,0.25,0.5,1.0],
			"selection":"minimum target NLL among retained DEV candidates, then update norm, then index",
			"retention_gate":{"old_nll_max_increase":0.10,"old_top1_max_decrease":0.02,"comparison_roundoff":1e-12},
			"reported_quality_gate":"retention gate and target NLL decrease at least 0.10; separate from winner selection",
			"gradient_free":false,"neural_autograd":false,
			"predicted_quadratic_improvement_is_actual_quality":false,
			"recipe_executed_by_inspection":false
		},
		"parameter_invariants":{
			"other_checkpoint_bytes":"protected except required ZIP CRC fields in the fixed storage replacement",
			"aliases":"independent full-checkpoint loader qualification required",
			"normalization_gain_and_labels":"not editable in this projection profile"
		},
		"implementation_binding":{
			"inspection_source_sha256":hash(include_bytes!("rea_model_session_shared_cosine_inspect.rs")),
			"source_admission_sha256":hash(include_bytes!("rea_model_session_shared_cosine_source.rs")),
			"fixed_original_authenticator_sha256":hash(include_bytes!("rea_model_session_shared_cosine_capsule.rs")),
			"hash_scope":"these three Rust source files only; not a complete ELF or dependency closure",
			"reference_map_commit":REFERENCE_COMMIT,
			"reference_map_source_sha256":REFERENCE_MAP_SOURCE_SHA256,
			"reference_map_execution_claimed":false,
			"reference_nodes_and_edges_reused_without_change":true
		},
		"capability_scope":{
			"general_pickle_decoder":false,"whole_network_decompiled":false,
			"upstream_encoder_executed":false,"causal_intervention_executed":false,
			"first_passage_reset_nodes_in_this_map":false,"call_put_semantics_verified":false,
			"belief_head_in_this_map":false,"continuation_q_head_in_this_map":false,
			"ndu_controller_in_this_map":false
		},
		"compiler_configuration_required":false,"compiler_child_spawned":false,
		"compiler_attempt_claimed":false,"model_forward_calls":0,"gradient_calls":0,
		"jvp_calls":0,"optimizer_updates":0,"weight_writes":0,
		"independent_dev_selection_verified":false,"quality_gate_verified":false,
		"weight_write_authority":false,"production_promotion":false
	});
	result["inspection_sha256"] = json!(hash(&serde_json::to_vec(&result)?));
	Ok(result)
}

fn nodes() -> Value {
	json!([
		{"id":"W","op":"shared_parameter","shape":[96,256]},
		{"id":"W_parent","op":"immutable_original_parameter","shape":[96,256]},
		{"id":"labels","op":"authenticated_class_indices","shape":["N"]},
		{"id":"keys","op":"cached_feature_input","shape":["N",96]},
		{"id":"text","op":"cached_class_feature_input","shape":[72,96]},
		{"id":"keys_projection","op":"matmul","expression":"K W","shape":["N",256]},
		{"id":"text_projection","op":"matmul","expression":"T W","shape":[72,256]},
		{"id":"keys_normalized","op":"row_l2_normalize","epsilon":1e-12},
		{"id":"text_normalized","op":"row_l2_normalize","epsilon":1e-12},
		{"id":"scores","op":"scaled_dot_product","gain":12.0,"shape":["N",72]},
		{"id":"probabilities","op":"row_softmax","shape":["N",72]},
		{"id":"label_nll","op":"logsumexp_minus_label_score","shape":["N"]},
		{"id":"target_ce","op":"mean_over_target_labels","target":"label < 36"},
		{"id":"parent_probabilities","op":"symbolic_parent_reference","definition":"softmax(scores(K,T,W_parent))","shape":["N",72],"computed_by_map":false},
		{"id":"retention_kl","op":"mean_KL_from_parent_distribution","retained":"label >= 36"},
		{"id":"weight_penalty","op":"squared_frobenius_delta","coefficient":0.001},
		{"id":"local_objective","op":"sum","terms":["target_ce","retention_kl","weight_penalty"]}
	])
}

fn edges() -> Value {
	json!([
		["keys", "keys_projection"],
		["W", "keys_projection"],
		["text", "text_projection"],
		["W", "text_projection"],
		["keys_projection", "keys_normalized"],
		["text_projection", "text_normalized"],
		["keys_normalized", "scores"],
		["text_normalized", "scores"],
		["scores", "probabilities"],
		["scores", "label_nll"],
		["labels", "label_nll"],
		["label_nll", "target_ce"],
		["labels", "target_ce"],
		["W_parent", "parent_probabilities"],
		["keys", "parent_probabilities"],
		["text", "parent_probabilities"],
		["probabilities", "retention_kl"],
		["parent_probabilities", "retention_kl"],
		["labels", "retention_kl"],
		["W", "weight_penalty"],
		["W_parent", "weight_penalty"],
		["target_ce", "local_objective"],
		["retention_kl", "local_objective"],
		["weight_penalty", "local_objective"]
	])
}


#[cfg(all(test, target_os = "linux"))]
#[path = "rea_model_session_shared_cosine_inspect_tests.rs"]
mod tests;
