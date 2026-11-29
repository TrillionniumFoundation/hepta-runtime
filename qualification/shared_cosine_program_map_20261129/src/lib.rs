// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Static, authenticated circuit roles for the fixed shared projection profile.
//! Loading its source is not a causal intervention, model forward or edit authority.

use hepta_shared_cosine_compiler::source;
use hepta_shared_cosine_source_adapter::sha256;
use serde_json::{Value, json};

/// Authentication and original-storage equality precede any role assignment.
pub fn inspect(checkpoint: &[u8], basis: &[u8]) -> Result<Value, String> {
	let data = source::load(checkpoint, basis)?;
	let weight = &data.train.weights;
	let target_rows = data
		.train
		.labels
		.iter()
		.filter(|&&label| label < 36)
		.count();
	let retained_rows = data.train.labels.len() - target_rows;
	let squared_norm: f64 = weight.values.iter().map(|x| x * x).sum();
	if !squared_norm.is_finite() {
		return Err("nonfinite descriptive weight statistic".into());
	}
	let source_hashes = source_identities();
	let mut map = json!({
		"schema":"hepta.shared-cosine.program-map.v1",
		"profile":"shared96x256-cosine72-beta12",
		"evidence_kind":"static roles bound to authenticated original checkpoint and cached input bytes",
		"source_binding":data.source_binding,
		"implementation_source_sha256":source_hashes,
		"tensor":{
			"name":"out.1.weight","dtype":"F32","byte_order":"little",
			"stored_shape":[256,96],"logical_shape":[96,256],
			"storage_offset":2493568,"storage_bytes":98304,
			"logical_transposed_bytes_sha256":sha256(&data.parent_bytes),
			"coordinates":24576,"descriptive_squared_frobenius_f64":squared_norm,
			"view":"logical W[i,j] equals stored tensor[j,i]",
			"scope":"one verified named tensor; other checkpoint tensors are protected, not semantically classified"
		},
		"inputs":{
			"keys":{"dtype":"stored F32 read as F64","feature_dimension":96,
				"train_rows":4984,"dev_rows":1147,"upstream_encoder_executed":false},
			"text":{"dtype":"stored F32 read as F64","class_rows":72,"feature_dimension":96},
			"labels":{"target_predicate":"label < 36","retained_predicate":"label >= 36",
				"target_train_rows":target_rows,"retained_train_rows":retained_rows}
		},
		"nodes":nodes(),
		"edges":edges(),
		"shared_parameter_consumers":["keys_projection","text_projection"],
		"functional_form":{
			"factor":"S[i,c] = 12 * dot(K[i] W, T[c] W) / (max(norm(K[i] W),epsilon) * max(norm(T[c] W),epsilon))",
			"epsilon":1e-12,"bias":"no bias term in this bound cached-head function",
			"native_smooth_form":"G = W W^T; S[i,c] = 12 * K[i] G T[c]^T / sqrt((K[i] G K[i]^T) * (T[c] G T[c]^T))",
			"native_domain":"all projected squared norms must exceed epsilon^2; otherwise abstain",
			"native_arithmetic":"F64 metric quotient of stored F32 inputs; not bit-identical to every factor/F32 backend",
			"domain_evaluated_by_this_map":false,
			"algebraic_invariances":{
				"right_orthogonal":"W -> W O with O O^T = I leaves the real-valued function unchanged",
				"global_scale":"W -> c W with c != 0 leaves scores unchanged while all projected norms stay above epsilon",
				"metric_coordinates":4656,"at_most_score_identifiable_metric_coordinates":4655,
				"full_row_rank_conditional_factor_nullity":19920,
				"actual_parent_rank_measured":false,"floating_point_exact_invariance_claimed":false
			}
		},
		"differential_dependencies":{
			"metric_differential":"dG = dW W^T + W dW^T",
			"score_paths":["shared numerator","key norm denominator","text norm denominator"],
			"all_shared_consumers_required":true,"gradient_evaluated_by_this_map":false
		},
		"compiler_recipe":{
			"kind":"one analytic target-CE gradient plus sixteen exact two-sided JVPs",
			"target":"mean target cross-entropy on label < 36",
			"retained":"parent-distribution KL on label >= 36",
			"weight_penalty":0.001,"local_hessian_diagonal_addition":0.002,
			"subspace_dimension":16,"relative_frobenius_radius":"1/5",
			"represented_radius_rule":"25 * sum((W_candidate - W_parent)^2) <= sum(W_parent^2), exact stored-F32 arithmetic",
			"dev_candidate_scales":[0.0,0.25,0.5,1.0],
			"selection":"Among retained DEV candidates choose minimum target NLL, then update norm, then index",
			"retention_gate":{"old_nll_max_increase":0.10,"old_top1_max_decrease":0.02,"comparison_roundoff":1e-12},
			"reported_quality_gate":"Retention gate passes and target NLL decreases at least 0.10; this flag is separate from winner selection",
			"gradient_free":false,"neural_autograd":false,"optimizer_updates":0,
			"predicted_quadratic_improvement_is_actual_quality":false
		},
		"parameter_invariants":{
			"other_checkpoint_bytes":"protected except required ZIP CRC fields for the verified storage replacement",
			"aliases":"full-checkpoint loader qualification required independently",
			"normalization_gain_and_labels":"not editable in this projection profile"
		},
		"capability_scope":{
			"general_pickle_decoder":false,"whole_network_decompiled":false,
			"upstream_feature_semantics_verified":false,"causal_intervention_executed":false,
			"first_passage_reset_nodes_in_this_map":false,"call_put_head_semantics_verified":false,
			"belief_head_in_this_map":false,"continuation_q_head_in_this_map":false,
			"ndu_controller_in_this_map":false
		},
		"owner_authority_granted":false,"model_forward_calls":0,
		"gradient_calls":0,"weight_writes":0,"production_promotion":false
	});
	map["program_map_sha256"] = json!(sha256(
		&serde_json::to_vec(&map).map_err(|e| e.to_string())?
	));
	Ok(map)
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

fn source_identities() -> Value {
	json!({
		"program_map":sha256(include_bytes!("lib.rs")),
		"compiler":sha256(include_bytes!("../../shared_cosine_compiler_20261129/src/compiler.rs")),
		"selection":sha256(include_bytes!("../../shared_cosine_compiler_20261129/src/selection.rs")),
		"source_reader":sha256(include_bytes!("../../shared_cosine_compiler_20261129/src/source.rs")),
		"source_adapter":sha256(include_bytes!("../../shared_cosine_source_adapter_20261129/src/lib.rs")),
		"source_profile":sha256(include_bytes!("../../shared_cosine_source_adapter_20261129/src/profile.rs")),
		"metric":sha256(include_bytes!("../../shared_cosine_metric_20261129/src/metric.rs")),
		"differential":sha256(include_bytes!("../../shared_cosine_metric_20261129/src/metric_differential.rs"))
	})
}

#[cfg(test)]
#[path = "map_tests.rs"]
mod map_tests;
