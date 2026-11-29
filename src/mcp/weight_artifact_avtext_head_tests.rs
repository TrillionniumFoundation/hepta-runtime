// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure closed-profile controls; no private tensors, files or live model calls.
use super::*;

fn function() -> model::Function {
	model::Function::new(
		model::PARENT_SHA.into(),
		model::Role::Parent,
		&"0".repeat(64),
		&"1".repeat(64),
	)
}

#[test]
fn function_scope_rejects_shape_target_route_and_parent_substitution() {
	let baseline = function();
	baseline.validate().unwrap();
	for changed in 0..4 {
		let mut value = baseline.clone();
		match changed {
			0 => value.tensor_shape = [96, 256],
			1 => value.target_contract = "original_unrotated_labels".into(),
			2 => value.route = "live".into(),
			_ => value.artifact_sha256 = "2".repeat(64),
		}
		assert!(value.validate().is_err());
	}
}

#[test]
fn fixed_member_and_whole_container_are_not_generic_edit_lists() {
	assert!(model::expand(&[], model::MODEL_BYTES as u64, false).is_err());
	assert!(model::compile(&[], &[], &[]).is_err());
	let member = model::CompactMember {
		tensor_name: "other".into(),
		shape: [256, 96],
		file_offset: model::HEAD_OFFSET as u64,
		byte_length: model::HEAD_BYTES as u64,
		before_after_hex: "0".repeat(model::HEAD_WORDS * 16),
	};
	assert!(model::pair_bytes(&[member]).is_err());
	assert!(model::bind(&[], &function(), &[]).is_err());
}

#[test]
fn dedicated_norm_requires_exact_count_without_expanding_generic_cap() {
	use crate::mcp::weight_norm::{check_avtext_projection_head_pairs, check_pairs};
	assert!(check_avtext_projection_head_pairs(vec![(0.0, 0.0); 24575], 0.0).is_err());
	assert!(check_avtext_projection_head_pairs(vec![(0.0, 0.0); 24577], 0.0).is_err());
	assert!(check_pairs(vec![(0.0, 0.0); 1025], 0.0).is_err());
	let exact = check_avtext_projection_head_pairs(vec![(0.0, 0.0); 24576], 0.0).unwrap();
	assert_eq!(exact.elements_checked, 24576);
	assert!(exact.within_budget);
}

#[test]
fn exact_head_norm_keeps_subnormal_updates_and_large_finite_differences() {
	use crate::mcp::weight_norm::check_avtext_projection_head_pairs;
	let mut pairs = vec![(0.0, 0.0); 24576];
	pairs[24575].1 = f32::from_bits(1);
	assert!(
		!check_avtext_projection_head_pairs(pairs, 0.0)
			.unwrap()
			.within_budget
	);
	let large =
		check_avtext_projection_head_pairs(vec![(-f32::MAX, f32::MAX); 24576], f64::MAX).unwrap();
	assert!(large.within_budget);
	assert_eq!(large.elements_checked, 24576);
}

#[test]
fn original_dispatch_intersection_rejects_queue_expiry_suspend_and_backward_time() {
	let now = std::time::Instant::now();
	let window = model::DispatchWindow {
		instant_deadline: now + Duration::from_secs(2),
		original_boottime_nanoseconds: 100,
		boottime_deadline_nanoseconds: 200,
		created_unix_ms: 1000,
		expires_unix_ms: 2000,
	};
	window.check_at(now, 150, 1500).unwrap();
	assert!(window
		.check_at(now + Duration::from_secs(2), 150, 1500)
		.is_err());
	assert!(window.check_at(now, 200, 1500).is_err());
	assert!(window.check_at(now, 99, 1500).is_err());
	assert!(window.check_at(now, 150, 999).is_err());
	assert!(window.check_at(now, 150, 2000).is_err());
}

#[test]
fn final_envelope_rejects_complete_result_tampering() {
	let result = json!({"schema":"hepta.avtext-head.roundtrip.v1","attempt_sha256":"a",
		"plan_sha256":"b","journal_id":"c","recovery":false,"fixed_task_quality_gain_verified":false});
	let mut envelope = execution::final_envelope(&result, false).unwrap();
	assert_eq!(
		execution::checked_final_envelope(&envelope, "a", "b", "c", false).unwrap(),
		result
	);
	envelope["result"]["fixed_task_quality_gain_verified"] = json!(true);
	assert!(execution::checked_final_envelope(&envelope, "a", "b", "c", false).is_err());
}

#[test]
fn replay_cannot_replace_original_score_or_function_evidence() {
	let result = json!({"phase_ledger":{"score_sha256":"original"},"parent_function":{},
		"candidate_function":{},"transaction_implementation_sha256":"a","running_executable_sha256":"b",
		"complete_function_inverse_verified":true,"restored_scores_bit_identical_on_fixed_dev_and_held":true,
		"observed_fixed_task_quality":{},"budget":{}});
	execution::validate_replayed_evidence(&result, &result).unwrap();
	let mut changed = result.clone();
	changed["phase_ledger"]["score_sha256"] = json!("different");
	assert!(execution::validate_replayed_evidence(&result, &changed).is_err());
}

fn observation(current: f64, past: f64, protected: f64, top1: f64) -> Value {
	json!({"observation":{"dev":{"groups":{"current":{"nll":current},
		"past":{"nll":past},"protected":{"nll":protected,"top1":top1}}}}})
}

#[test]
fn all_four_original_quality_policies_are_required() {
	let parent = observation(5.0, 5.0, 3.0, 0.5);
	let good = observation(4.5, 4.5, 3.01, 0.49);
	let boundary = observation(4.5, 4.5, 3.1, 0.48);
	assert_eq!(
		execution::quality_split(&parent, &boundary, "dev").unwrap()["passed"],
		true
	);
	assert_eq!(
		execution::quality_split(&parent, &good, "dev").unwrap()["passed"],
		true
	);
	for bad in [
		observation(4.95, 4.5, 3.01, 0.49),
		observation(4.5, 4.99, 3.01, 0.49),
		observation(4.5, 4.5, 3.2, 0.49),
		observation(4.5, 4.5, 3.01, 0.47),
	] {
		assert_eq!(
			execution::quality_split(&parent, &bad, "dev").unwrap()["passed"],
			false
		);
	}
}

#[test]
fn wire_profile_is_typed_and_cannot_deserialize_an_authority_or_other_head() {
	use crate::mcp::rea_model::session::weight::{avtext_head, SessionWeightRequest};
	let request = json!({"session_id":"session","parent_sha256":model::PARENT_SHA,
		"profile":"avtext_projection_head24576_v1","operation":{"kind":"avtext_head_prepare",
		"request":{"packet_path":"/fixed/data.bin","packet_sha256":"0".repeat(64),"maximum_update_l2_norm":1.0}}});
	let parsed = serde_json::from_value::<SessionWeightRequest>(request.clone()).unwrap();
	assert!(matches!(parsed, SessionWeightRequest::AvtextHead(_)));
	let mut extra = request.clone();
	extra["authority"] = json!({});
	assert!(serde_json::from_value::<avtext_head::Params>(extra).is_err());
	let mut wrong = request;
	wrong["profile"] = json!("arbitrary_projection_head");
	assert!(serde_json::from_value::<avtext_head::Params>(wrong).is_err());
}

#[test]
fn a_missing_publication_receipt_is_never_proof_of_absence() {
	assert_eq!(
		execution::terminal_status(false, false, true, false),
		"RECOVERY_REQUIRED"
	);
	assert_eq!(
		execution::terminal_status(true, false, false, false),
		"RECOVERY_REQUIRED"
	);
	assert_eq!(
		execution::terminal_status(false, true, true, false),
		"RESTORED_WITHOUT_COMPLETE_QUALIFICATION"
	);
	assert_eq!(
		execution::terminal_status(false, false, false, false),
		"ABORTED_BEFORE_PUBLICATION"
	);
}
