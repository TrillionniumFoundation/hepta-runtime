// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure structural controls for the closed profile, not checkpoint-forward evidence.

use super::*;

#[test]
fn expired_dispatch_window_cannot_enter_the_kernel() {
	let now = std::time::Instant::now();
	let window = model::DispatchWindow {
		instant_deadline: now + Duration::from_secs(60),
		original_boottime_nanoseconds: 1_000,
		boottime_deadline_nanoseconds: 2_000,
		created_unix_ms: 100,
		expires_unix_ms: 200,
	};
	assert!(window.check_at(now, 1_500, 150).is_ok());
	// A suspended system can retain a live Instant while BOOTTIME has expired.
	assert!(window.check_at(now, 2_000, 150).is_err());
	assert!(window.check_at(now, 999, 150).is_err());
	assert!(window.check_at(now, 1_500, 200).is_err());
	assert!(window.check_at(now, 1_500, 99).is_err());
	assert!(window
		.check_at(window.instant_deadline, 1_500, 150)
		.is_err());
}

#[test]
fn completed_recovery_rejects_changed_semantics_even_with_original_attempt_ids() {
	let result = json!({"schema":"hepta.avtext-derived.roundtrip.v1","recovery":true,
		"attempt_sha256":"attempt","plan_sha256":"plan","journal_id":"journal",
		"status":"RESTORED_WITHOUT_COMPLETE_QUALIFICATION",
		"complete_function_inverse_verified":true,"phase_ledger":{"reserved":3}});
	let original = execution::final_envelope(&result, true).unwrap();
	assert_eq!(
		execution::checked_final_envelope(&original, "attempt", "plan", "journal", true).unwrap(),
		result
	);
	for (key, value) in [
		("status", json!("VERIFIED_OBSERVED_TEXT_AND_RESTORED")),
		("complete_function_inverse_verified", json!(false)),
		("phase_ledger", json!({"reserved":0})),
	] {
		let mut changed = original.clone();
		changed["result"][key] = value;
		assert!(
			execution::checked_final_envelope(&changed, "attempt", "plan", "journal", true)
				.is_err()
		);
	}
	assert!(
		execution::checked_final_envelope(&original, "different", "plan", "journal", true).is_err()
	);
	assert!(
		execution::checked_final_envelope(&original, "attempt", "plan", "journal", false).is_err()
	);
}

#[test]
fn complete_recovery_requires_the_original_phase_and_function_evidence() {
	let previous = json!({"phase_ledger":{"reserved":3},"parent_function":"parent",
		"candidate_function":"candidate","transaction_implementation_sha256":"source",
		"running_executable_sha256":"exe","complete_function_inverse_verified":true,
		"restored_output_bit_identical_on_fixed_text":true,"observed_text_retention":{"passed":true},
		"budget":{"calls":3},"errors":["historical diagnostic"]});
	let mut current = previous.clone();
	current["errors"] = json!([]);
	execution::validate_replayed_evidence(&previous, &current).unwrap();
	current["phase_ledger"]["reserved"] = json!(2);
	assert!(execution::validate_replayed_evidence(&previous, &current).is_err());
	let mut current = previous.clone();
	current["parent_function"] = json!("different graph");
	assert!(execution::validate_replayed_evidence(&previous, &current).is_err());
}

fn synthetic_members() -> (Vec<model::CompactMember>, u64) {
	let mut offset = 8u64;
	let members = model::scope()
		.into_iter()
		.map(|(name, indices, length)| {
			let row = model::CompactMember {
				extent: model::Extent {
					name,
					file_offset: offset,
					byte_length: length,
				},
				before_after_hex: "0000803f00000040".repeat(indices.len()),
			};
			offset += length;
			row
		})
		.collect();
	(members, offset)
}

fn header_fixture() -> (Value, Vec<u8>) {
	let mut directory = serde_json::Map::new();
	let mut offset = 0;
	for (name, shape) in kernel::profile::expected_shapes() {
		let end = offset + shape.iter().product::<usize>() * 4;
		directory.insert(
			name,
			json!({"dtype":"F32","shape":shape,"data_offsets":[offset,end]}),
		);
		offset = end;
	}
	(Value::Object(directory), vec![0u8; offset])
}

fn encoded(header: &Value, body: &[u8]) -> Vec<u8> {
	let header = serde_json::to_vec(header).unwrap();
	let mut raw = (header.len() as u64).to_le_bytes().to_vec();
	raw.extend_from_slice(&header);
	raw.extend_from_slice(body);
	raw
}

#[test]
fn derived_scope_is_fixed_12_members_and_19008_original_locations() {
	let (members, bytes) = synthetic_members();
	let forward = model::expand(&members, bytes, false).unwrap();
	let inverse = model::expand(&members, bytes, true).unwrap();
	assert_eq!(forward.len(), 19_008);
	assert_eq!(
		members
			.iter()
			.map(|x| x.before_after_hex.len())
			.sum::<usize>(),
		304_128
	);
	for (a, b) in forward.iter().zip(inverse) {
		assert_eq!(a.file_offset, b.file_offset);
		assert_eq!(a.expected_hex, b.replacement_hex);
		assert_eq!(a.replacement_hex, b.expected_hex);
	}
	for (name, indices, _) in model::scope() {
		if name.ends_with("read.weight") {
			assert_eq!(indices.len(), 3072);
			assert!(indices.iter().all(|index| matches!(index % 5, 1 | 2)));
		} else {
			assert!(name.ends_with("output.bias"));
			assert_eq!(indices, (0..96).collect::<Vec<_>>());
		}
	}
}

#[test]
fn compact_scope_rejects_member_reorder_overlap_and_nonfinite_words() {
	let (members, bytes) = synthetic_members();
	let mut changed = members.clone();
	changed.swap(0, 1);
	assert!(model::expand(&changed, bytes, false).is_err());
	let mut changed = members.clone();
	changed[1].extent.file_offset = changed[0].extent.file_offset;
	assert!(model::expand(&changed, bytes, false).is_err());
	let mut changed = members.clone();
	changed[0].before_after_hex.replace_range(8..16, "0000807f");
	assert!(model::expand(&changed, bytes, false).is_err());
	let mut changed = members;
	changed[0].before_after_hex.push_str("0000803f00000040");
	assert!(model::expand(&changed, bytes, false).is_err());
}

#[test]
fn fixed_safetensors_rejects_offset_alias_before_tensor_identity() {
	let (mut header, body) = header_fixture();
	header["mixer.0.read.weight"]["data_offsets"] = json!([0, 96 * 80 * 4]);
	let error = model::bind(&encoded(&header, &body), kernel::profile::PARENT_WORD_SHA)
		.err()
		.unwrap();
	assert!(error.to_string().contains("contiguous extent differs"));
}

#[test]
fn fixed_safetensors_rejects_unknown_extra_tensor_and_duplicate_json_keys() {
	let (mut header, body) = header_fixture();
	header["foreign.weight"] = json!({"dtype":"F32","shape":[1],"data_offsets":[0,4]});
	let error = model::bind(&encoded(&header, &body), kernel::profile::PARENT_WORD_SHA)
		.err()
		.unwrap();
	assert!(error.to_string().contains("fixed 126-tensor directory"));
	let duplicate = br#"{"a":{},"a":{}}"#;
	let mut bytes = (duplicate.len() as u64).to_le_bytes().to_vec();
	bytes.extend_from_slice(duplicate);
	assert!(model::bind(&bytes, kernel::profile::PARENT_WORD_SHA).is_err());
}

#[test]
fn fixed_safetensors_rejects_wrong_dtype_shape_and_nonfinite_payload() {
	let (original, body) = header_fixture();
	for (field, value) in [("dtype", json!("F16")), ("shape", json!([80, 96]))] {
		let mut header = original.clone();
		header["mixer.0.read.weight"][field] = value;
		assert!(model::bind(&encoded(&header, &body), kernel::profile::PARENT_WORD_SHA).is_err());
	}
	let mut nonfinite = body;
	nonfinite[..4].copy_from_slice(&f32::INFINITY.to_le_bytes());
	let error = model::bind(
		&encoded(&original, &nonfinite),
		kernel::profile::PARENT_WORD_SHA,
	)
	.err()
	.unwrap();
	assert!(error.to_string().contains("nonfinite fixed model word"));
}

#[test]
fn function_identity_cannot_drop_graph_route_reset_or_token_contract() {
	let function = model::Function::new(
		"1".repeat(64),
		model::Graph::OriginalActive,
		&"2".repeat(64),
	);
	function.validate().unwrap();
	let mut altered = function.clone();
	altered.request_route = "production".into();
	assert!(altered.validate().is_err());
	let mut altered = function.clone();
	altered.initial_state_contract = "live_unknown".into();
	assert!(altered.validate().is_err());
	let mut altered = function.clone();
	altered.input_i64_sha256 = "3".repeat(64);
	assert!(altered.validate().is_err());
	let mut altered = function;
	altered.graph = model::Graph::ConditionalZeroShiftPredictive;
	assert!(altered.validate().is_err());
	assert!(model::tokens(&vec![0; 1728]).is_err());
}

#[test]
fn complete_compact_manifest_stays_below_existing_cap_and_inverse_binds_parent() {
	let (members, size) = synthetic_members();
	let p = Plan {
		schema: "hepta.avtext-derived.plan.v1".into(),
		input: Input {
			token_u16_hex: "00".repeat(1728),
			maximum_update_l2_norm: 200.0,
		},
		authority: json!({"source_path":"/fixture/parent.safetensors"}),
		roots: vec![PathBuf::from("/fixture")],
		state: PathBuf::from("/fixture/state"),
		implementation_sha256: "3".repeat(64),
		evaluator_source_sha256: "2".repeat(64),
		running_executable_sha256: "4".repeat(64),
		budget: budget(),
		source_size_bytes: size,
		parent: model::Function::new(
			"1".repeat(64),
			model::Graph::OriginalActive,
			&"2".repeat(64),
		),
		candidate: model::Function::new(
			"5".repeat(64),
			model::Graph::ConditionalZeroShiftPredictive,
			&"2".repeat(64),
		),
		members,
		exact_norm_budget: Value::Null,
		admissible: true,
	};
	// This private structural fixture deliberately cannot pass source admission:
	// its token and complete model digests are not the actual qualified checkpoint.
	let forward = artifact::Manifest::from_plan(&p, false).unwrap();
	let inverse = artifact::Manifest::from_plan(&p, true).unwrap();
	assert!(serde_json::to_vec(&forward).unwrap().len() < 512 * 1024);
	assert!(serde_json::to_vec(&inverse).unwrap().len() < 512 * 1024);
	assert_ne!(forward.artifact_id, inverse.artifact_id);
	assert_eq!(inverse.parent_artifact_id, Some(forward.artifact_id));
	assert_eq!(inverse.target_sha256, p.parent.artifact_sha256);
	assert_eq!(
		inverse.function_capsule["function"],
		serde_json::to_value(p.parent).unwrap()
	);
	assert!(inverse
		.source_path
		.starts_with("/fixture/state/weight-artifacts-v1/wc1_"));
	assert!(inverse.inverse);
}
