// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure ABI and bounded-span controls; no native execution or machine proof.
use super::*;

fn change(offset: u64, before: u32, after: u32) -> ByteChange {
	ByteChange {
		index: offset / 4,
		file_offset: offset,
		expected_hex: super::super::super::hex(&before.to_le_bytes()),
		replacement_hex: super::super::super::hex(&after.to_le_bytes()),
	}
}

#[cfg(hia_weight_owned_contract)]
fn selection_arguments() -> Value {
	json!({
		"catalog_sha256":crate::mcp::hia_contract::catalog_sha256(), "consumer_schema":CONSUMER,
		"context":{"id":"synthetic-context","sha256":"c".repeat(64)},
		"target_slot":"synthetic-slot","expected_current":{"generation":"1","epoch":"2"},
		"expected_artifact":{"id":"synthetic-image","sha256":"a".repeat(64),
			"uri":"hia://artifacts/synthetic-image"},
	})
}

fn sample() -> (Vec<u8>, Vec<u8>, Vec<ByteChange>, ReturnedBytes) {
	let changes = vec![change(108, 0, 0x3f800000), change(124, 0, 0x40000000)];
	let (mut plan, start, extent) = affected_span(&changes, 160).unwrap();
	assert_eq!((start, extent), (108, 20));
	put(&mut plan, 16, start);
	put(&mut plan, 24, extent as u64);
	let initial = vec![0_u8; extent];
	let transformed = expected_window(&initial, start, &changes).unwrap();
	let count = initial
		.iter()
		.zip(&transformed)
		.filter(|(a, b)| a != b)
		.count() as u64;
	let mut receipt = vec![0_u8; 64];
	receipt[..8].copy_from_slice(RESPONSE);
	for (offset, value) in [
		(8, 0),
		(16, count),
		(24, u64::MAX),
		(32, start),
		(40, extent as u64),
		(48, changes.len() as u64),
		(56, 0),
	] {
		put(&mut receipt, offset, value);
	}
	let returned = ReturnedBytes {
		code: 64,
		buffers: vec![plan.clone(), transformed, receipt],
		evidence: json!({
			"acquisition":{"owner_sha256":"1".repeat(64)},
			"invocation_owner_sha256":"2".repeat(64),
			"invocation_operation":{"job_id":"synthetic-original-job"},
			"receipt":{"synthetic_test_only":true},
			"response":{"result":{"observation_receipt":{"sha256":"3".repeat(64)}}},
		}),
	};
	(plan, initial, changes, returned)
}

#[cfg(hia_weight_owned_contract)]
#[test]
fn selection_is_data_and_cannot_supply_original_key_or_execution_authority() {
	let arguments = selection_arguments();
	let selection =
		ProviderSelection::new(arguments.clone(), PathBuf::from("/synthetic-controller")).unwrap();
	let binding = selection.binding_value().unwrap();
	assert_eq!(binding["whole_helper_machine_refinement_asserted"], false);
	assert_eq!(binding["production_eligibility_granted"], false);
	assert_eq!(binding["selection"], arguments);
	assert!(ProviderSelection::new(arguments.clone(), PathBuf::from("relative")).is_err());
	for (field, value) in [
		("request_key", json!("replacement-key")),
		("host", json!("replacement-host")),
		("native_pointer", json!(7)),
		("profile", json!("replacement-profile")),
		("consumer_schema", json!("unreviewed-v2")),
	] {
		let mut bad = arguments.clone();
		bad[field] = value;
		assert!(
			ProviderSelection::new(bad, PathBuf::from("/synthetic-controller")).is_err(),
			"{field}"
		);
	}
}

#[test]
fn affected_span_admits_exact_64k_and_keeps_original_model_and_edit_caps() {
	let start = 4096;
	let edits = vec![
		change(start, 0, 1),
		change(start + MAX_AFFECTED_SPAN as u64 - 4, 0, 2),
	];
	let (plan, found, extent) = affected_span(&edits, MAX_MODEL).unwrap();
	assert_eq!((found, extent), (start, MAX_AFFECTED_SPAN));
	assert!(plan.len() + extent + 64 <= provider::MAX_OWNED_BYTES);
	let mut too_wide = edits;
	too_wide[1].file_offset += 1;
	assert!(affected_span(&too_wide, MAX_MODEL).is_err());
	let maximum: Vec<_> = (0..MAX_EDITS).map(|i| change(i as u64 * 4, 0, 1)).collect();
	assert!(affected_span(&maximum, 4096).is_ok());
	let mut too_many = maximum;
	too_many.push(change(4096, 0, 1));
	assert!(affected_span(&too_many, 4100).is_err());
	assert!(affected_span(&[change(0, 0, 1)], MAX_MODEL + 1).is_err());
}

#[test]
fn affected_span_rejects_unordered_overlap_width_and_source_overflow() {
	for edits in [
		vec![change(12, 0, 1), change(4, 0, 1)],
		vec![change(4, 0, 1), change(6, 0, 1)],
		vec![change(31, 0, 1)],
		vec![change(u64::MAX - 1, 0, 1)],
	] {
		assert!(affected_span(&edits, 32).is_err());
	}
	let mut malformed = change(0, 0, 1);
	malformed.expected_hex = "000000".into();
	malformed.replacement_hex = "000001".into();
	assert!(affected_span(&[malformed], 32).is_err());
	assert!(affected_span(&[], 32).is_err());
}

#[test]
fn returned_success_requires_core_64_status_zero_and_exact_unedited_bytes() {
	let (plan, initial, changes, returned) = sample();
	let (actual, count) = validate_returned(&plan, &initial, &changes, &returned).unwrap();
	assert_eq!(actual, expected_window(&initial, 108, &changes).unwrap());
	assert_eq!(count, 3);
	assert!(actual[4..16].iter().all(|byte| *byte == 0));
}

#[test]
fn returned_refuses_every_receipt_binding_and_buffer_frame_mutation() {
	for case in 0..16 {
		let (plan, initial, changes, mut returned) = sample();
		match case {
			0 => returned.code = 0,
			1 => returned.code = u32::MAX,
			2 => {
				returned.buffers[2].pop();
			}
			3 => returned.buffers[2][0] ^= 1,
			4 => put(&mut returned.buffers[2], 8, 1),
			5 => put(&mut returned.buffers[2], 16, 0),
			6 => put(&mut returned.buffers[2], 24, 0),
			7 => put(&mut returned.buffers[2], 32, 109),
			8 => put(&mut returned.buffers[2], 40, 21),
			9 => put(&mut returned.buffers[2], 48, 3),
			10 => put(&mut returned.buffers[2], 56, 1),
			11 => returned.buffers[0][0] ^= 1,
			12 => {
				returned.buffers[1].push(0);
			}
			13 => returned.buffers[1][8] = 7,
			14 => {
				returned.buffers.pop();
			}
			15 => returned.buffers[1][0] ^= 1,
			_ => unreachable!(),
		}
		assert!(
			validate_returned(&plan, &initial, &changes, &returned).is_err(),
			"case {case}"
		);
	}
}

#[test]
fn expected_source_bytes_are_compared_before_a_remote_request_is_authorized() {
	let (_, mut initial, changes, _) = sample();
	initial[0] = 1;
	assert!(expected_window(&initial, 108, &changes).is_err());
	assert!(expected_window(&initial, 109, &changes).is_err());
}

#[test]
fn terminal_projection_retains_original_owner_and_marks_bad_output_rejected() {
	let (plan, initial, changes, mut returned) = sample();
	returned.code = 0;
	let (record, result) = invocation_record(
		&json!({"request_key":"synthetic-fixed-original"}),
		&plan,
		&initial,
		&changes,
		Invocation::Returned(returned),
	)
	.unwrap();
	assert!(result.is_err());
	assert_eq!(record["helper_result_admitted"], false);
	assert_eq!(record["result"]["code"], 0);
	assert_eq!(record["invocation_owner_sha256"], "2".repeat(64));
	assert_eq!(
		record["invocation_operation"]["job_id"],
		"synthetic-original-job"
	);
}

#[test]
fn unknown_or_rejected_original_observation_never_becomes_a_complete_transform() {
	let pending: Observation<u32> = Observation::AwaitOriginal {
		tool: "hia_slot_invoke",
		response: json!({"status":"unknown"}),
	};
	assert!(complete(pending, "invocation")
		.unwrap_err()
		.to_string()
		.contains("original cohort request"));
	let rejected: Observation<u32> = Observation::Rejected {
		tool: "hia_slot_acquire",
		response: json!({"status":"rejected","error":{"code":"E_HIA_GENERATION_STALE"}}),
	};
	assert!(complete(rejected, "acquisition")
		.unwrap_err()
		.to_string()
		.contains("E_HIA_GENERATION_STALE"));
	assert_eq!(
		complete(Observation::Complete(64_u32), "synthetic").unwrap(),
		64
	);
}

#[cfg(hia_weight_owned_contract)]
#[tokio::test]
async fn effectful_transform_refuses_no_intent_before_provider_or_output_activity() {
	let temp = tempfile::tempdir().unwrap();
	let path = temp.path().join("source");
	tokio::fs::write(&path, [0_u8; 4]).await.unwrap();
	let mut input = tokio::fs::File::open(&path).await.unwrap();
	let mut output = tokio::fs::File::create(temp.path().join("unpublished"))
		.await
		.unwrap();
	let selection = ProviderSelection::new(selection_arguments(), temp.path().to_owned()).unwrap();
	let error = Transform::transform(
		&selection,
		&mut input,
		Some(&mut output),
		&[change(0, 0, 1)],
		4,
		None,
	)
	.await
	.unwrap_err();
	assert!(error.to_string().contains("durable cohort intent"));
	assert_eq!(output.metadata().await.unwrap().len(), 0);
	assert_eq!(tokio::fs::read(path).await.unwrap(), vec![0_u8; 4]);
}

#[cfg(hia_weight_owned_contract)]
#[test]
fn confirmed_provider_rejection_is_fenced_and_cannot_become_a_new_invocation() {
	let request = json!({"request_key":"synthetic-original"});
	let response = json!({
		"contract_version":"hepta.hia.agent-native.v1","request_id":"synthetic-response",
		"status":"rejected","error":{"code":"E_HIA_ABI","phase":"execution",
			"message":"synthetic refused ABI","retry_action":"correct_input","details_artifact":null},
	});
	let record = provider_rejection(&request, response.clone()).unwrap();
	assert_eq!(
		retained_rejection(Some(&record), &request).unwrap(),
		Some(record.clone())
	);
	assert!(rejected_result(&record).is_err());
	assert!(retained_rejection(Some(&record), &json!({"request_key":"replacement"})).is_err());
	let mut changed = record;
	changed["helper_result_admitted"] = json!(true);
	assert!(retained_rejection(Some(&changed), &request).is_err());
	let mut uncertain = response;
	uncertain["error"]["retry_action"] = json!("observe_original");
	assert!(provider_rejection(&request, uncertain).is_err());
}

#[test]
fn completed_phase_requires_full_original_owner_operation_not_an_image_hash() {
	let complete = json!({
		"owner_sha256":"a".repeat(64),
		"operation":{"host":"synthetic","job_id":"original","request_sha256":"b".repeat(64),"report_artifact":null},
	});
	assert!(original_owner(Some(&complete), "owner_sha256", "operation")
		.unwrap()
		.is_some());
	assert!(original_owner(None, "owner_sha256", "operation")
		.unwrap()
		.is_none());
	let mut missing = complete;
	missing.as_object_mut().unwrap().remove("operation");
	assert!(original_owner(Some(&missing), "owner_sha256", "operation").is_err());
}

#[test]
fn two_byte_words_preserve_original_f16_bf16_raw_replacement_semantics() {
	for (before, after) in [([0x00, 0x3c], [0x00, 0x40]), ([0x80, 0x3f], [0x00, 0x40])] {
		let changes = vec![ByteChange {
			index: 0,
			file_offset: 100,
			expected_hex: super::super::super::hex(&before),
			replacement_hex: super::super::super::hex(&after),
		}];
		let (mut plan, start, extent) = affected_span(&changes, 102).unwrap();
		assert_eq!((start, extent), (100, 2));
		put(&mut plan, 16, start);
		put(&mut plan, 24, extent as u64);
		let changed = before.iter().zip(&after).filter(|(a, b)| a != b).count() as u64;
		let mut receipt = vec![0_u8; 64];
		receipt[..8].copy_from_slice(RESPONSE);
		for (at, value) in [
			(8, 0),
			(16, changed),
			(24, u64::MAX),
			(32, start),
			(40, 2),
			(48, 1),
		] {
			put(&mut receipt, at, value);
		}
		let returned = ReturnedBytes {
			code: 64,
			buffers: vec![plan.clone(), after.to_vec(), receipt],
			evidence: Value::Null,
		};
		assert_eq!(
			validate_returned(&plan, &before, &changes, &returned).unwrap(),
			(after.to_vec(), changed)
		);
	}
}
