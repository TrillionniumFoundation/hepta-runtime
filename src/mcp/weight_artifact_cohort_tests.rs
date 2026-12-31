// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Owner-level cohort failure, recovery, budget and optimizer contract checks.

use super::*;

fn key(value: u8) -> String {
	format!("{value:02x}").repeat(32)
}

fn encoded() -> Vec<u8> {
	let mut header = serde_json::to_vec(&json!({
		"weight":{"dtype":"F32","shape":[1,2],"data_offsets":[0,8]},
		"bias":{"dtype":"F32","shape":[1],"data_offsets":[8,12]}
	}))
	.unwrap();
	while !header.len().is_multiple_of(8) {
		header.push(b' ');
	}
	let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
	bytes.extend(header);
	for value in [1_f32, -3., 2.] {
		bytes.extend(value.to_le_bytes());
	}
	bytes
}

fn member(name: &str, before: f32, after: f32) -> Member {
	Member {
		tensor_name: name.into(),
		edits: vec![ExactElementEdit {
			index: 0,
			expected_hex: hex(&before.to_le_bytes()),
			replacement_hex: hex(&after.to_le_bytes()),
		}],
		maximum_update_l2_norm: 1.,
	}
}

fn parameters(path: &Path, bytes: &[u8]) -> PatchParams {
	PatchParams {
		request_id: key(1),
		path: path.to_string_lossy().into_owned(),
		expected_sha256: digest(bytes),
		identity: Identity {
			code_sha256: key(2),
			tensor_map_sha256: key(3),
			data_manifest_sha256: key(4),
			objective_sha256: key(5),
			dependency_manifest_sha256: key(6),
		},
		members: vec![member("weight", 1., 2.), member("bias", 2., 3.)],
		maximum_update_l2_norm: 1.5,
		training: TrainingContract::StatelessFresh {
			algorithm: StatelessAlgorithm::ProjectedGradientDescent,
			trainer_code_sha256: key(7),
			training_protocol_sha256: key(8),
		},
	}
}

async fn fixture() -> (tempfile::TempDir, PatchParams) {
	let temp = tempfile::tempdir().unwrap();
	let path = temp.path().join("base.safetensors");
	let bytes = encoded();
	tokio::fs::write(&path, &bytes).await.unwrap();
	let params = parameters(&path, &bytes);
	(temp, params)
}

fn encoded_f64() -> Vec<u8> {
	let mut header = serde_json::to_vec(&json!({
		"weight":{"dtype":"F64","shape":[1,2],"data_offsets":[0,16]},
		"bias":{"dtype":"F64","shape":[1],"data_offsets":[16,24]},
		"f32":{"dtype":"F32","shape":[1],"data_offsets":[24,28]},
		"f16":{"dtype":"F16","shape":[1],"data_offsets":[28,30]},
		"bf16":{"dtype":"BF16","shape":[1],"data_offsets":[30,32]}
	}))
	.unwrap();
	while !header.len().is_multiple_of(8) {
		header.push(b' ');
	}
	let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
	bytes.extend(header);
	for value in [1_f64, f64::from_bits(1), -0_f64] {
		bytes.extend(value.to_le_bytes());
	}
	bytes.extend(1_f32.to_le_bytes());
	bytes.extend(1_u16.to_le_bytes());
	bytes.extend(0x3f80_u16.to_le_bytes());
	bytes
}

async fn fixture_f64() -> (tempfile::TempDir, PatchParams) {
	let temp = tempfile::tempdir().unwrap();
	let path = temp.path().join("base-f64.safetensors");
	let bytes = encoded_f64();
	tokio::fs::write(&path, &bytes).await.unwrap();
	let mut params = parameters(&path, &bytes);
	params.members = vec![
		Member {
			tensor_name: "weight".into(),
			edits: vec![
				ExactElementEdit {
					index: 0,
					expected_hex: hex(&1_f64.to_le_bytes()),
					replacement_hex: hex(&1_f64.next_up().to_le_bytes()),
				},
				ExactElementEdit {
					index: 1,
					expected_hex: hex(&f64::from_bits(1).to_le_bytes()),
					replacement_hex: hex(&f64::from_bits(2).to_le_bytes()),
				},
			],
			maximum_update_l2_norm: 1.0,
		},
		Member {
			tensor_name: "bias".into(),
			edits: vec![ExactElementEdit {
				index: 0,
				expected_hex: hex(&(-0_f64).to_le_bytes()),
				replacement_hex: hex(&0_f64.to_le_bytes()),
			}],
			maximum_update_l2_norm: 0.0,
		},
		member("f32", 1.0, 2.0),
		Member {
			tensor_name: "f16".into(),
			edits: vec![ExactElementEdit {
				index: 0,
				expected_hex: "0100".into(),
				replacement_hex: "0200".into(),
			}],
			maximum_update_l2_norm: 1.0,
		},
		Member {
			tensor_name: "bf16".into(),
			edits: vec![ExactElementEdit {
				index: 0,
				expected_hex: "803f".into(),
				replacement_hex: "813f".into(),
			}],
			maximum_update_l2_norm: 1.0,
		},
	];
	(temp, params)
}

#[tokio::test]
async fn mixed_f64_cohort_publishes_and_reverses_all_storage_types_together() {
	let (temp, params) = fixture_f64().await;
	let result = apply(&temp, params.clone(), Boundary::None).await.unwrap();
	assert_eq!(result["members"], 5);
	assert_eq!(result["global_budget"]["elements_checked"], 6);
	assert_eq!(
		result["global_budget"]["squared_update_unit_exponent"],
		-2148
	);
	assert_eq!(result["all_members_verified"], true);
	assert_eq!(result["incumbent_pointer_modified"], false);
	assert_eq!(result["production_eligible"], false);
	assert_eq!(tokio::fs::read(&params.path).await.unwrap(), encoded_f64());
	let candidate = tokio::fs::read(result["artifact_path"].as_str().unwrap())
		.await
		.unwrap();
	assert_ne!(candidate, encoded_f64());
	let end = candidate.len();
	assert_eq!(
		&candidate[end - 32..end - 24],
		&1_f64.next_up().to_le_bytes()
	);
	assert_eq!(
		&candidate[end - 24..end - 16],
		&f64::from_bits(2).to_le_bytes()
	);
	assert_eq!(&candidate[end - 16..end - 8], &0_f64.to_le_bytes());
	let retry = apply(&temp, params.clone(), Boundary::None).await.unwrap();
	assert_eq!(retry["artifact_id"], result["artifact_id"]);
	assert_eq!(retry["reused"], true);
	let restored = restore_with_state(
		RestoreCohortParams {
			request_id: key(27),
			artifact_id: result["artifact_id"].as_str().unwrap().into(),
		},
		&temp.path().join("state"),
	)
	.await
	.unwrap();
	assert_eq!(
		tokio::fs::read(restored["artifact_path"].as_str().unwrap())
			.await
			.unwrap(),
		encoded_f64()
	);
	assert_eq!(restored["sha256"], params.expected_sha256);
}

#[tokio::test]
async fn mixed_f64_budget_keeps_contributions_lost_by_float_addition() {
	let (temp, mut params) = fixture_f64().await;
	// F32 contributes exactly 1; every other nonzero contribution must count.
	params.maximum_update_l2_norm = 1.0;
	assert!(apply(&temp, params, Boundary::None)
		.await
		.unwrap_err()
		.to_string()
		.contains("global"));
	assert_eq!(published_count(&temp).await, 0);
}

#[tokio::test]
async fn binary64_one_ulp_member_budget_is_checked_before_publication() {
	let (temp, mut params) = fixture_f64().await;
	params.members[0].maximum_update_l2_norm = 0.0;
	assert!(apply(&temp, params.clone(), Boundary::None)
		.await
		.unwrap_err()
		.to_string()
		.contains("member"));
	assert_eq!(published_count(&temp).await, 0);
	assert_eq!(tokio::fs::read(&params.path).await.unwrap(), encoded_f64());
}

#[tokio::test]
async fn one_nonfinite_f64_member_or_wrong_prior_word_refuses_entire_group() {
	for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
		let (temp, mut params) = fixture_f64().await;
		params.members[0].edits[0].replacement_hex = hex(&value.to_le_bytes());
		assert!(apply(&temp, params.clone(), Boundary::None).await.is_err());
		assert_eq!(published_count(&temp).await, 0);
		assert_eq!(tokio::fs::read(&params.path).await.unwrap(), encoded_f64());
	}
	let (temp, mut params) = fixture_f64().await;
	params.members[0].edits[0].expected_hex = hex(&1_f64.next_up().to_le_bytes());
	assert!(apply(&temp, params.clone(), Boundary::None).await.is_err());
	assert_eq!(published_count(&temp).await, 0);
	assert_eq!(tokio::fs::read(&params.path).await.unwrap(), encoded_f64());
}

#[tokio::test]
async fn legacy_format_f32_manifest_keeps_original_units_and_can_reverse() {
	// This is a generated compatibility fixture, not an old binary execution.
	let (temp, params) = fixture().await;
	let state = temp.path().join("state");
	let created = apply(&temp, params.clone(), Boundary::None).await.unwrap();
	let root = state.join("weight-artifacts-v1");
	let mut legacy = read_cohort(&root, created["artifact_id"].as_str().unwrap())
		.await
		.unwrap();
	legacy.global_budget = serde_json::to_value(
		super::super::super::weight_norm::check_pairs([(1_f32, 2.), (2_f32, 3.)], 1.5).unwrap(),
	)
	.unwrap();
	legacy.member_budgets = vec![
		serde_json::to_value(
			super::super::super::weight_norm::check_pairs([(2_f32, 3.)], 1.).unwrap(),
		)
		.unwrap(),
		serde_json::to_value(
			super::super::super::weight_norm::check_pairs([(1_f32, 2.)], 1.).unwrap(),
		)
		.unwrap(),
	];
	legacy.artifact_id = manifest_id(&legacy).unwrap();
	let legacy_path = root.join(&legacy.artifact_id);
	private_directory(&legacy_path).await.unwrap();
	let model = tokio::fs::read(created["artifact_path"].as_str().unwrap())
		.await
		.unwrap();
	let manifest = serde_json::to_vec(&legacy).unwrap();
	write_record(&legacy_path, "model.safetensors", &model)
		.await
		.unwrap();
	write_record(&legacy_path, "manifest.json", &manifest)
		.await
		.unwrap();
	let verified = read_cohort(&root, &legacy.artifact_id).await.unwrap();
	assert_eq!(verified.global_budget["squared_update_unit_exponent"], -298);
	let before_count = published_count(&temp).await;
	let restored = restore_with_state(
		RestoreCohortParams {
			request_id: key(29),
			artifact_id: legacy.artifact_id.clone(),
		},
		&state,
	)
	.await
	.unwrap();
	assert_eq!(restored["sha256"], params.expected_sha256);
	assert_eq!(
		restored["global_budget"]["squared_update_unit_exponent"],
		-2148
	);
	assert_eq!(
		tokio::fs::read(restored["artifact_path"].as_str().unwrap())
			.await
			.unwrap(),
		encoded()
	);
	assert_eq!(
		tokio::fs::read(legacy_path.join("manifest.json"))
			.await
			.unwrap(),
		manifest
	);
	assert_eq!(
		tokio::fs::read(legacy_path.join("model.safetensors"))
			.await
			.unwrap(),
		model
	);
	assert_eq!(published_count(&temp).await, before_count + 1);
	let retry = restore_with_state(
		RestoreCohortParams {
			request_id: key(29),
			artifact_id: legacy.artifact_id.clone(),
		},
		&state,
	)
	.await
	.unwrap();
	assert_eq!(retry["artifact_id"], restored["artifact_id"]);
	assert_eq!(retry["reused"], true);
	tokio::fs::write(
		legacy_path.join("model.safetensors"),
		b"corrupted legacy fixture",
	)
	.await
	.unwrap();
	assert!(read_cohort(&root, &legacy.artifact_id).await.is_err());
	assert!(restore_with_state(
		RestoreCohortParams {
			request_id: key(30),
			artifact_id: legacy.artifact_id
		},
		&state,
	)
	.await
	.is_err());
	assert_eq!(published_count(&temp).await, before_count + 1);
}

#[tokio::test]
async fn incompatible_implementation_intent_refuses_same_key_without_republication() {
	// Simulate a different implementation binding; do not relabel this as a
	// previous-owner integration run or use a new forward key after refusal.
	for point in [Boundary::Intent, Boundary::Completed] {
		let (temp, params) = fixture().await;
		assert!(apply(&temp, params.clone(), point).await.is_err());
		let journal = temp
			.path()
			.join("state/weight-cohort-journal-v1")
			.join(&params.request_id);
		let intent_path = journal.join("intent.json");
		let mut old: Intent =
			serde_json::from_slice(&tokio::fs::read(&intent_path).await.unwrap()).unwrap();
		old.request_digest = key(99);
		let old_bytes = serde_json::to_vec(&old).unwrap();
		tokio::fs::write(&intent_path, &old_bytes).await.unwrap();
		let outcome_before = tokio::fs::read(journal.join("outcome.json")).await.ok();
		let model_path = temp
			.path()
			.join("state/weight-artifacts-v1")
			.join(&old.artifact_id)
			.join("model.safetensors");
		let model_before = tokio::fs::read(&model_path).await.ok();
		let count_before = published_count(&temp).await;
		assert!(apply(&temp, params, Boundary::None)
			.await
			.unwrap_err()
			.to_string()
			.contains("conflicts"));
		assert_eq!(tokio::fs::read(&intent_path).await.unwrap(), old_bytes);
		assert_eq!(
			tokio::fs::read(journal.join("outcome.json")).await.ok(),
			outcome_before
		);
		assert_eq!(tokio::fs::read(&model_path).await.ok(), model_before);
		assert_eq!(published_count(&temp).await, count_before);
	}
}

async fn apply(temp: &tempfile::TempDir, params: PatchParams, point: Boundary) -> Result<Value> {
	apply_with_roots(
		params,
		&[temp.path().to_owned()],
		&temp.path().join("state"),
		None,
		None,
		point,
	)
	.await
}

async fn published_count(temp: &tempfile::TempDir) -> usize {
	let root = temp.path().join("state/weight-artifacts-v1");
	let Ok(mut files) = tokio::fs::read_dir(root).await else {
		return 0;
	};
	let mut count = 0;
	while let Some(entry) = files.next_entry().await.unwrap() {
		if valid_id(&entry.file_name().to_string_lossy()) {
			count += 1;
		}
	}
	count
}

#[tokio::test]
async fn whole_cohort_roundtrip_and_original_forward_owner_readback() {
	let (temp, params) = fixture().await;
	let result = apply(&temp, params.clone(), Boundary::None).await.unwrap();
	assert_eq!(result["members"], 2);
	assert_eq!(result["global_budget"]["elements_checked"], 2);
	assert_eq!(result["all_members_verified"], true);
	assert_eq!(result["production_eligible"], false);
	assert_eq!(result["incumbent_pointer_modified"], false);
	assert_eq!(result["optimizer_state_migrated"], false);
	assert_eq!(tokio::fs::read(&params.path).await.unwrap(), encoded());
	let id = result["artifact_id"].as_str().unwrap();
	let state = temp.path().join("state");
	let (mut pinned, meta, sha) = super::super::open_pinned_artifact(id, &state)
		.await
		.unwrap();
	assert_eq!(file_hash(&mut pinned, meta.len()).await.unwrap(), sha);
	assert_eq!(sha, result["sha256"]);
	let repeated = apply(&temp, params, Boundary::None).await.unwrap();
	assert_eq!(result["artifact_id"], repeated["artifact_id"]);
	assert_eq!(repeated["reused"], true);
	let restored = restore_with_state(
		RestoreCohortParams {
			request_id: key(11),
			artifact_id: id.into(),
		},
		&state,
	)
	.await
	.unwrap();
	assert_eq!(
		tokio::fs::read(restored["artifact_path"].as_str().unwrap())
			.await
			.unwrap(),
		encoded()
	);
	assert_eq!(restored["training_contract"]["policy"], "inference_only");
	assert!(restore_with_state(
		RestoreCohortParams {
			request_id: key(12),
			artifact_id: restored["artifact_id"].as_str().unwrap().into()
		},
		&state
	)
	.await
	.is_err());
	assert_eq!(published_count(&temp).await, 2);
}

#[tokio::test]
async fn one_global_budget_rejects_individually_valid_members() {
	let (temp, mut params) = fixture().await;
	params.maximum_update_l2_norm = 1.4;
	assert!(apply(&temp, params, Boundary::None)
		.await
		.unwrap_err()
		.to_string()
		.contains("global"));
	assert_eq!(published_count(&temp).await, 0);
}

#[tokio::test]
async fn cohort_keeps_storage_width_bound_to_the_actual_tensor_dtype() {
	let (temp, mut params) = fixture().await;
	let original = tokio::fs::read(&params.path).await.unwrap();
	params.members[0].edits[0].expected_hex = hex(&1_f64.to_le_bytes());
	params.members[0].edits[0].replacement_hex = hex(&2_f64.to_le_bytes());
	assert!(apply(&temp, params.clone(), Boundary::None)
		.await
		.unwrap_err()
		.to_string()
		.contains("byte length differs"));
	assert_eq!(published_count(&temp).await, 0);
	assert_eq!(tokio::fs::read(&params.path).await.unwrap(), original);
	assert_eq!(
		represented_value("F64", &hex(&1_f64.to_le_bytes())).unwrap(),
		1.0
	);
}

#[tokio::test]
async fn member_budget_and_one_wrong_expected_byte_reject_the_whole_group() {
	let (temp, mut params) = fixture().await;
	params.members[1].maximum_update_l2_norm = 0.5;
	assert!(apply(&temp, params.clone(), Boundary::None).await.is_err());
	params.members[1].maximum_update_l2_norm = 1.;
	params.members[1].edits[0].expected_hex = hex(&4_f32.to_le_bytes());
	params.members[1].edits[0].replacement_hex = hex(&5_f32.to_le_bytes());
	assert!(apply(&temp, params, Boundary::None).await.is_err());
	assert_eq!(published_count(&temp).await, 0);
}

#[tokio::test]
async fn original_total_cap_and_unique_tensor_rule_cannot_be_sharded_away() {
	let (temp, mut params) = fixture().await;
	params.members.push(params.members[0].clone());
	assert!(apply(&temp, params.clone(), Boundary::None)
		.await
		.unwrap_err()
		.to_string()
		.contains("sharding"));
	params.members.pop();
	params.members[0].edits = (0..1024)
		.map(|index| ExactElementEdit {
			index,
			expected_hex: "00000000".into(),
			replacement_hex: "00000000".into(),
		})
		.collect();
	assert!(apply(&temp, params, Boundary::None)
		.await
		.unwrap_err()
		.to_string()
		.contains("1024"));
	assert_eq!(published_count(&temp).await, 0);
}

#[tokio::test]
async fn continuation_policy_must_be_explicit_and_stateful_reuse_is_unrepresentable() {
	let (temp, params) = fixture().await;
	let mut missing = serde_json::to_value(&params).unwrap();
	missing.as_object_mut().unwrap().remove("training");
	assert!(serde_json::from_value::<PatchParams>(missing).is_err());
	for invalid in [
		json!({"policy":"preserve"}),
		json!({"policy":"stateless_fresh","algorithm":"projected_gradient_descent","trainer_code_sha256":key(7),"training_protocol_sha256":key(8),"old_optimizer_checkpoint":"momentum.pt"}),
	] {
		let mut value = serde_json::to_value(&params).unwrap();
		value["training"] = invalid;
		assert!(serde_json::from_value::<PatchParams>(value).is_err());
	}
	let mut inference = params;
	inference.training = TrainingContract::InferenceOnly;
	let result = apply(&temp, inference, Boundary::None).await.unwrap();
	assert_eq!(result["training_contract"]["policy"], "inference_only");
	assert_eq!(result["training_owner_verification_required"], true);
}

#[tokio::test]
async fn every_durable_boundary_recovers_by_reading_the_original_owner() {
	for point in [
		Boundary::Intent,
		Boundary::Staged,
		Boundary::Published,
		Boundary::Completed,
	] {
		let (temp, params) = fixture().await;
		assert!(apply(&temp, params.clone(), point).await.is_err());
		let should_exist = matches!(point, Boundary::Published | Boundary::Completed);
		assert_eq!(published_count(&temp).await, usize::from(should_exist));
		let resumed = apply(&temp, params.clone(), Boundary::None).await.unwrap();
		assert_eq!(resumed["reused"], should_exist);
		assert_eq!(
			resumed["recovered_publication"],
			point == Boundary::Published
		);
		assert_eq!(published_count(&temp).await, 1);
		assert_eq!(tokio::fs::read(&params.path).await.unwrap(), encoded());
		let root = temp.path().join("state/weight-artifacts-v1");
		let mut entries = tokio::fs::read_dir(root).await.unwrap();
		while let Some(entry) = entries.next_entry().await.unwrap() {
			assert!(!entry.file_name().to_string_lossy().starts_with(".pending-"));
		}
	}
}

#[tokio::test]
async fn changed_source_or_changed_request_cannot_resume_an_admitted_intent() {
	let (temp, params) = fixture().await;
	assert!(apply(&temp, params.clone(), Boundary::Intent)
		.await
		.is_err());
	let mut changed = params.clone();
	changed.identity.objective_sha256 = key(88);
	assert!(apply(&temp, changed, Boundary::None)
		.await
		.unwrap_err()
		.to_string()
		.contains("conflicts"));
	let mut bytes = encoded();
	let last = bytes.len() - 1;
	bytes[last] ^= 1;
	tokio::fs::write(&params.path, bytes).await.unwrap();
	assert!(apply(&temp, params, Boundary::None).await.is_err());
	assert_eq!(published_count(&temp).await, 0);
}

#[tokio::test]
async fn missing_or_corrupted_published_outputs_are_never_silently_recreated() {
	for remove in [false, true] {
		let (temp, params) = fixture().await;
		let result = apply(&temp, params.clone(), Boundary::None).await.unwrap();
		let path = Path::new(result["artifact_path"].as_str().unwrap());
		if remove {
			tokio::fs::remove_dir_all(path.parent().unwrap())
				.await
				.unwrap();
		} else {
			tokio::fs::write(path, b"corrupted").await.unwrap();
		}
		assert!(apply(&temp, params, Boundary::None).await.is_err());
		if remove {
			assert!(!path.exists());
		} else {
			assert_eq!(tokio::fs::read(path).await.unwrap(), b"corrupted");
		}
	}
}

#[tokio::test]
async fn interrupted_stage_symlink_is_rejected_without_touching_target() {
	let (temp, params) = fixture().await;
	assert!(apply(&temp, params.clone(), Boundary::Staged)
		.await
		.is_err());
	let root = temp.path().join("state/weight-artifacts-v1");
	let mut entries = tokio::fs::read_dir(&root).await.unwrap();
	let stage = entries.next_entry().await.unwrap().unwrap().path();
	let model = stage.join("model.safetensors");
	tokio::fs::remove_file(&model).await.unwrap();
	let outside = temp.path().join("unrelated");
	tokio::fs::write(&outside, b"keep").await.unwrap();
	std::os::unix::fs::symlink(&outside, &model).unwrap();
	assert!(apply(&temp, params, Boundary::None).await.is_err());
	assert_eq!(tokio::fs::read(outside).await.unwrap(), b"keep");
	assert_eq!(published_count(&temp).await, 0);
}

#[tokio::test]
async fn simultaneous_identical_requests_publish_once_under_the_original_lock() {
	let (temp, params) = fixture().await;
	let (left, right) = tokio::join!(
		apply(&temp, params.clone(), Boundary::None),
		apply(&temp, params, Boundary::None)
	);
	let left = left.unwrap();
	let right = right.unwrap();
	assert_eq!(left["artifact_id"], right["artifact_id"]);
	assert_ne!(left["reused"], right["reused"]);
	assert_eq!(published_count(&temp).await, 1);
}

#[tokio::test]
async fn original_single_tensor_api_and_cohorts_share_one_store_without_lookup_confusion() {
	let (temp, params) = fixture().await;
	let cohort = apply(&temp, params.clone(), Boundary::None).await.unwrap();
	let old = PatchTensorParams {
		path: params.path,
		expected_sha256: params.expected_sha256,
		tensor_name: "weight".into(),
		edits: params.members[0].edits.clone(),
	};
	let state = temp.path().join("state");
	let single =
		super::super::apply_with_roots(old.clone(), &[temp.path().to_owned()], &state, None, None)
			.await
			.unwrap();
	let retry = super::super::apply_with_roots(old, &[temp.path().to_owned()], &state, None, None)
		.await
		.unwrap();
	assert_eq!(single["artifact_id"], retry["artifact_id"]);
	assert_eq!(retry["reused"], true);
	assert_ne!(single["sha256"], cohort["sha256"]);
}

#[test]
fn all_supported_half_values_are_exactly_represented_and_nonfinite_rejected() {
	assert_eq!(represented_value("F16", "0100").unwrap(), 2_f64.powi(-24));
	assert_eq!(represented_value("F16", "ff7b").unwrap(), 65504.);
	assert_eq!(represented_value("F16", "003c").unwrap(), 1.);
	assert_eq!(represented_value("BF16", "803f").unwrap(), 1.);
	assert_eq!(
		represented_value("F16", "0080").unwrap().to_bits(),
		(-0_f64).to_bits()
	);
	assert!(represented_value("F16", "007c").is_err());
	assert!(represented_value("BF16", "807f").is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial]
async fn cancelled_rpc_retains_both_owner_guard_and_store_lock_through_late_rename() {
	use std::os::fd::AsRawFd;
	use std::sync::atomic::{AtomicBool, Ordering};
	struct OwnerGuard(Arc<AtomicBool>);
	impl Drop for OwnerGuard {
		fn drop(&mut self) {
			self.0.store(true, Ordering::SeqCst);
		}
	}
	let (temp, params) = fixture().await;
	let state = temp.path().join("state");
	let authority = temp.path().join("authority");
	private_directory(&state).await.unwrap();
	private_directory(&authority).await.unwrap();
	let lock = authority.join(".owner.lock");
	drop(create_private(&lock).await.unwrap());
	let mut record = create_private(&authority.join(".owner.json"))
		.await
		.unwrap();
	record
		.write_all(
			&serde_json::to_vec(&json!({
				"schema":"hepta-effect-owner-fence-v1","owner":"v4","phase":"admitting",
				"epoch":7,"state_root":state,
			}))
			.unwrap(),
		)
		.await
		.unwrap();
	drop(record);
	let admission =
		crate::mcp::runtime::effect_owner_fence::test_admission_from_root(&authority, "v4", &state)
			.unwrap();
	let takeover = tokio::fs::OpenOptions::new()
		.read(true)
		.write(true)
		.open(&lock)
		.await
		.unwrap()
		.into_std()
		.await;
	let root = temp.path().join("state/weight-artifacts-v1");
	let marker = temp.path().join("entered");
	let release = temp.path().join("release");
	std::env::set_var("HEPTA_TEST_COHORT_RENAME_ROOT", &root);
	std::env::set_var("HEPTA_TEST_COHORT_RENAME_MARKER", &marker);
	std::env::set_var("HEPTA_TEST_COHORT_RENAME_RELEASE", &release);
	let dropped = Arc::new(AtomicBool::new(false));
	let guard = (OwnerGuard(dropped.clone()), admission);
	let roots = vec![temp.path().to_owned()];
	let first = params.clone();
	let caller = tokio::spawn(async move {
		retained_transaction(guard, async move {
			apply_with_roots(first, &roots, &state, None, None, Boundary::None).await
		})
		.await
	});
	let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
	while !marker.exists() {
		assert!(tokio::time::Instant::now() < deadline);
		tokio::time::sleep(Duration::from_millis(2)).await;
	}
	caller.abort();
	assert!(caller.await.unwrap_err().is_cancelled());
	assert!(
		!dropped.load(Ordering::SeqCst),
		"actual mutation still owns the effect admission guard"
	);
	assert_eq!(
		unsafe { libc::flock(takeover.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		-1
	);
	assert_eq!(
		std::io::Error::last_os_error().kind(),
		std::io::ErrorKind::WouldBlock,
		"an actual owner takeover must remain fenced after RPC cancellation"
	);
	let state = temp.path().join("state");
	let roots = vec![temp.path().to_owned()];
	let retry = tokio::spawn(async move {
		apply_with_roots(params, &roots, &state, None, None, Boundary::None).await
	});
	tokio::time::sleep(Duration::from_millis(60)).await;
	assert!(
		!retry.is_finished(),
		"same-key recovery must wait for the uncancellable rename owner"
	);
	assert_eq!(published_count(&temp).await, 0);
	tokio::fs::write(&release, b"continue").await.unwrap();
	let response = retry.await.unwrap().unwrap();
	assert_eq!(response["reused"], true);
	assert!(dropped.load(Ordering::SeqCst));
	assert_eq!(
		unsafe { libc::flock(takeover.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		0
	);
	assert_eq!(
		unsafe { libc::flock(takeover.as_raw_fd(), libc::LOCK_UN) },
		0
	);
	assert_eq!(published_count(&temp).await, 1);
	for name in [
		"HEPTA_TEST_COHORT_RENAME_ROOT",
		"HEPTA_TEST_COHORT_RENAME_MARKER",
		"HEPTA_TEST_COHORT_RENAME_RELEASE",
	] {
		std::env::remove_var(name);
	}
}

#[test]
#[ignore = "subprocess-only recovery worker"]
fn cohort_crash_worker() {
	let case = PathBuf::from(std::env::var("HEPTA_TEST_COHORT_CASE").unwrap());
	let params: PatchParams = serde_json::from_slice(&std::fs::read(&case).unwrap()).unwrap();
	let root = case.parent().unwrap().to_owned();
	let runtime = tokio::runtime::Runtime::new().unwrap();
	let response = runtime
		.block_on(apply_with_roots(
			params,
			std::slice::from_ref(&root),
			&root.join("state"),
			None,
			None,
			Boundary::None,
		))
		.unwrap();
	std::fs::write(
		std::env::var("HEPTA_TEST_COHORT_OUTPUT").unwrap(),
		serde_json::to_vec(&response).unwrap(),
	)
	.unwrap();
}

#[test]
fn real_sigkill_and_fresh_process_recovery_cover_all_four_durable_boundaries() {
	use std::os::unix::process::ExitStatusExt;
	use std::process::{Child, Command, Stdio};
	use std::time::Instant;
	struct ChildGuard(Child);
	impl Drop for ChildGuard {
		fn drop(&mut self) {
			if self.0.try_wait().ok().flatten().is_none() {
				let _ = self.0.kill();
				let _ = self.0.wait();
			}
		}
	}
	for (phase, wide) in ["intent", "staged", "published", "completed"]
		.into_iter()
		.flat_map(|phase| [(phase, false), (phase, true)])
	{
		let runtime = tokio::runtime::Runtime::new().unwrap();
		let (temp, params) = if wide {
			runtime.block_on(fixture_f64())
		} else {
			runtime.block_on(fixture())
		};
		let original = std::fs::read(&params.path).unwrap();
		let case = temp.path().join("case.json");
		std::fs::write(&case, serde_json::to_vec(&params).unwrap()).unwrap();
		let marker = temp.path().join("marker");
		let output = temp.path().join("output.json");
		let launch = |pause: bool| {
			let mut command = Command::new(std::env::current_exe().unwrap());
			command
				.args([
					"--ignored",
					"--exact",
					"mcp::weight_artifact::cohort::tests::cohort_crash_worker",
					"--nocapture",
				])
				.env("HEPTA_TEST_COHORT_CASE", &case)
				.env("HEPTA_TEST_COHORT_OUTPUT", &output)
				.env("HEPTA_TEST_COHORT_MARKER", &marker)
				.env_remove("HEPTA_TEST_COHORT_PHASE")
				.stdin(Stdio::null())
				.stdout(Stdio::null())
				.stderr(Stdio::null());
			if pause {
				command.env("HEPTA_TEST_COHORT_PHASE", phase);
			}
			ChildGuard(command.spawn().unwrap())
		};
		let mut child = launch(true);
		let deadline = Instant::now() + Duration::from_secs(15);
		while !marker.exists() {
			assert!(
				child.0.try_wait().unwrap().is_none(),
				"worker died before boundary {phase}"
			);
			assert!(Instant::now() < deadline, "boundary {phase} timed out");
			std::thread::sleep(Duration::from_millis(5));
		}
		child.0.kill().unwrap();
		assert_eq!(child.0.wait().unwrap().signal(), Some(libc::SIGKILL));
		let mut restarted = launch(false);
		let deadline = Instant::now() + Duration::from_secs(15);
		loop {
			if let Some(status) = restarted.0.try_wait().unwrap() {
				assert!(status.success(), "recovery failed at {phase}");
				break;
			}
			assert!(Instant::now() < deadline);
			std::thread::sleep(Duration::from_millis(5));
		}
		let response: Value = serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
		assert_eq!(response["all_members_verified"], true);
		assert_eq!(
			response["reused"],
			matches!(phase, "published" | "completed")
		);
		assert_eq!(std::fs::read(&params.path).unwrap(), original);
		assert_eq!(runtime.block_on(published_count(&temp)), 1);
	}
}

#[tokio::test]
async fn damaged_outcome_is_not_rewritten_but_partial_temporary_outcome_is_recoverable() {
	let (temp, params) = fixture().await;
	assert!(apply(&temp, params.clone(), Boundary::Published)
		.await
		.is_err());
	let journal = temp
		.path()
		.join("state/weight-cohort-journal-v1")
		.join(&params.request_id);
	let mut partial = create_private(&journal.join(".pending-outcome.json"))
		.await
		.unwrap();
	partial.write_all(b"partial").await.unwrap();
	partial.sync_all().await.unwrap();
	drop(partial);
	let response = apply(&temp, params.clone(), Boundary::None).await.unwrap();
	assert_eq!(response["recovered_publication"], true);
	tokio::fs::write(journal.join("outcome.json"), b"corrupt")
		.await
		.unwrap();
	assert!(apply(&temp, params, Boundary::None).await.is_err());
	assert_eq!(
		tokio::fs::read(journal.join("outcome.json")).await.unwrap(),
		b"corrupt"
	);
}

#[tokio::test]
async fn interrupted_own_stage_consumes_no_extra_slot_but_shared_quota_still_applies() {
	let (temp, params) = fixture().await;
	assert!(apply(&temp, params.clone(), Boundary::Staged)
		.await
		.is_err());
	let root = temp.path().join("state/weight-artifacts-v1");
	for i in 0..127 {
		private_directory(&root.join(format!(".pending-other-{i}")))
			.await
			.unwrap();
	}
	let resumed = apply(&temp, params.clone(), Boundary::None).await.unwrap();
	assert_eq!(resumed["all_members_verified"], true);
	let mut new = params.clone();
	new.request_id = key(22);
	assert!(apply(&temp, new, Boundary::None)
		.await
		.unwrap_err()
		.to_string()
		.contains("count budget"));
	assert_eq!(
		apply(&temp, params, Boundary::None).await.unwrap()["reused"],
		true
	);
}
