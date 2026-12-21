// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One targeted integration test of real archived artifacts through the owner.

use super::*;

const PATCH_ID: &str = "wc1_fd8db5f636f098cb71b8be6538bd52c9d150ee3abadfd0b969288320818e44aa";
const RESTORE_ID: &str = "wc1_48eca1dd5ade34c6e394ce34390815a14ae0111053e4fd3073ea1d1d88f76801";
const SOURCE_SHA: &str = "1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134";
const TARGET_SHA: &str = "b980a64de159f9f6c1b7aaf4881d088c62a5e64599d76549b46f4b0950635feb";

#[tokio::test]
#[ignore = "requires pinned private archived owner evidence and explicit receipt path"]
async fn actual_archived_owner_complete_projection_readback_ef9a() -> Result<()> {
	let evidence = PathBuf::from(
		std::env::var_os("HEPTA_OWNER_EVIDENCE_ROOT")
			.expect("exact archived evidence required; no synthetic positive fallback"),
	);
	let receipt_path = PathBuf::from(
		std::env::var_os("HEPTA_OWNER_READBACK_RECEIPT")
			.expect("explicit isolated receipt output required"),
	);
	let source = tokio::fs::read(evidence.join("assets/BP4.safetensors")).await?;
	let target = tokio::fs::read(evidence.join("assets/CANDIDATE_B49.safetensors")).await?;
	assert!(source.len() == 17592 && target.len() == 17592);
	assert!(digest(&source) == SOURCE_SHA && digest(&target) == TARGET_SHA);
	let header_len = u64::from_le_bytes(source[..8].try_into().unwrap()) as usize;
	let source_header: Value = serde_json::from_slice(&source[8..8 + header_len])?;
	assert!(source[..8 + header_len] == target[..8 + header_len]);
	let temp = tempfile::tempdir()?;
	let state = temp.path().join("state");
	private_directory(&state).await?;
	let store = state.join("weight-artifacts-v1");
	private_directory(&store).await?;
	let records = [
		(
			PATCH_ID,
			"2a1ae6575f264ba15355172fd4b157ad0e5ae80350ff14483402372451f3b579",
			TARGET_SHA,
		),
		(
			RESTORE_ID,
			"fafc5bd88cefe4661fc81b5645b3dc17053f6d090e23823849f33812cbd0391b",
			SOURCE_SHA,
		),
	];
	let mut original_manifests = Vec::new();
	for (id, manifest_sha, model_sha) in records {
		let archive_dir = evidence.join("state/weight-artifacts-v1").join(id);
		let manifest_raw = tokio::fs::read(archive_dir.join("manifest.json")).await?;
		let model_raw = tokio::fs::read(archive_dir.join("model.safetensors")).await?;
		assert!(digest(&manifest_raw) == manifest_sha && digest(&model_raw) == model_sha);
		let expected_model = if id == PATCH_ID { &target } else { &source };
		assert!(model_raw.as_slice() == expected_model.as_slice());
		let value: Value = serde_json::from_slice(&manifest_raw)?;
		let request_id = value["request"]["request_id"].as_str().unwrap();
		let journal = evidence
			.join("state/weight-cohort-journal-v1")
			.join(request_id);
		let intent: Value =
			serde_json::from_slice(&tokio::fs::read(journal.join("intent.json")).await?)?;
		let outcome: Value =
			serde_json::from_slice(&tokio::fs::read(journal.join("outcome.json")).await?)?;
		assert!(intent["artifact_id"] == id && intent["manifest_sha256"] == manifest_sha);
		assert!(outcome["intent"] == intent);
		assert!(outcome["target_sha256"] == model_sha && outcome["all_members_verified"] == true);
		let destination = store.join(id);
		private_directory(&destination).await?;
		for (name, bytes) in [
			("manifest.json", manifest_raw),
			("model.safetensors", model_raw),
		] {
			let mut file = create_private(&destination.join(name)).await?;
			file.write_all(&bytes).await?;
			file.sync_all().await?;
		}
		original_manifests.push(value);
	}

	let patch = complete_with_state(PATCH_ID, &state).await?;
	let restore = complete_with_state(RESTORE_ID, &state).await?;
	for (index, complete) in [&patch, &restore].into_iter().enumerate() {
		let original = &original_manifests[index];
		assert!(complete.schema == "hepta.weight.cohort-complete-evaluation-subject.v1");
		assert!(complete.subject.schema == "hepta.weight.cohort-evaluation-subject.v1");
		assert!(complete.members.len() == 2);
		assert!(
			complete
				.members
				.iter()
				.map(|m| m.requested_indices.len())
				.sum::<usize>()
				== 49
		);
		assert!(
			serde_json::to_value(&complete.subject.identity)? == original["request"]["identity"]
		);
		assert!(complete.subject.source_sha256 == original["request"]["expected_sha256"]);
		assert!(complete.subject.target_sha256 == original["target_sha256"]);
		assert!(complete.reconstructed_source_sha256 == complete.subject.source_sha256);
		assert!(!complete.subject.production_eligible && !complete.production_eligible);
		assert!(!complete.scope_admitted && !complete.behavior_evaluated);
		let names: Vec<_> = complete
			.members
			.iter()
			.map(|m| m.tensor_name.as_str())
			.collect();
		assert!(names.windows(2).all(|pair| pair[0] < pair[1]));
		let requested = original["request"]["members"].as_array().unwrap();
		let patches = original["patches"].as_array().unwrap();
		for member in &complete.members {
			let req = requested
				.iter()
				.find(|m| m["tensor_name"] == member.tensor_name)
				.unwrap();
			let saved = patches
				.iter()
				.find(|m| m["tensor_name"] == member.tensor_name)
				.unwrap();
			let shape: Vec<String> = source_header[&member.tensor_name]["shape"]
				.as_array()
				.unwrap()
				.iter()
				.map(|d| d.as_u64().unwrap().to_string())
				.collect();
			assert!(member.shape_decimal == shape);
			assert!(member.dtype == source_header[&member.tensor_name]["dtype"]);
			assert!(member.tensor_file_offset == saved["tensor_file_offset"].as_u64().unwrap());
			assert!(member.tensor_byte_length == saved["tensor_byte_length"].as_u64().unwrap());
			assert!(member.source_size_bytes == 17592);
			let indices: Vec<u64> = req["edits"]
				.as_array()
				.unwrap()
				.iter()
				.map(|e| e["index"].as_u64().unwrap())
				.collect();
			assert!(member.requested_indices == indices);
			assert!(member.verified_elements.len() == indices.len());
			for element in &member.verified_elements {
				let change = saved["changes"]
					.as_array()
					.unwrap()
					.iter()
					.find(|c| c["index"] == element.index)
					.unwrap();
				assert!(element.file_offset == change["file_offset"].as_u64().unwrap());
			}
		}
		let projected = serde_json::to_string(complete)?;
		assert!(!projected.contains("expected_hex") && !projected.contains("replacement_hex"));
	}
	assert!(patch.subject.restoration_of.is_none());
	assert!(restore.subject.restoration_of.as_deref() == Some(PATCH_ID));
	assert!(restore.subject.restored_source_sha256.as_deref() == Some(SOURCE_SHA));
	assert!(restore.subject.source_sha256 == patch.subject.target_sha256);
	assert!(restore.subject.target_sha256 == patch.subject.source_sha256);
	assert!(
		serde_json::to_value(&patch.subject.identity)?
			== serde_json::to_value(&restore.subject.identity)?
	);

	// Negative metadata copies are never published and never modify a model.
	let saved = read_cohort(&store, PATCH_ID).await?;
	let mut omitted_request = saved.clone();
	omitted_request.request.members.pop();
	assert!(validate_member_sets(&omitted_request).is_err());
	let mut omitted_patch = saved.clone();
	omitted_patch.patches.pop();
	assert!(validate_member_sets(&omitted_patch).is_err());
	let mut duplicate_patch = saved.clone();
	duplicate_patch
		.patches
		.push(duplicate_patch.patches[0].clone());
	assert!(validate_member_sets(&duplicate_patch).is_err());
	let mut wrong_index = saved.clone();
	wrong_index.patches[0].changes[0].index = u64::MAX;
	let (mut retained, _, _) = open_pinned(PATCH_ID, &state).await?;
	assert!(project_members(&wrong_index, &mut retained).await.is_err());

	for (id, manifest_sha, model_sha) in records {
		let archive_dir = evidence.join("state/weight-artifacts-v1").join(id);
		assert!(digest(&tokio::fs::read(archive_dir.join("manifest.json")).await?) == manifest_sha);
		assert!(
			digest(&tokio::fs::read(archive_dir.join("model.safetensors")).await?) == model_sha
		);
		let copy = store.join(id);
		assert!(digest(&tokio::fs::read(copy.join("manifest.json")).await?) == manifest_sha);
		assert!(digest(&tokio::fs::read(copy.join("model.safetensors")).await?) == model_sha);
	}
	assert!(digest(&tokio::fs::read(evidence.join("assets/BP4.safetensors")).await?) == SOURCE_SHA);
	assert!(
		digest(&tokio::fs::read(evidence.join("assets/CANDIDATE_B49.safetensors")).await?)
			== TARGET_SHA
	);
	assert!(!tokio::fs::try_exists(state.join("weight-cohort-journal-v1")).await?);
	let receipt = json!({
		"schema":"hepta.native-owner-complete-subject-targeted-test.v1",
		"passed":true,
		"source_baseline_commit":"b87cddaffb3afe1d7c9d854a77f9d74af7e6a0d8",
		"archive_sha256":"de6adff82033d8f994ef47289491e2a345e4d19f317362b1beef7626bc64bde4",
		"isolated_existing_read_cohort_path_executed":true,
		"original_v1_evaluation_subject_path_executed":true,
		"new_complete_subject_calls":2,
		"actual_archived_artifacts":2,
		"members_per_artifact":2,
		"edited_elements_per_artifact":49,
		"old_five_identities_preserved":true,
		"original_v1_wire_schema_unchanged":true,
		"old_source_path_reopened":false,
		"native_retained_header_descriptor_checks":true,
		"native_inverse_stream_hash_output_is_none":true,
		"full_source_target_restored_identity_verified":true,
		"historical_journal_links_checked_in_test":true,
		"historical_journal_request_digest_recomputed":false,
		"budget_norm_algorithm_requalified":false,
		"negative_in_memory_metadata_checks":4,
		"original_evidence_and_isolated_artifact_bytes_unchanged":true,
		"owner_journal_created":false,
		"new_patch_calls":0,
		"new_restore_calls":0,
		"model_forward_calls":0,
		"training_calls":0,
		"new_hia_execution_calls":0,
		"live_service_started":false,
		"runtime_global_config_used":false,
		"native_descriptor_parser_test_path":true,
		"isolated_descriptor_worker_executed":false,
		"scope_admitted":false,
		"quality_admitted":false,
		"production_eligible":false
	});
	let mut output = tokio::fs::OpenOptions::new()
		.write(true)
		.create_new(true)
		.open(receipt_path)
		.await?;
	output
		.write_all(&serde_json::to_vec_pretty(&receipt)?)
		.await?;
	output.write_all(b"\n").await?;
	output.sync_all().await?;
	Ok(())
}
