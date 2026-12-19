// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real HCSN checkpoint publication, retained-intent and inverse owner controls.

use super::*;

const MODELS: [(&[u8], &str); 2] = [
	(
		include_bytes!("../../tests/fixtures/hcsn_qvi/trained_raw.hcsnq"),
		"143327a76405958b17ccf3ea6f7c3db50b5f4f9efca4c7f339104562a7b39299",
	),
	(
		include_bytes!("../../tests/fixtures/hcsn_qvi/trained_anchored_folded.hcsnq"),
		"0ceae27ca0dab28d059612fc88d395475e543f349c71c4122eafb3f1204e3f26",
	),
];

async fn fixture(bytes: &[u8]) -> (tempfile::TempDir, PatchParams) {
	let temp = tempfile::tempdir().unwrap();
	let path = temp.path().join("original.hcsnq");
	tokio::fs::write(&path, bytes).await.unwrap();
	let params = hcsn::test_parameters(bytes, &path);
	(temp, params)
}

async fn apply(temp: &tempfile::TempDir, params: PatchParams, boundary: Boundary) -> Result<Value> {
	apply_with_roots_format(
		params,
		&[temp.path().to_owned()],
		&temp.path().join("state"),
		None,
		None,
		boundary,
		FormatSelection::hcsn(None),
	)
	.await
}

#[tokio::test]
async fn original_trained_hcsn_artifacts_roundtrip_through_the_existing_owner() {
	for (bytes, pinned_sha) in MODELS {
		assert_eq!(digest(bytes), pinned_sha);
		let (temp, params) = fixture(bytes).await;
		let actual = apply(&temp, params.clone(), Boundary::None).await.unwrap();
		assert_eq!(
			actual["schema"],
			"hepta.weight.native-cohort-hcsn-qvi-receipt.v2"
		);
		assert_eq!(actual["source_sha256"], pinned_sha);
		assert_eq!(actual["global_budget"]["elements_checked"], 166);
		assert_eq!(
			actual["global_budget"]["arithmetic"],
			"exact_4224_bit_integer_F64_differences_and_exact_F64_radius_square"
		);
		assert_eq!(actual["production_eligible"], false);
		assert_eq!(actual["behavior_evaluated"], false);
		assert!(actual["artifact_path"]
			.as_str()
			.unwrap()
			.ends_with("model.hcsnq"));
		assert_eq!(tokio::fs::read(&params.path).await.unwrap(), bytes);
		let repeated = apply(&temp, params.clone(), Boundary::None).await.unwrap();
		assert_eq!(actual["artifact_id"], repeated["artifact_id"]);
		assert_eq!(repeated["reused"], true);
		let state = temp.path().join("state");
		let id = actual["artifact_id"].as_str().unwrap();
		let (mut pinned, meta, sha) = super::super::open_pinned_artifact(id, &state)
			.await
			.unwrap();
		assert_eq!(file_hash(&mut pinned, meta.len()).await.unwrap(), sha);
		assert_eq!(sha, actual["sha256"]);
		let restored = restore_with_state(
			RestoreCohortParams {
				request_id: "02".repeat(32),
				artifact_id: id.into(),
			},
			&state,
		)
		.await
		.unwrap();
		assert_eq!(restored["sha256"], pinned_sha);
		assert_eq!(
			tokio::fs::read(restored["artifact_path"].as_str().unwrap())
				.await
				.unwrap(),
			bytes
		);
		assert_eq!(tokio::fs::read(&params.path).await.unwrap(), bytes);
	}
}

#[tokio::test]
async fn all_original_publication_boundaries_reconcile_the_same_hcsn_intent() {
	for point in [
		Boundary::Intent,
		Boundary::Staged,
		Boundary::Published,
		Boundary::Completed,
	] {
		let (temp, params) = fixture(MODELS[0].0).await;
		assert!(apply(&temp, params.clone(), point).await.is_err());
		let result = apply(&temp, params.clone(), Boundary::None).await.unwrap();
		assert_eq!(result["all_members_verified"], true);
		assert_eq!(tokio::fs::read(&params.path).await.unwrap(), MODELS[0].0);
		let mut changed = params;
		changed.identity.data_manifest_sha256 = "07".repeat(32);
		let error = apply(&temp, changed, Boundary::None).await.unwrap_err();
		assert!(error.to_string().contains("conflicts"));
	}
}

#[tokio::test]
async fn neither_v1_safetensors_admission_nor_a_v1_image_can_admit_hcsn() {
	let (temp, params) = fixture(MODELS[0].0).await;
	assert!(apply_with_roots(
		params.clone(),
		&[temp.path().to_owned()],
		&temp.path().join("state"),
		None,
		None,
		Boundary::None
	)
	.await
	.is_err());
	struct V1;
	impl super::super::hia::Transform for V1 {
		fn binding_value(&self) -> Result<Value> {
			panic!("wrong profile reached binding")
		}
		fn requires_intent(&self) -> bool {
			true
		}
		fn transform<'a>(
			&'a self,
			_input: &'a mut tokio::fs::File,
			_output: Option<&'a mut tokio::fs::File>,
			_changes: &'a [ByteChange],
			_source_size_bytes: u64,
			_intent: Option<&'a TransformIntent>,
		) -> super::super::hia::TransformFuture<'a> {
			panic!("wrong profile reached transform")
		}
	}
	assert!(apply_with_roots_format(
		params,
		&[temp.path().to_owned()],
		&temp.path().join("state"),
		None,
		None,
		Boundary::None,
		FormatSelection::hcsn(Some(&V1))
	)
	.await
	.is_err());
	assert!(!temp.path().join("state/weight-artifacts-v1").exists());
}

#[tokio::test]
async fn corrupt_current_candidate_refuses_inverse_in_the_original_store() {
	let (temp, params) = fixture(MODELS[0].0).await;
	let result = apply(&temp, params.clone(), Boundary::None).await.unwrap();
	let path = result["artifact_path"].as_str().unwrap();
	let mut raw = tokio::fs::read(path).await.unwrap();
	raw[805] ^= 1;
	tokio::fs::write(path, raw).await.unwrap();
	assert!(restore_with_state(
		RestoreCohortParams {
			request_id: "02".repeat(32),
			artifact_id: result["artifact_id"].as_str().unwrap().into(),
		},
		&temp.path().join("state")
	)
	.await
	.is_err());
	assert_eq!(tokio::fs::read(&params.path).await.unwrap(), MODELS[0].0);
}

#[tokio::test]
async fn protected_or_stale_requests_fail_before_hcsn_publication() {
	for kind in 0..4 {
		let (temp, mut params) = fixture(MODELS[1].0).await;
		match kind {
			0 => params.members[0].edits[0].index = 75,
			1 => params.expected_sha256 = "00".repeat(32),
			2 => params.members[0].edits[0].expected_hex = "ffffffffffffffff".into(),
			3 => params.maximum_update_l2_norm = 0.0,
			_ => unreachable!(),
		}
		assert!(apply(&temp, params.clone(), Boundary::None).await.is_err());
		assert!(!temp.path().join("state/weight-artifacts-v1").exists());
		assert_eq!(tokio::fs::read(&params.path).await.unwrap(), MODELS[1].0);
	}
}

#[cfg(target_arch = "x86_64")]
#[tokio::test]
#[ignore = "requires the frozen actual v2 HIA image manifest and exact hash"]
async fn actual_v2_hia_edits_and_inverts_both_original_trained_checkpoints() {
	let selected = tokio::task::spawn_blocking(super::super::hia::qualification_image)
		.await
		.unwrap()
		.unwrap();
	assert_eq!(
		super::super::hia::Transform::profile(&selected).unwrap(),
		super::super::hia::Profile::HcsnF64V2
	);
	for (bytes, pinned_sha) in MODELS {
		let (temp, params) = fixture(bytes).await;
		let state = temp.path().join("state");
		let result = apply_with_roots_format(
			params.clone(),
			&[temp.path().to_owned()],
			&state,
			None,
			None,
			Boundary::None,
			FormatSelection::hcsn(Some(&selected)),
		)
		.await
		.unwrap();
		assert_eq!(
			result["transform_backend"]["abi"],
			"hepta.weight.hia-window-transform.v2"
		);
		assert_eq!(result["source_sha256"], pinned_sha);
		let candidate = tokio::fs::read(result["artifact_path"].as_str().unwrap())
			.await
			.unwrap();
		assert_ne!(candidate, bytes);
		assert_eq!(&candidate[..806], &bytes[..806]);
		let restored = restore_with_state_backend(
			RestoreCohortParams {
				request_id: "03".repeat(32),
				artifact_id: result["artifact_id"].as_str().unwrap().into(),
			},
			&state,
			Some(&selected),
		)
		.await
		.unwrap();
		assert_eq!(restored["sha256"], pinned_sha);
		assert_eq!(
			tokio::fs::read(restored["artifact_path"].as_str().unwrap())
				.await
				.unwrap(),
			bytes
		);
		assert_eq!(tokio::fs::read(&params.path).await.unwrap(), bytes);
	}
}
