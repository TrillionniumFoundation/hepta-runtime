// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual descriptor admission, selected-byte binding and retained-artifact reuse.

use super::*;

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fixture(dtype: &str) -> (Vec<u8>, Vec<u8>) {
	let payload: Vec<u8> = if dtype == "F64" {
		[1_f64, 2., 3., 4.]
			.into_iter()
			.flat_map(f64::to_le_bytes)
			.collect()
	} else {
		[1_f32, 2., 3., 4.]
			.into_iter()
			.flat_map(f32::to_le_bytes)
			.collect()
	};
	let width = payload.len() / 4;
	let selected = [&payload[width..2 * width], &payload[3 * width..]].concat();
	let mut header = serde_json::to_vec(
		&json!({"weight":{"dtype":dtype,"shape":[2,2],"data_offsets":[0,payload.len()]}}),
	)
	.unwrap();
	while !header.len().is_multiple_of(8) {
		header.push(b' ');
	}
	let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
	bytes.extend(header);
	bytes.extend(payload);
	(bytes, selected)
}

fn request(path: &Path, bytes: &[u8], selected: &[u8]) -> Params {
	let coefficients: Vec<u8> = [1_f64, 0.].into_iter().flat_map(f64::to_le_bytes).collect();
	let rhs = 1_f64.to_le_bytes();
	Params {
		source: weight_forward::LinearSource::Path {
			path: path.to_string_lossy().into_owned(),
			expected_sha256: sha(bytes),
			tensor_name: "weight".into(),
		},
		parameter_element_indices: vec![1, 3],
		expected_parameter_bytes_sha256: sha(selected),
		expected_implementation_sha256: Some(implementation_sha256()),
		preflight: weight_span::SpanParams {
			parent_sha256: sha(bytes),
			feature_generator_sha256: "2".repeat(64),
			columns: 2,
			outputs: 1,
			protected_rows: 1,
			edit_rows: 1,
			protected_f64_le_hex: hex(&coefficients),
			expected_protected_sha256: sha(&coefficients),
			edit_f64_le_hex: hex(&coefficients),
			expected_edit_sha256: sha(&coefficients),
			residual_f64_le_hex: hex(&rhs),
			expected_residual_sha256: sha(&rhs),
			maximum_update_l2_norm: 100.,
		},
	}
}

async fn run(params: Params, root: &Path, state: &Path) -> Result<Value> {
	let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
	with_roots(params, &[root.to_owned()], state, permit).await
}

#[tokio::test]
async fn both_float_formats_bind_parent_and_coordinates_without_writing() {
	let temp = tempfile::tempdir().unwrap();
	let path = temp.path().join("parent.safetensors");
	let state = temp.path().join("state");
	for dtype in ["F64", "F32"] {
		let (bytes, selected) = fixture(dtype);
		tokio::fs::write(&path, &bytes).await.unwrap();
		let result = run(request(&path, &bytes, &selected), temp.path(), &state)
			.await
			.unwrap();
		assert_eq!(result["status"], "EXACT_INCONSISTENT");
		assert_eq!(result["parent_byte_identity_independently_verified"], true);
		assert_eq!(result["parameter_coordinate_binding_verified"], true);
		assert_eq!(
			result["feature_to_parameter_semantics_independently_verified"],
			false
		);
		assert_eq!(result["parameter_dtype"], dtype);
		assert_eq!(result["checkpoint_writes"], 0);
		assert_eq!(tokio::fs::read(&path).await.unwrap(), bytes);
		assert!(!state.exists());
	}
}

#[tokio::test]
async fn stale_parent_coordinate_pin_outside_root_and_symlink_refuse() {
	let temp = tempfile::tempdir().unwrap();
	let other = tempfile::tempdir().unwrap();
	let path = temp.path().join("parent.safetensors");
	let state = temp.path().join("state");
	let (bytes, selected) = fixture("F64");
	tokio::fs::write(&path, &bytes).await.unwrap();
	let params = request(&path, &bytes, &selected);
	assert!(run(params.clone(), other.path(), &state).await.is_err());
	let mut changed = params.clone();
	changed.parameter_element_indices.swap(0, 1);
	assert!(run(changed, temp.path(), &state)
		.await
		.unwrap_err()
		.to_string()
		.contains("selected parameter byte"));
	let mut changed = params.clone();
	changed.parameter_element_indices[1] = 1;
	assert!(run(changed, temp.path(), &state)
		.await
		.unwrap_err()
		.to_string()
		.contains("unique"));
	let alias = temp.path().join("alias");
	tokio::fs::symlink(&path, &alias).await.unwrap();
	assert!(run(request(&alias, &bytes, &selected), temp.path(), &state)
		.await
		.is_err());
	let mut changed_bytes = bytes.clone();
	let last = changed_bytes.len() - 1;
	changed_bytes[last] ^= 1;
	tokio::fs::write(&path, &changed_bytes).await.unwrap();
	assert!(run(params, temp.path(), &state)
		.await
		.unwrap_err()
		.to_string()
		.contains("complete source SHA256"));
}

#[tokio::test]
async fn retained_candidate_uses_existing_artifact_identity_and_canonical_inverse() {
	let temp = tempfile::tempdir().unwrap();
	let path = temp.path().join("parent.safetensors");
	let state = temp.path().join("state");
	let (bytes, selected) = fixture("F64");
	tokio::fs::write(&path, &bytes).await.unwrap();
	let patch = super::super::weight_tensor::PatchTensorParams {
		path: path.to_string_lossy().into_owned(),
		expected_sha256: sha(&bytes),
		tensor_name: "weight".into(),
		edits: vec![super::super::weight_tensor::ExactElementEdit {
			index: 0,
			expected_hex: hex(&1_f64.to_le_bytes()),
			replacement_hex: hex(&2_f64.to_le_bytes()),
		}],
	};
	let candidate =
		weight_artifact::apply_with_roots(patch, &[temp.path().to_owned()], &state, None, None)
			.await
			.unwrap();
	let artifact_id = candidate["artifact_id"].as_str().unwrap();
	let mut params = request(&path, &bytes, &selected);
	params.source = weight_forward::LinearSource::Artifact {
		artifact_id: artifact_id.into(),
		tensor_name: "weight".into(),
	};
	params.preflight.parent_sha256 = candidate["sha256"].as_str().unwrap().into();
	let result = run(params, temp.path(), &state).await.unwrap();
	assert_eq!(result["status"], "EXACT_INCONSISTENT");
	assert_eq!(result["parent_sha256"], candidate["sha256"]);
	let restored = weight_artifact::restore_with_state(artifact_id, &state)
		.await
		.unwrap();
	assert_eq!(restored["sha256"], sha(&bytes));
	assert_eq!(
		tokio::fs::read(restored["artifact_path"].as_str().unwrap())
			.await
			.unwrap(),
		bytes
	);
	assert_eq!(tokio::fs::read(&path).await.unwrap(), bytes);
}
