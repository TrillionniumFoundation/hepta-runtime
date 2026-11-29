// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real retained-session ownership and corrupted-snapshot controls on public synthetic bytes.

use super::*;
use crate::mcp::{rea_model::session, runtime};
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use tokio::fs;

const OWNER: &str = "shared-cosine-capsule-owner";

fn public_capsule() -> Vec<u8> {
	let contents = [
		("parent_pt", "U8", vec![3_286_207], vec![0; 3_286_207]),
		("basis_npz", "U8", vec![4], b"unit".to_vec()),
		(
			"candidate",
			"F32",
			vec![96, 256],
			vec![0; capsule::WEIGHT_BYTES],
		),
		("selection_json", "U8", vec![2], b"{}".to_vec()),
	];
	let mut header = serde_json::Map::new();
	let mut body = Vec::new();
	for (name, dtype, shape, bytes) in contents {
		let start = body.len();
		body.extend(bytes);
		header.insert(
			name.to_owned(),
			json!({
				"dtype":dtype,"shape":shape,"data_offsets":[start,body.len()]
			}),
		);
	}
	let header = serde_json::to_vec(&header).unwrap();
	let mut result = (header.len() as u64).to_le_bytes().to_vec();
	result.extend(header);
	result.extend(body);
	result
}

#[tokio::test]
async fn retained_capsule_owner_source_deletion_and_tamper_gates_are_real() {
	let temp = tempfile::tempdir().unwrap();
	fs::set_permissions(temp.path(), Permissions::from_mode(0o700))
		.await
		.unwrap();
	let workspace = temp.path().join("workspace");
	let state = temp.path().join("state");
	fs::create_dir(&workspace).await.unwrap();
	let config = serde_json::from_value(json!({
		"state_dir":state,"controller_workspace_roots":[workspace],
		"hosts":{"denied":{"ssh_target":"never-connect-shared-cosine-tests",
			"remote_state_dir":temp.path().join("no-remote"),"allow_execute":false,
			"allow_pty":false,"allow_write":false,"allow_job_network":false}}
	}))
	.unwrap();
	runtime::init_runtime(config).unwrap();
	let bytes = public_capsule();
	let path = workspace.join("public-synthetic-capsule.safetensors");
	fs::write(&path, &bytes).await.unwrap();
	let scope = session::Scope::current(OWNER).unwrap();
	let opened = session::open_with_admission(
		&scope,
		&session::OpenModelSessionParams {
			path: path.to_string_lossy().into(),
			expected_sha256: hash(&bytes),
		},
		(),
	)
	.await
	.unwrap();
	let params = Params {
		session_id: opened["session_id"].as_str().unwrap().to_owned(),
		capsule_sha256: hash(&bytes),
		profile: FixedProfile::SharedCosineCremad96x256CapsuleV1,
		operation: Operation::Prepare {},
	};
	// No synthetic input is added to the three-source allowlist. Reaching this
	// refusal proves real retained descriptors and bytes passed the envelope checks.
	let before = prepare(&params, OWNER, true).await.unwrap_err().to_string();
	assert!(
		before.contains("three fixed original checkpoints"),
		"{before}"
	);
	let foreign = prepare(&params, "foreign-owner", true)
		.await
		.unwrap_err()
		.to_string();
	assert!(foreign.contains("owner"), "{foreign}");
	fs::remove_file(&path).await.unwrap();
	let without_source = prepare(&params, OWNER, true).await.unwrap_err().to_string();
	assert_eq!(without_source, before);
	let mut wrong = params.clone();
	wrong.capsule_sha256 = hash(b"changed capsule commitment");
	assert!(prepare(&wrong, OWNER, true).await.is_err());
	let (directory, _) = session::load(&scope, &params.session_id).await.unwrap();
	let snapshot = directory.join("snapshot.bin");
	let mut changed = bytes.clone();
	let last = changed.len() - 1;
	changed[last] ^= 1;
	fs::write(&snapshot, &changed).await.unwrap();
	let damaged = prepare(&params, OWNER, true).await.unwrap_err().to_string();
	assert!(
		damaged.contains("retained complete capsule digest differs"),
		"{damaged}"
	);
	fs::write(&snapshot, &bytes).await.unwrap();
	assert_eq!(
		prepare(&params, OWNER, true).await.unwrap_err().to_string(),
		before
	);
	let mut changed_policy = session::Scope::current(OWNER).unwrap();
	changed_policy.policy_sha256 = hash(b"changed exact policy");
	assert!(session::load(&changed_policy, &params.session_id)
		.await
		.is_err());
	assert!(!state.join("weight-artifacts-v1").exists());
	assert!(!state.join("weight-cohort-journal-v1").exists());
}

#[test]
fn fixed_descriptor_rejects_transpose_dtype_and_unverified_storage() {
	let row = json!({
		"name":"candidate","dtype":"F32","shape":["96","256"],
		"file_offset":1024,"byte_length":98304,"storage_length_verified":true
	});
	assert!(member_extent("candidate", &row, 1024 + 98304).is_ok());
	for (field, value) in [
		("shape", json!(["256", "96"])),
		("dtype", json!("F16")),
		("storage_length_verified", json!(false)),
		("byte_length", json!(98300)),
	] {
		let mut wrong = row.clone();
		wrong[field] = value;
		assert!(member_extent("candidate", &wrong, 1024 + 98304).is_err());
	}
	assert!(member_extent("candidate", &row, 1024 + 98303).is_err());
}

#[test]
fn whole_capsule_extents_reject_overlap_gap_header_alias_and_trailing_bytes() {
	let header = br#"{"parent_pt":null,"basis_npz":null,"candidate":null,"selection_json":null}"#;
	let start = 8 + header.len();
	let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
	bytes.extend(header);
	bytes.extend([0; 16]);
	let extents: Vec<_> = (0..4)
		.map(|i| Extent {
			offset: start + 4 * i,
			length: 4,
		})
		.collect();
	check_extents(&bytes, &extents).unwrap();
	for offset in [8, start + 3, start + 5] {
		let mut wrong = extents.clone();
		wrong[1].offset = offset;
		assert!(check_extents(&bytes, &wrong).is_err());
	}
	bytes.push(0);
	assert!(check_extents(&bytes, &extents).is_err());
	assert!(check_extents(&bytes, &extents[..3]).is_err());
	let extra = br#"{"parent_pt":null,"basis_npz":null,"candidate":null,"selection_json":null,"__metadata__":{}}"#;
	let mut metadata = (extra.len() as u64).to_le_bytes().to_vec();
	metadata.extend(extra);
	metadata.extend([0; 16]);
	let shifted: Vec<_> = extents
		.iter()
		.map(|extent| Extent {
			offset: extent.offset + extra.len() - header.len(),
			length: extent.length,
		})
		.collect();
	assert!(check_extents(&metadata, &shifted).is_err());
}

#[test]
fn wire_cannot_supply_a_source_path_owner_write_plan_or_alternate_operation() {
	let original = json!({
		"session_id":"rms1_test","capsule_sha256":"0".repeat(64),
		"profile":"shared_cosine_cremad96x256_capsule_v1",
		"operation":{"kind":"shared_cosine_prepare"}
	});
	assert!(serde_json::from_value::<Params>(original.clone()).is_ok());
	for field in [
		"path",
		"owner",
		"state_dir",
		"parent_sha256",
		"edits",
		"executable",
		"authority",
	] {
		let mut wrong = original.clone();
		wrong[field] = json!("forged");
		assert!(serde_json::from_value::<Params>(wrong).is_err());
	}
	for operation in [
		"f32_roundtrip",
		"shared_cosine_roundtrip",
		"shared_cosine_compile",
	] {
		let mut wrong = original.clone();
		wrong["operation"]["kind"] = json!(operation);
		assert!(serde_json::from_value::<Params>(wrong).is_err());
	}
	let mut wrong = original;
	wrong["operation"]["request"] = json!({"candidate":"caller supplied"});
	assert!(serde_json::from_value::<Params>(wrong).is_err());
}
