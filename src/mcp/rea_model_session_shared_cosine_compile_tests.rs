// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed profile requests, semantic budget invariance and real retained-source rejection.
use super::super::shared_cosine::capsule;
use super::*;
use crate::mcp::{rea_model::session, runtime};
use std::os::unix::fs::PermissionsExt;
use tokio::fs;

pub(super) fn synthetic_source() -> source::Source {
	// Only internal state/byte-contract tests construct this fixture; admission still requires originals.
	source::Source {
		parent: vec![0; 3_286_207],
		basis: b"unit".to_vec(),
		authenticated: capsule::AuthenticatedSource {
			seed: 137,
			checkpoint_sha256: "a".repeat(64),
			basis_sha256: "b".repeat(64),
			head: vec![0; 96 * 256 * 4],
		},
		owner_sha256: "c".repeat(64),
		policy_sha256: "d".repeat(64),
		credential_bound: true,
	}
}

#[test]
fn shared_cosine_compiler_budget_cannot_refresh_via_owner_policy_or_wrapper() {
	let mut source = synthetic_source();
	let (first, value) = contract::semantic(&source).unwrap();
	source.owner_sha256 = "e".repeat(64);
	source.policy_sha256 = "f".repeat(64);
	source.credential_bound = false;
	assert_eq!(contract::semantic(&source).unwrap(), (first, value));
	let original = contract::semantic(&source).unwrap().0;
	source.authenticated.basis_sha256 = "1".repeat(64);
	assert_ne!(contract::semantic(&source).unwrap().0, original);
}

#[test]
fn shared_cosine_compiler_request_forbids_executable_method_owner_and_candidate() {
	let wire = json!({"session_id":"rms1_test","capsule_sha256":"a".repeat(64),
        "profile":"shared_cosine_cremad96x256_source_compiler_v1",
        "operation":{"kind":"shared_cosine_compiler_execute","expected_attempt_id":"b".repeat(64)}});
	serde_json::from_value::<Params>(wire.clone()).unwrap();
	for field in [
		"executable",
		"args",
		"method",
		"owner",
		"candidate",
		"selection",
		"state_dir",
	] {
		let mut changed = wire.clone();
		changed[field] = json!("not-authority");
		assert!(serde_json::from_value::<Params>(changed).is_err());
	}
	let mut changed = wire.clone();
	changed["operation"]["retry"] = json!(true);
	assert!(serde_json::from_value::<Params>(changed).is_err());
	let mut changed = wire;
	changed["profile"] = json!("shared_cosine_cremad96x256_capsule_v1");
	assert!(serde_json::from_value::<Params>(changed).is_err());
}

#[test]
fn shared_cosine_compiler_output_checks_actual_selected_bytes_before_quality_claims() {
	let source = synthetic_source();
	let (id, _) = contract::semantic(&source).unwrap();
	let frame = contract::frame(&source, &id).unwrap();
	assert_eq!(&frame[..8], b"WSPCMP01");
	assert_eq!(&frame[24..88], id.as_bytes());
	assert_eq!(frame.len(), 88 + source.parent.len() + source.basis.len());
	assert!(contract::output(b"WSPRES01", &source, &id, &hash(&frame)).is_err());
	let mut output = b"WSPRES01".to_vec();
	output.extend(2u64.to_le_bytes());
	output.extend((96 * 256 * 4u64).to_le_bytes());
	output.extend(b"{}");
	output.extend(vec![0; 96 * 256 * 4]);
	assert!(contract::output(&output, &source, &id, &hash(&frame)).is_err());
	let mut wrong = source.authenticated.head.clone();
	wrong[..4].copy_from_slice(&f32::from_bits(1).to_le_bytes());
	assert!(contract::exact_radius(&source.authenticated.head, &wrong).is_err());
	wrong[..4].copy_from_slice(&f32::NAN.to_le_bytes());
	assert!(contract::exact_radius(&source.authenticated.head, &wrong).is_err());
}

fn public_source_capsule() -> Vec<u8> {
	let body = [
		("parent_pt", vec![0; 3_286_207]),
		("basis_npz", b"unit".to_vec()),
	];
	let mut directory = serde_json::Map::new();
	let mut payload: Vec<u8> = Vec::new();
	for (name, bytes) in body {
		let start = payload.len();
		payload.extend(&bytes);
		directory.insert(
			name.into(),
			json!({"dtype":"U8","shape":[bytes.len()],
            "data_offsets":[start,payload.len()]}),
		);
	}
	let header = serde_json::to_vec(&directory).unwrap();
	let mut result = (header.len() as u64).to_le_bytes().to_vec();
	result.extend(header);
	result.extend(payload);
	result
}

#[tokio::test]
async fn shared_cosine_compiler_real_source_owner_delete_and_tamper_refusals() {
	let temp = tempfile::tempdir().unwrap();
	fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))
		.await
		.unwrap();
	let workspace = temp.path().join("workspace");
	fs::create_dir(&workspace).await.unwrap();
	let state = temp.path().join("state");
	runtime::init_runtime(
		serde_json::from_value(json!({"state_dir":state,
        "controller_workspace_roots":[workspace],"hosts":{"denied":{"ssh_target":"never-connect",
        "remote_state_dir":temp.path().join("remote"),"allow_execute":false}}}))
		.unwrap(),
	)
	.unwrap();
	let bytes = public_source_capsule();
	let path = workspace.join("source.safetensors");
	fs::write(&path, &bytes).await.unwrap();
	let scope = session::Scope::current("source-owner").unwrap();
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
		session_id: opened["session_id"].as_str().unwrap().into(),
		capsule_sha256: hash(&bytes),
		profile: Profile::SharedCosineCremad96x256SourceCompilerV1,
		operation: Operation::Prepare {},
	};
	let failure = source::admit(&params, "source-owner", true)
		.await
		.err()
		.unwrap()
		.to_string();
	assert!(failure.contains("three original checkpoints"), "{failure}");
	assert!(source::admit(&params, "other-owner", true).await.is_err());
	fs::remove_file(&path).await.unwrap();
	assert_eq!(
		source::admit(&params, "source-owner", true)
			.await
			.err()
			.unwrap()
			.to_string(),
		failure
	);
	let (directory, _) = session::load(&scope, &params.session_id).await.unwrap();
	let mut damaged = bytes;
	let end = damaged.len() - 1;
	damaged[end] ^= 1;
	fs::write(directory.join("snapshot.bin"), damaged)
		.await
		.unwrap();
	assert!(source::admit(&params, "source-owner", true)
		.await
		.err()
		.unwrap()
		.to_string()
		.contains("SHA"));
	assert!(!state.join("shared-cosine-compiler-v1").exists());
}
