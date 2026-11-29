// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Compiler-profile MCP source refusal preserves actual session owners and the existing effect fence.

use super::{call_runtime_tool_text, connect_legacy};
use crate::mcp::runtime;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tokio::fs;

fn synthetic_capsule() -> Vec<u8> {
	let members = [
		("parent_pt", "U8", vec![3_286_207], vec![0; 3_286_207]),
		("basis_npz", "U8", vec![4], b"unit".to_vec()),
	];
	let mut header = serde_json::Map::new();
	let mut body = Vec::new();
	for (name, dtype, shape, bytes) in members {
		let start = body.len();
		body.extend(bytes);
		header.insert(
			name.into(),
			json!({"dtype":dtype,"shape":shape,
			"data_offsets":[start,body.len()]}),
		);
	}
	let encoded = serde_json::to_vec(&header).unwrap();
	let mut result = (encoded.len() as u64).to_le_bytes().to_vec();
	result.extend(encoded);
	result.extend(body);
	result
}

async fn set_phase(fence: &Path, state: &Path, phase: &str) {
	let lock = fs::OpenOptions::new()
		.read(true)
		.write(true)
		.open(fence.join(".owner.lock"))
		.await
		.unwrap();
	assert_eq!(
		unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		0
	);
	let record = json!({"schema":"hepta-effect-owner-fence-v1","owner":"v4",
		"epoch":7,"phase":phase,"state_root":state,"predecessor_state_root":null});
	let path = fence.join(".owner.json");
	fs::write(&path, serde_json::to_vec(&record).unwrap())
		.await
		.unwrap();
	fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
		.await
		.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn shared_cosine_compiler_mcp_preserves_source_owner_and_effect_fence() {
	let temp = tempfile::tempdir().unwrap();
	fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))
		.await
		.unwrap();
	let workspace = temp.path().join("workspace");
	let state = temp.path().join("state");
	let fence = temp.path().join("effect-owner");
	for path in [&workspace, &state, &fence] {
		fs::create_dir(path).await.unwrap();
		fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
			.await
			.unwrap();
	}
	let lock = fence.join(".owner.lock");
	fs::write(&lock, b"").await.unwrap();
	fs::set_permissions(lock, std::fs::Permissions::from_mode(0o600))
		.await
		.unwrap();
	set_phase(&fence, &state, "admitting").await;
	let keys = [
		"HEPTA_EFFECT_OWNER_FENCE_DIR",
		"HEPTA_EFFECT_OWNER_SELF",
		"HEPTA_EFFECT_OWNER_FENCE_REQUIRED",
	];
	let saved: Vec<_> = keys
		.iter()
		.map(|key| (*key, std::env::var_os(key)))
		.collect();
	std::env::set_var(keys[0], &fence);
	std::env::set_var(keys[1], "v4");
	std::env::set_var(keys[2], "1");
	let config = serde_json::from_value(json!({
		"state_dir":state,"controller_workspace_roots":[workspace],
		"shared_cosine_compiler":{"executable":"/usr/bin/true","executable_sha256":"0".repeat(64)},
		"hosts":{"denied":{"ssh_target":"never-connect-capsule-protocol",
			"remote_state_dir":temp.path().join("no-remote"),"allow_execute":false,
			"allow_pty":false,"allow_write":false,"allow_job_network":false}}
	}))
	.unwrap();
	runtime::init_runtime(config).unwrap();
	let bytes = synthetic_capsule();
	let digest = Sha256::digest(&bytes)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect::<String>();
	let path = workspace.join("public-synthetic-capsule.safetensors");
	fs::write(&path, &bytes).await.unwrap();
	let (client, server_task, _) = connect_legacy().await;
	let (failed, text) = call_runtime_tool_text(
		&client,
		"rea_model_session_open",
		json!({"path":path,"expected_sha256":digest}),
	)
	.await;
	assert!(!failed, "{text}");
	let opened: Value = serde_json::from_str(&text).unwrap();
	let request = json!({
		"session_id":opened["session_id"],"capsule_sha256":digest,
		"profile":"shared_cosine_cremad96x256_source_compiler_v1",
		"operation":{"kind":"shared_cosine_compiler_prepare"}
	});
	let (failed, text) =
		call_runtime_tool_text(&client, "rea_model_session_weight", request.clone()).await;
	assert!(
		failed && text.contains("three original checkpoints"),
		"{text}"
	);
	let (foreign, foreign_task, _) = connect_legacy().await;
	let (failed, text) =
		call_runtime_tool_text(&foreign, "rea_model_session_weight", request.clone()).await;
	assert!(failed && text.contains("owner"), "{text}");
	let checkpoint = json!({
		"profile":"shared_cosine_cremad96x256_checkpoint_roundtrip_v1",
		"operation":{"kind":"shared_cosine_checkpoint_prepare","source":{
			"session_id":opened["session_id"],"capsule_sha256":digest,
			"compiler_attempt_id":"a".repeat(64)}}
	});
	let (failed, text) =
		call_runtime_tool_text(&client, "rea_model_session_weight", checkpoint.clone()).await;
	assert!(
		failed && text.contains("three original checkpoints"),
		"{text}"
	);
	let (failed, text) =
		call_runtime_tool_text(&foreign, "rea_model_session_weight", checkpoint.clone()).await;
	assert!(failed && text.contains("owner"), "{text}");
	fs::remove_file(&path).await.unwrap();
	let (failed, text) =
		call_runtime_tool_text(&client, "rea_model_session_weight", request.clone()).await;
	assert!(
		failed && text.contains("three original checkpoints"),
		"{text}"
	);
	set_phase(&fence, &state, "frozen").await;
	let (failed, text) =
		call_runtime_tool_text(&client, "rea_model_session_weight", request.clone()).await;
	assert!(failed && text.contains("admission frozen"), "{text}");
	let (failed, text) =
		call_runtime_tool_text(&client, "rea_model_session_weight", checkpoint).await;
	assert!(failed && text.contains("admission frozen"), "{text}");
	set_phase(&fence, &state, "admitting").await;
	let (failed, text) = call_runtime_tool_text(&client, "rea_model_session_weight", request).await;
	assert!(
		failed && text.contains("three original checkpoints"),
		"{text}"
	);
	assert!(!state.join("shared-cosine-compiler-v1").exists());
	assert!(!state.join("weight-artifacts-v1").exists());
	assert!(!state.join("weight-cohort-journal-v1").exists());
	server_task.abort();
	foreign_task.abort();
	for (key, value) in saved {
		match value {
			Some(value) => std::env::set_var(key, value),
			None => std::env::remove_var(key),
		}
	}
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires the separately hash-pinned public original parent and basis fixture"]
async fn shared_cosine_actual_original_inspection_is_owner_bound_and_read_only() {
	let parent = fs::read(std::env::var_os("HEPTA_SHARED_PT_137_FIXTURE").unwrap())
		.await
		.unwrap();
	let basis = fs::read(std::env::var_os("HEPTA_SHARED_BASIS_137_FIXTURE").unwrap())
		.await
		.unwrap();
	let hash = |bytes: &[u8]| {
		Sha256::digest(bytes)
			.iter()
			.map(|byte| format!("{byte:02x}"))
			.collect::<String>()
	};
	assert_eq!(
		hash(&parent),
		"cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4"
	);
	assert_eq!(
		hash(&basis),
		"af7f96eaf1e3de6cb997678fea34be8d05e77ac2d0f4fc6074d9daeb6c93cfd2"
	);
	let mut header = serde_json::Map::new();
	let mut body: Vec<u8> = Vec::new();
	for (name, raw) in [
		("parent_pt", parent.as_slice()),
		("basis_npz", basis.as_slice()),
	] {
		let start = body.len();
		body.extend(raw);
		header.insert(
			name.into(),
			json!({"dtype":"U8","shape":[raw.len()],
			"data_offsets":[start,body.len()]}),
		);
	}
	let header = serde_json::to_vec(&header).unwrap();
	let mut capsule = (header.len() as u64).to_le_bytes().to_vec();
	capsule.extend(header);
	capsule.extend(body);
	let digest = hash(&capsule);
	let temp = tempfile::tempdir().unwrap();
	fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))
		.await
		.unwrap();
	let workspace = temp.path().join("workspace");
	let state = temp.path().join("state");
	let fence = temp.path().join("effect-owner");
	for path in [&workspace, &state, &fence] {
		fs::create_dir(path).await.unwrap();
		fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
			.await
			.unwrap();
	}
	let lock = fence.join(".owner.lock");
	fs::write(&lock, b"").await.unwrap();
	fs::set_permissions(lock, std::fs::Permissions::from_mode(0o600))
		.await
		.unwrap();
	set_phase(&fence, &state, "admitting").await;
	let keys = [
		"HEPTA_EFFECT_OWNER_FENCE_DIR",
		"HEPTA_EFFECT_OWNER_SELF",
		"HEPTA_EFFECT_OWNER_FENCE_REQUIRED",
	];
	let saved: Vec<_> = keys
		.iter()
		.map(|key| (*key, std::env::var_os(key)))
		.collect();
	std::env::set_var(keys[0], &fence);
	std::env::set_var(keys[1], "v4");
	std::env::set_var(keys[2], "1");
	let config = serde_json::from_value(json!({
		"state_dir":state,"controller_workspace_roots":[workspace],
		"hosts":{"denied":{"ssh_target":"never-connect-owner-inspection",
			"remote_state_dir":temp.path().join("no-remote"),"allow_execute":false,
			"allow_pty":false,"allow_write":false,"allow_job_network":false}}
	}))
	.unwrap();
	runtime::init_runtime(config).unwrap();
	assert!(runtime::runtime_config()
		.unwrap()
		.shared_cosine_compiler
		.is_none());
	let path = workspace.join("original-source.safetensors");
	fs::write(&path, &capsule).await.unwrap();
	let (client, server_task, _) = connect_legacy().await;
	let (failed, text) = call_runtime_tool_text(
		&client,
		"rea_model_session_open",
		json!({"path":path,"expected_sha256":digest}),
	)
	.await;
	assert!(!failed, "{text}");
	let opened: Value = serde_json::from_str(&text).unwrap();
	let request = json!({"session_id":opened["session_id"],"capsule_sha256":digest,
		"profile":"shared_cosine_cremad96x256_source_compiler_v1",
		"operation":{"kind":"shared_cosine_compiler_inspect"}});
	let (failed, text) =
		call_runtime_tool_text(&client, "rea_model_session_weight", request.clone()).await;
	assert!(!failed, "{text}");
	let map: Value = serde_json::from_str(&text).unwrap();
	assert_eq!(map["schema"], "hepta.runtime.shared-cosine.inspection.v1");
	assert_eq!(map["tensor"]["name"], "out.1.weight");
	assert_eq!(map["tensor"]["stored_shape"], json!([256, 96]));
	assert_eq!(map["tensor"]["logical_shape"], json!([96, 256]));
	assert_eq!(
		map["tensor"]["logical_transposed_bytes_sha256"],
		"ce4f5c1d22af0c249530d38bba2fd6505e0a7f6b45bd415d7a7da8f7df350dc6"
	);
	assert_eq!(map["source_binding"]["checkpoint_sha256"], hash(&parent));
	assert_eq!(map["source_binding"]["basis_sha256"], hash(&basis));
	assert!(map["not_measured_by_this_call"]["target_train_rows"].is_null());
	assert!(map["not_measured_by_this_call"]["actual_parent_rank"].is_null());
	assert!(map["not_measured_by_this_call"]["individual_basis_array_sha256"].is_null());
	assert_eq!(
		map["authentication_scope"]["compiler_source_load_executed"],
		false
	);
	assert_eq!(map["compiler_configuration_required"], false);
	assert_eq!(map["compiler_child_spawned"], false);
	assert_eq!(map["model_forward_calls"], 0);
	assert_eq!(map["gradient_calls"], 0);
	assert_eq!(map["jvp_calls"], 0);
	assert_eq!(map["weight_writes"], 0);
	assert_eq!(map["weight_write_authority"], false);
	assert_eq!(map["quality_gate_verified"], false);
	assert_eq!(map["production_promotion"], false);
	let (foreign, foreign_task, _) = connect_legacy().await;
	let (failed, denied) =
		call_runtime_tool_text(&foreign, "rea_model_session_weight", request.clone()).await;
	assert!(failed && denied.contains("owner"), "{denied}");
	assert!(!denied.contains(
		map["tensor"]["logical_transposed_bytes_sha256"]
			.as_str()
			.unwrap()
	));
	let mut stale = request.clone();
	stale["capsule_sha256"] = json!("0".repeat(64));
	let (failed, _) = call_runtime_tool_text(&client, "rea_model_session_weight", stale).await;
	assert!(failed);
	fs::remove_file(&path).await.unwrap();
	let (failed, text) =
		call_runtime_tool_text(&client, "rea_model_session_weight", request.clone()).await;
	assert!(!failed, "{text}");
	assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), map);
	set_phase(&fence, &state, "frozen").await;
	let (failed, denied) =
		call_runtime_tool_text(&client, "rea_model_session_weight", request.clone()).await;
	assert!(failed && denied.contains("admission frozen"), "{denied}");
	set_phase(&fence, &state, "admitting").await;
	let snapshot = state
		.join("rea-model-sessions-v1")
		.join(opened["session_id"].as_str().unwrap())
		.join("snapshot.bin");
	let mut corrupted = fs::read(&snapshot).await.unwrap();
	let end = corrupted.len() - 1;
	corrupted[end] ^= 1;
	fs::write(&snapshot, &corrupted).await.unwrap();
	let (failed, denied) =
		call_runtime_tool_text(&client, "rea_model_session_weight", request).await;
	assert!(failed && denied.contains("SHA"), "{denied}");
	for name in [
		"shared-cosine-compiler-v1",
		"weight-artifacts-v1",
		"weight-cohort-journal-v1",
	] {
		assert!(!state.join(name).exists());
	}
	println!(
		"OWNED_INSPECTION_PROOF {}",
		json!({
			"source_seed":137,"inspection_sha256":map["inspection_sha256"],
			"actual_owned_original_inspection":true,"same_owner_source_wrapper_deleted":true,
			"foreign_owner_refused":true,"stale_capsule_refused":true,
			"frozen_effect_fence_refused":true,"tampered_retained_snapshot_refused":true,
			"compiler_configured":false,"compiler_attempt_directories_created":0,
			"artifact_or_journal_created":false,"model_forwards":0,
			"gradients":0,"jvps":0,"weight_writes":0,"promotion":false
		})
	);
	server_task.abort();
	foreign_task.abort();
	let _ = server_task.await;
	let _ = foreign_task.await;
	for (key, value) in saved {
		match value {
			Some(value) => std::env::set_var(key, value),
			None => std::env::remove_var(key),
		}
	}
}
