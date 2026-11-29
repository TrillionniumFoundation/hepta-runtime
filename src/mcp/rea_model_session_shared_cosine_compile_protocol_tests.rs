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
	let (failed, text) = call_runtime_tool_text(
		&client, "rea_model_session_weight", checkpoint.clone(),
	).await;
	assert!(failed && text.contains("three original checkpoints"), "{text}");
	let (failed, text) = call_runtime_tool_text(
		&foreign, "rea_model_session_weight", checkpoint.clone(),
	).await;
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
	let (failed, text) = call_runtime_tool_text(
		&client, "rea_model_session_weight", checkpoint,
	).await;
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
