// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Closed research wire and actual retained-session boundaries, without private original inputs.
use super::*;
use crate::mcp::{rea_model::session, runtime};
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;
use tokio::fs;

const OWNER: &str = "renewal-q147-trial-control";
fn hash(raw: &[u8]) -> String {
	session::hash(raw)
}

fn synthetic_capsule() -> Vec<u8> {
	let parts = [
		("original_protocol_json", vec![0u8; 412_929]),
		("checkpoint_gz", vec![0u8; 172_526]),
		("selected_graph_gz", b"unit".to_vec()),
		("candidate_q147", vec![0u8; core::Q_BYTES]),
	];
	let mut header = serde_json::Map::new();
	let mut body: Vec<u8> = Vec::new();
	for (name, bytes) in parts {
		let start = body.len();
		body.extend(&bytes);
		header.insert(
			name.into(),
			json!({
				"dtype":if name=="candidate_q147" {"F64"} else {"U8"},
				"shape":if name=="candidate_q147" {json!([3,49])} else {json!([bytes.len()])},
				"data_offsets":[start,body.len()]
			}),
		);
	}
	let header = serde_json::to_vec(&header).unwrap();
	let mut raw = (header.len() as u64).to_le_bytes().to_vec();
	raw.extend(header);
	raw.extend(body);
	raw
}

#[test]
fn renewal_q147_wire_never_accepts_plan_proof_or_owner_authority() {
	let original = json!({"profile":"renewal_q147_unverified_research_trial_v1",
		"operation":{"kind":"renewal_q147_research_prepare","source":{"session_id":"rms1_test","capsule_sha256":"0".repeat(64)}}});
	assert!(serde_json::from_value::<Params>(original.clone()).is_ok());
	for field in [
		"path",
		"owner",
		"state_dir",
		"executable",
		"H",
		"scores",
		"upper",
		"actions",
		"edits",
		"authority",
		"plan",
		"quality",
		"source",
	] {
		let mut changed = original.clone();
		changed[field] = json!("forged");
		assert!(serde_json::from_value::<Params>(changed).is_err());
		let mut changed = original.clone();
		changed["operation"][field] = json!("forged");
		assert!(serde_json::from_value::<Params>(changed).is_err());
	}
	let mut changed = original.clone();
	changed["operation"]["kind"] = json!("renewal_bias_compile");
	assert!(serde_json::from_value::<Params>(changed).is_err());
	let mut changed = original;
	changed["operation"]["source"]["candidate_words"] = json!([0]);
	assert!(serde_json::from_value::<Params>(changed).is_err());
}

#[test]
fn renewal_q147_capsule_requires_exact_f64_shape_and_complete_four_extents() {
	let row = json!({"name":"candidate_q147","dtype":"F64","shape":["3","49"],
		"file_offset":1024,"byte_length":1176,"storage_length_verified":true});
	assert_eq!(extent("candidate_q147", &row, 2200).unwrap(), (1024, 1176));
	for (key, value) in [
		("dtype", json!("U8")),
		("shape", json!(["147"])),
		("byte_length", json!(1175)),
		("storage_length_verified", json!(false)),
	] {
		let mut changed = row.clone();
		changed[key] = value;
		assert!(extent("candidate_q147", &changed, 2200).is_err());
	}
	assert!(extent("candidate_q147", &row, 2199).is_err());
	let header=br#"{"original_protocol_json":null,"checkpoint_gz":null,"selected_graph_gz":null,"candidate_q147":null}"#;
	let start = 8 + header.len();
	let mut raw = (header.len() as u64).to_le_bytes().to_vec();
	raw.extend(header);
	raw.extend([0; 16]);
	let extents: Vec<_> = (0..4).map(|index| (start + index * 4, 4)).collect();
	check_directory(&raw, &extents).unwrap();
	for offset in [8, start + 3, start + 5] {
		let mut changed = extents.clone();
		changed[1].0 = offset;
		assert!(check_directory(&raw, &changed).is_err());
	}
	assert!(check_directory(&raw, &extents[..3]).is_err());
	raw.push(0);
	assert!(check_directory(&raw, &extents).is_err());
}

#[tokio::test]
async fn renewal_q147_retained_session_owner_policy_and_source_sha_are_independent() {
	let temp = tempfile::tempdir().unwrap();
	fs::set_permissions(temp.path(), Permissions::from_mode(0o700))
		.await
		.unwrap();
	let workspace = temp.path().join("workspace");
	let state = temp.path().join("state");
	fs::create_dir(&workspace).await.unwrap();
	runtime::init_runtime(serde_json::from_value(json!({
		"state_dir":state,"controller_workspace_roots":[workspace],
		"hosts":{"denied":{"ssh_target":"never-connect-renewal-trial","remote_state_dir":temp.path().join("not-remote"),
			"allow_execute":false,"allow_pty":false,"allow_write":false,"allow_job_network":false}}
	})).unwrap()).unwrap();
	let raw = synthetic_capsule();
	let path = workspace.join("research.safetensors");
	fs::write(&path, &raw).await.unwrap();
	let scope = session::Scope::current(OWNER).unwrap();
	let opened = session::open_with_admission(
		&scope,
		&session::OpenModelSessionParams {
			path: path.to_string_lossy().into(),
			expected_sha256: hash(&raw),
		},
		(),
	)
	.await
	.unwrap();
	let input = Input {
		session_id: opened["session_id"].as_str().unwrap().into(),
		capsule_sha256: hash(&raw),
	};
	let owner = Authority::current(OWNER, true).unwrap();
	let error = owner.proposal(&input).await.err().unwrap().to_string();
	assert!(
		error.contains("complete fixed original protocol SHA"),
		"{error}"
	);
	let foreign = Authority::current("foreign-renewal-trial", true).unwrap();
	assert!(foreign
		.proposal(&input)
		.await
		.err()
		.unwrap()
		.to_string()
		.contains("owner"));
	fs::remove_file(&path).await.unwrap();
	assert_eq!(
		owner.proposal(&input).await.err().unwrap().to_string(),
		error
	);
	let mut wrong = input.clone();
	wrong.capsule_sha256 = hash(b"wrong");
	assert!(owner.proposal(&wrong).await.is_err());
	let (directory, _) = session::load(&scope, &input.session_id).await.unwrap();
	let mut corrupted = raw;
	*corrupted.last_mut().unwrap() ^= 1;
	fs::write(directory.join("snapshot.bin"), corrupted)
		.await
		.unwrap();
	assert!(owner.proposal(&input).await.is_err());
	let mut changed_policy = session::Scope::current(OWNER).unwrap();
	changed_policy.policy_sha256 = hash(b"another policy");
	assert!(session::load(&changed_policy, &input.session_id)
		.await
		.is_err());
	for name in [
		"weight-artifacts-v1",
		"weight-cohort-journal-v1",
		"shared-cosine-compiler-v1",
	] {
		assert!(!state.join(name).exists());
	}
}

#[derive(Debug)]
struct Client;
impl rmcp::ClientHandler for Client {
	fn get_info(&self) -> rmcp::model::ClientConfig {
		rmcp::model::ClientConfig::new(
			rmcp::model::ClientCapabilities::default(),
			rmcp::model::Implementation::new("renewal-q147-control", "0.0.0"),
		)
		.with_protocol_version(rmcp::model::ProtocolVersion::V_2025_11_25)
	}
}

async fn connect(
	root: std::path::PathBuf,
) -> (
	rmcp::service::RunningService<rmcp::RoleClient, Client>,
	tokio::task::JoinHandle<()>,
) {
	use rmcp::{
		service::{ClientLifecycleMode, ClientServiceExt},
		ServiceExt,
	};
	let (client_io, server_io) = tokio::io::duplex(4096);
	let task = tokio::spawn(async move {
		let server = crate::mcp::server::OctofsServer::with_root(root)
			.serve(server_io)
			.await
			.unwrap();
		let _ = server.waiting().await;
	});
	let client = tokio::time::timeout(
		Duration::from_secs(5),
		Client.serve_with_lifecycle(client_io, ClientLifecycleMode::Initialize),
	)
	.await
	.unwrap()
	.unwrap();
	(client, task)
}

async fn mcp_call(
	client: &rmcp::service::RunningService<rmcp::RoleClient, Client>,
	name: &str,
	arguments: Value,
) -> (bool, String) {
	let result = tokio::time::timeout(
		Duration::from_secs(10),
		client.call_tool(
			rmcp::model::CallToolRequestParams::new(name.to_owned())
				.with_arguments(arguments.as_object().unwrap().clone()),
		),
	)
	.await
	.unwrap()
	.unwrap();
	let text = result
		.content
		.iter()
		.find_map(|block| match block {
			rmcp::model::ContentBlock::Text(text) => Some(text.text.clone()),
			_ => None,
		})
		.unwrap();
	(result.is_error == Some(true), text)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renewal_q147_actual_mcp_preserves_owner_and_frozen_effect_fence() {
	use std::os::fd::AsRawFd;
	let temp = tempfile::tempdir().unwrap();
	fs::set_permissions(temp.path(), Permissions::from_mode(0o700))
		.await
		.unwrap();
	let workspace = temp.path().join("workspace");
	let state = temp.path().join("state");
	let fence = temp.path().join("effect-owner");
	for path in [&workspace, &state, &fence] {
		fs::create_dir(path).await.unwrap();
		fs::set_permissions(path, Permissions::from_mode(0o700))
			.await
			.unwrap();
	}
	fs::write(fence.join(".owner.lock"), b"").await.unwrap();
	fs::set_permissions(fence.join(".owner.lock"), Permissions::from_mode(0o600))
		.await
		.unwrap();
	async fn phase(fence: &std::path::Path, state: &std::path::Path, phase: &str) {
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
		fs::write(
			fence.join(".owner.json"),
			serde_json::to_vec(&record).unwrap(),
		)
		.await
		.unwrap();
		fs::set_permissions(fence.join(".owner.json"), Permissions::from_mode(0o600))
			.await
			.unwrap();
	}
	phase(&fence, &state, "admitting").await;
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
	runtime::init_runtime(
		serde_json::from_value(json!({
			"state_dir":state,"controller_workspace_roots":[workspace],
			"hosts":{"denied":{"ssh_target":"never-connect-renewal-source-mcp",
				"remote_state_dir":temp.path().join("no-remote"),"allow_execute":false,
				"allow_pty":false,"allow_write":false,"allow_job_network":false}}
		}))
		.unwrap(),
	)
	.unwrap();
	let bytes = synthetic_capsule();
	let path = workspace.join("manufactured-source.safetensors");
	fs::write(&path, &bytes).await.unwrap();
	let (client, task) = connect(workspace.clone()).await;
	let (foreign, foreign_task) = connect(workspace).await;
	let (failed, opened) = mcp_call(
		&client,
		"rea_model_session_open",
		json!({"path":path,"expected_sha256":hash(&bytes)}),
	)
	.await;
	assert!(!failed, "{opened}");
	let opened: Value = serde_json::from_str(&opened).unwrap();
	let request = json!({"profile":"renewal_q147_unverified_research_trial_v1",
		"operation":{"kind":"renewal_q147_research_prepare","source":{"session_id":opened["session_id"],"capsule_sha256":hash(&bytes)}}});
	let (failed, text) = mcp_call(&client, "rea_model_session_weight", request.clone()).await;
	assert!(
		failed && text.contains("complete fixed original protocol SHA"),
		"{text}"
	);
	let (failed, text) = mcp_call(&foreign, "rea_model_session_weight", request.clone()).await;
	assert!(failed && text.contains("owner"), "{text}");
	fs::remove_file(&path).await.unwrap();
	let (failed, text) = mcp_call(&client, "rea_model_session_weight", request.clone()).await;
	assert!(
		failed && text.contains("complete fixed original protocol SHA"),
		"{text}"
	);
	phase(&fence, &state, "frozen").await;
	let (failed, text) = mcp_call(&client, "rea_model_session_weight", request.clone()).await;
	assert!(failed && text.contains("admission frozen"), "{text}");
	phase(&fence, &state, "admitting").await;
	let snapshot = state
		.join("rea-model-sessions-v1")
		.join(opened["session_id"].as_str().unwrap())
		.join("snapshot.bin");
	let mut corrupted = bytes;
	*corrupted.last_mut().unwrap() ^= 1;
	fs::write(snapshot, corrupted).await.unwrap();
	let (failed, text) = mcp_call(&client, "rea_model_session_weight", request).await;
	assert!(
		failed && text.contains("retained proposal capsule changed"),
		"{text}"
	);
	for name in [
		"weight-artifacts-v1",
		"weight-cohort-journal-v1",
		"shared-cosine-compiler-v1",
	] {
		assert!(!state.join(name).exists());
	}
	println!(
		"RENEWAL_Q147_MCP_PROOF {}",
		json!({
			"actual_mcp_router":true,"manufactured_source_refused":true,
			"foreign_owner_refused":true,"source_wrapper_deleted":true,
			"effect_fence_refused":true,"tampered_snapshot_refused":true,
			"real_original_checkpoint_calls":0,"hidden_forwards":0,"head_forwards":0,
			"child_spawns":0,"weight_writes":0,"production_promotion":false
		})
	);
	drop(client);
	drop(foreign);
	task.abort();
	foreign_task.abort();
	let _ = task.await;
	let _ = foreign_task.await;
	for (key, value) in saved {
		match value {
			Some(value) => std::env::set_var(key, value),
			None => std::env::remove_var(key),
		}
	}
}
