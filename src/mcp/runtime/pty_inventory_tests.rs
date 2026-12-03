// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Mixed-owner pagination, opt-in launch metadata and exact MCP wire budgets.
use super::super::{
	list_ptys_async, CancellationToken, PtySession, PtyState, PtyStatus, RingBuffer,
};
use super::*;
use std::sync::{Arc, Mutex};
use tokio::sync::Mutex as AsyncMutex;

fn wire(text: &str) -> Vec<u8> {
	serde_json::to_vec(&rmcp::model::CallToolResult::success(vec![
		rmcp::model::ContentBlock::text(text.to_owned()),
	]))
	.unwrap()
}

#[test]
fn pty_inventory_counts_escaped_mcp_envelope_and_preserves_complete_rows() {
	let rows: Vec<Value> = (0..3)
		.map(|index| json!({"session_id":format!("pty-{index}"),"command":"\"".repeat(15_000)}))
		.collect();
	let text = page(rows.clone(), false, 128, 42).unwrap();
	let first: Value = serde_json::from_str(&text).unwrap();
	assert!(wire(&text).len() <= MAX_WIRE_BYTES);
	assert_eq!(first["sessions"].as_array().unwrap().len(), 1);
	assert_eq!(first["sessions"][0], rows[0]);
	assert_eq!(first["next_after_session_id"], "pty-0");
	assert_eq!(first["has_more"], true);
	assert_eq!(first["status_authoritative"], false);
	let mut remaining = rows;
	let mut seen = Vec::new();
	while !remaining.is_empty() {
		let text = page(remaining.clone(), false, 128, 42).unwrap();
		assert!(wire(&text).len() <= MAX_WIRE_BYTES);
		let value: Value = serde_json::from_str(&text).unwrap();
		let count = value["sessions"].as_array().unwrap().len();
		seen.extend(value["sessions"].as_array().unwrap().iter().cloned());
		remaining.drain(..count);
		assert_eq!(value["has_more"], !remaining.is_empty());
		assert_eq!(
			value["next_after_session_id"].is_null(),
			remaining.is_empty()
		);
	}
	assert_eq!(seen.len(), 3);
}

#[test]
fn pty_inventory_accepts_exact_wire_budget_and_refuses_one_oversized_entry() {
	let empty = json!({"session_id":"pty-exact","payload":""});
	let overhead = wire(&page(vec![empty.clone()], false, 128, 42).unwrap()).len();
	let mut exact = empty;
	exact["payload"] = json!("x".repeat(MAX_WIRE_BYTES - overhead));
	let text = page(vec![exact.clone()], false, 128, 42).unwrap();
	assert_eq!(wire(&text).len(), MAX_WIRE_BYTES);
	exact["payload"] = json!("x".repeat(MAX_WIRE_BYTES - overhead + 1));
	let error = page(vec![exact], false, 128, 42).unwrap_err().to_string();
	assert!(error.contains("include_launch_metadata=false"));
	assert!(error.contains("No partial entry returned"));
}

#[test]
fn pty_inventory_empty_page_and_durable_continuation_never_invent_completion() {
	let empty: Value = serde_json::from_str(&page(Vec::new(), false, 128, 42).unwrap()).unwrap();
	assert_eq!(empty["sessions"], json!([]));
	assert_eq!(empty["has_more"], false);
	assert!(empty["next_after_session_id"].is_null());
	let pending: Value =
		serde_json::from_str(&page(vec![json!({"session_id":"dpty-a"})], true, 1, 42).unwrap())
			.unwrap();
	assert_eq!(pending["has_more"], true);
	assert_eq!(pending["next_after_session_id"], "dpty-a");
}

#[test]
fn pty_metadata_is_opt_in_and_source_claims_are_bounded() {
	let list: PtyListParams = serde_json::from_value(json!({})).unwrap();
	assert!(!list.include_launch_metadata);
	let mut start: PtyStartParams = serde_json::from_value(json!({
		"host":"fixture", "executable":"/fixture", "env":{"PRIVATE_ENV":"secret"}
	}))
	.unwrap();
	assert!(start.source_identity.is_none());
	assert!(!LaunchMetadata::from_params(&start)
		.unwrap()
		.projection()
		.to_string()
		.contains("PRIVATE_ENV"));
	for revision in [String::new(), " \t".into(), "x".repeat(129)] {
		start.source_identity = Some(PtySourceIdentity {
			repository: None,
			revision,
			dirty: None,
		});
		assert!(LaunchMetadata::from_params(&start).is_err());
	}
	start.source_identity = Some(PtySourceIdentity {
		repository: Some("x".repeat(1025)),
		revision: "abc".into(),
		dirty: Some(false),
	});
	assert!(LaunchMetadata::from_params(&start).is_err());
	start.source_identity.as_mut().unwrap().repository = Some("repo".into());
	let metadata = LaunchMetadata::from_params(&start).unwrap().projection();
	assert_eq!(metadata["source_identity_verified"], false);
	assert_eq!(metadata["source_identity_origin"], "caller_supplied");
	assert_eq!(metadata["source_identity"]["revision"], "abc");
	for cursor in ["".into(), "../private".into(), "x".repeat(97)] {
		let params: PtyListParams =
			serde_json::from_value(json!({"after_session_id":cursor})).unwrap();
		assert!(validate_list_params(&params).is_err());
	}
}

fn legacy_session(id: &str, host: &str) -> PtySession {
	PtySession {
		stop: CancellationToken::new(),
		id: id.into(),
		host: host.into(),
		pid: 7,
		created_unix_ms: 100,
		launch_metadata: LaunchMetadata {
			executable: "/PRIVATE_EXECUTABLE".into(),
			args: vec!["PRIVATE_ARG".into()],
			cwd: Some("/PRIVATE_CWD".into()),
			source_identity: None,
		},
		stdin: Arc::new(AsyncMutex::new(None)),
		output: Arc::new(Mutex::new(RingBuffer::new())),
		status: Arc::new(Mutex::new(PtyStatus {
			state: PtyState::Running,
			exit_code: None,
			detail: None,
		})),
	}
}

#[tokio::test]
async fn pty_mixed_inventory_pages_all_ids_once_with_filters_and_private_old_receipts() {
	const CHILD: &str = "HEPTA_PTY_INVENTORY_TEST_CHILD";
	if std::env::var_os(CHILD).is_none() {
		let output = std::process::Command::new(std::env::current_exe().unwrap())
			.args(["mcp::runtime::pty::inventory::tests::pty_mixed_inventory_pages_all_ids_once_with_filters_and_private_old_receipts", "--exact", "--test-threads=1"])
			.env(CHILD, "1").output().unwrap();
		assert!(
			output.status.success(),
			"{}\n{}",
			String::from_utf8_lossy(&output.stdout),
			String::from_utf8_lossy(&output.stderr)
		);
		return;
	}
	let root = tempfile::tempdir().unwrap();
	let state = root.path().join("state");
	tokio::fs::create_dir(&state).await.unwrap();
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		tokio::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))
			.await
			.unwrap();
	}
	let config_path = root.path().join("runtime.json");
	let host = json!({"ssh_target":"never-connect.invalid", "platform":"linux", "remote_state_dir":"/never-launch", "allow_execute":false,"allow_pty":false,"allow_write":false});
	tokio::fs::write(
		&config_path,
		serde_json::to_vec(&json!({"state_dir":state,"hosts":{"fixture":host,"other":host}}))
			.unwrap(),
	)
	.await
	.unwrap();
	let config = crate::mcp::runtime::RuntimeConfig::load(&config_path).unwrap();
	crate::mcp::runtime::init_runtime(config).unwrap();
	let terminals = state.join("terminals");
	tokio::fs::create_dir(&terminals).await.unwrap();
	let mut expected = Vec::new();
	for (id, host) in [
		("dpty-a", "fixture"),
		("dpty-b", "fixture"),
		("dpty-c", "fixture"),
		("dpty-d", "other"),
	] {
		let mut receipt = json!({"session_id":id,"host":host,"ssh_target":"PRIVATE_SSH","remote_state_dir":"/PRIVATE_REMOTE","job_dir":"/PRIVATE_JOB",
			"request":{"executable":"/PRIVATE_EXECUTABLE","args":["PRIVATE_ARG"],"cwd":"/PRIVATE_CWD","env":{"PRIVATE_ENV":"SECRET_VALUE"}}});
		if id != "dpty-a" {
			receipt["created_unix_ms"] = json!(100);
			receipt["source_identity"] =
				json!({"repository":"PRIVATE_REPO","revision":"source-sha","dirty":true});
		}
		tokio::fs::write(
			terminals.join(format!("{id}.json")),
			serde_json::to_vec(&receipt).unwrap(),
		)
		.await
		.unwrap();
		expected.push((id.to_owned(), host.to_owned()));
	}
	{
		let mut sessions = registry().lock().unwrap();
		for index in 0..7 {
			let id = format!("pty-{index}");
			let host = if index == 6 { "other" } else { "fixture" };
			sessions.insert(id.clone(), legacy_session(&id, host));
			expected.push((id, host.into()));
		}
	}
	for host in [None, Some("fixture"), Some("other")] {
		for include in [false, true] {
			let mut cursor = None;
			let mut seen = Vec::new();
			loop {
				let text = list_ptys_async(PtyListParams {
					host: host.map(str::to_owned),
					after_session_id: cursor,
					limit: Some(2),
					include_launch_metadata: include,
				})
				.await
				.unwrap();
				assert!(wire(&text).len() <= MAX_WIRE_BYTES);
				for private in [
					"PRIVATE_SSH",
					"PRIVATE_REMOTE",
					"PRIVATE_JOB",
					"PRIVATE_ENV",
					"SECRET_VALUE",
				] {
					assert!(!text.contains(private));
				}
				if !include {
					assert!(!text.contains("PRIVATE_"));
				}
				let value: Value = serde_json::from_str(&text).unwrap();
				let sessions = value["sessions"].as_array().unwrap();
				assert!(sessions.len() <= 2);
				for session in sessions {
					let id = session["session_id"].as_str().unwrap();
					seen.push(id.to_owned());
					assert_eq!(session.get("launch_metadata").is_some(), include);
					if id == "dpty-a" {
						assert!(session["created_unix_ms"].is_null());
					} else {
						assert_eq!(session["created_unix_ms"], 100);
					}
					if include {
						assert_eq!(
							session["launch_metadata"]["source_identity_verified"],
							false
						);
					}
				}
				cursor = value["next_after_session_id"].as_str().map(str::to_owned);
				assert_eq!(value["has_more"], cursor.is_some());
				if cursor.is_none() {
					break;
				}
				assert!(
					seen.len() <= expected.len(),
					"no duplicate pages or cursor loops"
				);
			}
			let wanted: Vec<_> = expected
				.iter()
				.filter(|(_, h)| host.is_none_or(|filter| h == filter))
				.map(|(id, _)| id.clone())
				.collect();
			assert_eq!(seen, wanted);
		}
	}
	registry().lock().unwrap().clear();
}
