// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Inventory schemas and full wire responses through the real MCP router.
use super::*;

#[tokio::test(flavor = "multi_thread")]
async fn runtime_pty_inventory_schema_and_wire_preserve_private_default_and_old_receipts() {
	const CHILD: &str = "HEPTA_PTY_INVENTORY_MCP_TEST_CHILD";
	if std::env::var_os(CHILD).is_none() {
		let output = std::process::Command::new(std::env::current_exe().unwrap())
			.args(["mcp::server::server_tests::runtime_inventory_tests::runtime_pty_inventory_schema_and_wire_preserve_private_default_and_old_receipts", "--exact", "--test-threads=1"])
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
	tokio::fs::write(&config_path, serde_json::to_vec(&json!({"state_dir":state,"hosts":{"fixture":{"ssh_target":"never-connect.invalid","platform":"linux","remote_state_dir":"/never-launch","allow_execute":false,"allow_pty":false,"allow_write":false}}})).unwrap()).await.unwrap();
	let config = crate::mcp::runtime::RuntimeConfig::load(&config_path).unwrap();
	crate::mcp::runtime::init_runtime(config).unwrap();
	let terminals = state.join("terminals");
	tokio::fs::create_dir(&terminals).await.unwrap();
	for id in ["dpty-a", "dpty-b", "dpty-c"] {
		let receipt = json!({"session_id":id,"host":"fixture","ssh_target":"PRIVATE_SSH","remote_state_dir":"/PRIVATE_REMOTE","job_dir":"/PRIVATE_JOB",
			"request":{"executable":"/PRIVATE_EXECUTABLE","args":["\"".repeat(12_000)],"cwd":"/PRIVATE_CWD","env":{"PRIVATE_ENV":"SECRET_VALUE"}}});
		tokio::fs::write(
			terminals.join(format!("{id}.json")),
			serde_json::to_vec(&receipt).unwrap(),
		)
		.await
		.unwrap();
	}
	let (client, _server_task, _) = connect().await;
	let tools = client.list_tools(None).await.unwrap();
	let tool = tools
		.tools
		.iter()
		.find(|tool| tool.name == "pty_list")
		.unwrap();
	assert!(tool.input_schema["properties"]
		.get("include_launch_metadata")
		.is_some());
	let start = tools
		.tools
		.iter()
		.find(|tool| tool.name == "pty_start")
		.unwrap();
	assert!(start.input_schema["properties"]
		.get("source_identity")
		.is_some());
	assert!(tools
		.tools
		.iter()
		.any(|tool| tool.name == "process_list_page"));
	let legacy = tools
		.tools
		.iter()
		.find(|tool| tool.name == "process_list")
		.unwrap();
	assert!(legacy
		.description
		.as_ref()
		.unwrap()
		.contains("process_list_page"));
	let (failed, text) = call_runtime_tool_text(&client, "process_list", json!({})).await;
	assert!(!failed, "{text}");
	assert_eq!(
		serde_json::from_str::<serde_json::Value>(&text).unwrap()["total"],
		0
	);
	for include in [false, true] {
		let mut cursor: Option<String> = None;
		let mut seen = Vec::new();
		loop {
			let mut arguments = json!({"host":"fixture","limit":2,"after_session_id":cursor});
			if include {
				arguments["include_launch_metadata"] = json!(true);
			}
			let result = client
				.call_tool(
					CallToolRequestParams::new("pty_list")
						.with_arguments(arguments.as_object().unwrap().clone()),
				)
				.await
				.unwrap();
			assert_ne!(result.is_error, Some(true));
			assert!(serde_json::to_vec(&result).unwrap().len() <= 64 * 1024);
			let text = result
				.content
				.iter()
				.find_map(|block| match block {
					ContentBlock::Text(value) => Some(&value.text),
					_ => None,
				})
				.unwrap();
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
			let value: serde_json::Value = serde_json::from_str(text).unwrap();
			let sessions = value["sessions"].as_array().unwrap();
			assert!(sessions.len() <= if include { 1 } else { 2 });
			for row in sessions {
				seen.push(row["session_id"].as_str().unwrap().to_owned());
				assert!(row["created_unix_ms"].is_null());
				assert_eq!(row.get("launch_metadata").is_some(), include);
				if include {
					assert_eq!(row["launch_metadata"]["source_identity_verified"], false);
				}
			}
			cursor = value["next_after_session_id"].as_str().map(str::to_owned);
			if cursor.is_none() {
				break;
			}
			assert!(seen.len() <= 3);
		}
		assert_eq!(seen, ["dpty-a", "dpty-b", "dpty-c"]);
	}
	let (failed, text) = call_runtime_tool_text(
		&client,
		"pty_start",
		json!({"host":"fixture","executable":"/never-launch","source_identity":{"revision":""}}),
	)
	.await;
	assert!(failed);
	assert!(text.contains("source revision"));
	client.cancel().await.unwrap();
}
