// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real MCP cancellation reaches the retained native catalog child owner.

use super::*;
use crate::mcp::hia_helper_process::tests::{assert_reaped, fixture, observed_pid, HANG};

#[tokio::test(flavor = "current_thread")]
async fn public_tools_list_cancels_original_native_owner_and_refuses_replaced_installation() {
	const CHILD: &str = "HEPTA_HIA_HELPER_MCP_TEST_CHILD";
	if std::env::var_os(CHILD).is_none() {
		let output = std::process::Command::new(std::env::current_exe().unwrap())
			.args(["mcp::server::server_tests::hia_helper_tests::public_tools_list_cancels_original_native_owner_and_refuses_replaced_installation", "--exact", "--test-threads=1"])
			.env(CHILD, "1")
			.output()
			.unwrap();
		assert!(
			output.status.success(),
			"{}\n{}",
			String::from_utf8_lossy(&output.stdout),
			String::from_utf8_lossy(&output.stderr)
		);
		return;
	}
	let fixture = fixture(HANG);
	let root = tempfile::tempdir().unwrap();
	let state = root.path().join("state");
	let config = serde_json::from_value(json!({
		"state_dir": state,
		"hosts": {"fixture": {
			"ssh_target": "never-connect.invalid", "platform": "linux",
			"remote_state_dir": "/srv/jobs", "allow_execute": true, "allow_write": true,
			"allowed_read_path_prefixes": ["/srv"],
			"allowed_write_path_prefixes": ["/srv/hia-state"],
			"allowed_cwd_prefixes": ["/srv/hepta"]
		}},
		"hia_worker": {
			"host": "fixture", "python_executable": "/srv/hepta/hia-agent-worker",
			"working_directory": "/srv/hepta", "state_root": "/srv/hia-state",
			"artifact_roots": ["/srv/inputs"], "worker_sha256": "a".repeat(64),
			"backend_sha256": "b".repeat(64),
			"catalog_sha256": crate::mcp::hia_contract::catalog_sha256(),
			"timeout_seconds": 120, "memory_max_bytes": 1073741824_u64
		}
	}))
	.unwrap();
	crate::mcp::runtime::init_runtime(config).unwrap();
	let data = root.path().join("catalog.json");
	tokio::fs::write(&data, crate::mcp::hia_contract::CATALOG_BYTES)
		.await
		.unwrap();
	let image = tokio::fs::read(&fixture.path).await.unwrap();
	std::env::set_var("HIA_LOCAL_MCP_CATALOG_IMAGE", &fixture.path);
	std::env::set_var(
		"HIA_LOCAL_MCP_CATALOG_SHA256",
		crate::mcp::hia_contract::sha256(&image),
	);
	std::env::set_var("HIA_LOCAL_MCP_CATALOG_DATA", &data);
	let (client, _server, _) = connect().await;
	let mut listing = Box::pin(client.list_tools(None));
	assert!(
		tokio::time::timeout(Duration::from_millis(30), &mut listing)
			.await
			.is_err()
	);
	let pid = observed_pid(&fixture.pid).await;
	// The 2026-07-28 protocol rejects legacy ping. Use its supported resource
	// request to observe the same single-thread executor while the original
	// catalog child is still blocked.
	let resources = tokio::time::timeout(Duration::from_millis(500), client.list_resources(None))
		.await
		.unwrap()
		.unwrap();
	assert_eq!(resources.ttl_ms, Some(0));
	assert_eq!(
		resources.cache_scope,
		Some(rmcp::model::CacheScope::Private)
	);
	tokio::fs::write(&fixture.path, b"replacement installation bytes")
		.await
		.unwrap();
	drop(listing);
	let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
	while tokio::fs::try_exists(format!("/proc/{pid}")).await.unwrap() {
		assert!(
			tokio::time::Instant::now() < deadline,
			"MCP cancellation did not reap the original native child before its execution timeout"
		);
		tokio::time::sleep(Duration::from_millis(5)).await;
	}
	assert_reaped(pid);
	// A cancelled catalog initializer may be retried, but changed installation
	// bytes must be re-admitted and refused before launching a replacement.
	assert!(client.list_tools(None).await.is_err());
	assert_eq!(observed_pid(&fixture.pid).await, pid);
	assert_reaped(pid);
	client.cancel().await.unwrap();
}
