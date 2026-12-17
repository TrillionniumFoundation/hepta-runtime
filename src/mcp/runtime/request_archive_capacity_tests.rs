// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real process-limit and MCP checks, with every limit change isolated by exec.

use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super as audit;
use super::super::descriptor_budget::{prepare_archive_layout, CapacityError};

const CHILD: &str = "HEPTA_ARCHIVE_CAPACITY_TEST_CHILD";

fn limits() -> (libc::rlim_t, libc::rlim_t) {
	let mut value = libc::rlimit {
		rlim_cur: 0,
		rlim_max: 0,
	};
	assert_eq!(
		unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut value) },
		0
	);
	(value.rlim_cur, value.rlim_max)
}

fn run_child(test: &str, mode: &str, soft: libc::rlim_t, hard: Option<libc::rlim_t>) {
	let before = limits();
	let module = module_path!().split_once("::").unwrap().1;
	let mut command = Command::new(std::env::current_exe().unwrap());
	command
		.args([
			format!("{module}::{test}"),
			"--exact".to_owned(),
			"--nocapture".to_owned(),
			"--test-threads=1".to_owned(),
		])
		.env(CHILD, mode);
	// Only the new child changes limits. exec discards all parent mutex state.
	unsafe {
		command.pre_exec(move || {
			let mut value = libc::rlimit {
				rlim_cur: 0,
				rlim_max: 0,
			};
			if libc::getrlimit(libc::RLIMIT_NOFILE, &mut value) != 0 {
				return Err(std::io::Error::last_os_error());
			}
			let requested_hard = hard.unwrap_or(value.rlim_max);
			if soft > requested_hard || requested_hard > value.rlim_max {
				return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
			}
			value.rlim_cur = soft;
			value.rlim_max = requested_hard;
			if libc::setrlimit(libc::RLIMIT_NOFILE, &value) != 0 {
				return Err(std::io::Error::last_os_error());
			}
			Ok(())
		});
	}
	let mut child = command
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	let started = Instant::now();
	let mut timed_out = false;
	loop {
		if child.try_wait().unwrap().is_some() {
			break;
		}
		if started.elapsed() >= Duration::from_secs(30) {
			timed_out = true;
			child.kill().unwrap();
			break;
		}
		std::thread::sleep(Duration::from_millis(10));
	}
	let output = child.wait_with_output().unwrap();
	assert_eq!(limits(), before, "child limits must not change the parent");
	assert!(
		!timed_out && output.status.success(),
		"mode={mode}\n{}\n{}",
		String::from_utf8_lossy(&output.stdout),
		String::from_utf8_lossy(&output.stderr)
	);
	println!(
		"child mode={mode}: {}",
		String::from_utf8_lossy(&output.stdout)
	);
}

fn private_root() -> tempfile::TempDir {
	let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
	std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	root
}

fn assert_v12_absent(root: &Path) {
	for name in [
		audit::archive_store::SHARD_ROOT,
		audit::archive_store::SHARD_ANCHOR,
		audit::archive_store::SHARD_INTENT,
	] {
		assert_eq!(
			std::fs::symlink_metadata(root.join(name))
				.unwrap_err()
				.kind(),
			std::io::ErrorKind::NotFound,
			"unexpected v12 publication: {name}"
		);
	}
}

#[test]
fn dynamic_capacity_preserves_high_limits_and_coordinates_callers() {
	const TEST: &str = "dynamic_capacity_preserves_high_limits_and_coordinates_callers";
	let Ok(mode) = std::env::var(CHILD) else {
		let high = limits().1.min(2048);
		assert!(
			high >= 512,
			"test process hard limit must allow the archive descriptor set"
		);
		for (mode, soft) in [("raise", 256), ("high", high), ("concurrent", 256)] {
			run_child(TEST, mode, soft, None);
		}
		return;
	};
	let before = limits();
	if mode == "concurrent" {
		let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
		let workers: Vec<_> = (0..8)
			.map(|_| {
				let barrier = barrier.clone();
				std::thread::spawn(move || {
					barrier.wait();
					prepare_archive_layout("archive capacity regression").unwrap();
				})
			})
			.collect();
		for worker in workers {
			worker.join().unwrap();
		}
	} else {
		assert!(mode == "raise" || mode == "high");
		prepare_archive_layout("archive capacity regression").unwrap();
	}
	let after = limits();
	assert_eq!(after.1, before.1);
	assert!(after.0 >= before.0);
	if mode == "high" {
		assert_eq!(after, before);
	} else {
		assert!(after.0 > 256);
	}
	prepare_archive_layout("archive capacity regression").unwrap();
	assert_eq!(limits(), after);
	println!(
		"pid={} before={before:?} after={after:?}",
		std::process::id()
	);
}

#[test]
fn low_hard_limit_refuses_before_v12_publication() {
	const TEST: &str = "low_hard_limit_refuses_before_v12_publication";
	if std::env::var_os(CHILD).is_none() {
		run_child(TEST, "low-hard", 256, Some(256));
		return;
	}
	assert_eq!(limits(), (256, 256));
	let root = private_root();
	let _guard = audit::store_lock().unwrap();
	let archive = audit::open_archive(root.path()).unwrap();
	assert_v12_absent(root.path());
	let legacy_anchor = root.path().join(audit::ARCHIVE_ANCHOR);
	let original_anchor = std::fs::read(&legacy_anchor).unwrap();
	let original_identity = (
		archive.root().metadata().unwrap().ino(),
		archive.legacy().metadata().unwrap().ino(),
	);
	let error = archive.initialize_shards().unwrap_err();
	assert!(error.downcast_ref::<CapacityError>().is_some());
	assert!(error.to_string().contains("required=Some("));
	assert!(error.to_string().contains("hard=Some(256)"));
	assert_eq!(limits(), (256, 256));
	assert_v12_absent(root.path());
	assert_eq!(std::fs::read(legacy_anchor).unwrap(), original_anchor);
	assert_eq!(
		(
			archive.root().metadata().unwrap().ino(),
			archive.legacy().metadata().unwrap().ino()
		),
		original_identity,
	);
	println!(
		"pid={} unchanged_limits={:?}; {error}",
		std::process::id(),
		limits()
	);
}

#[derive(Clone, Debug)]
struct CapacityClient;

impl rmcp::ClientHandler for CapacityClient {
	fn get_info(&self) -> rmcp::model::ClientConfig {
		rmcp::model::ClientConfig::new(
			rmcp::model::ClientCapabilities::default(),
			rmcp::model::Implementation::new("archive-capacity-test", "0.0.0"),
		)
		.with_protocol_version(rmcp::model::ProtocolVersion::V_2026_07_28)
	}
}

#[test]
fn low_hard_limit_reaches_real_mcp_in_serial_and_group_modes() {
	use rmcp::model::{CallToolRequestParams, ErrorCode, ProtocolVersion};
	use rmcp::service::{ClientLifecycleMode, ClientServiceExt, ServiceError};
	use rmcp::ServiceExt;

	const TEST: &str = "low_hard_limit_reaches_real_mcp_in_serial_and_group_modes";
	let Ok(mode) = std::env::var(CHILD) else {
		for mode in ["serial", "group"] {
			// Startup has its own earlier capacity gate. Complete it before
			// lowering the disposable child's hard limit for archive recovery.
			run_child(TEST, mode, 512, None);
		}
		return;
	};
	assert!(mode == "serial" || mode == "group");
	assert!(limits().0 >= 512);
	let root = private_root();
	let config = serde_json::from_value(serde_json::json!({
		"state_dir":root.path(),
		"hosts":{"fixture":{"ssh_target":"never-connect.invalid", "platform":"linux",
			"remote_state_dir":"/never-launch", "allow_execute":false,
			"allow_pty":false, "allow_write":false}}
	}))
	.unwrap();
	crate::mcp::runtime::init_runtime(config).unwrap();
	// An intent in the production format exercises the normal recovery caller
	// without materializing 256 shards or requiring a large legacy directory.
	let intent = {
		let _guard = audit::store_lock().unwrap();
		let archive = audit::open_archive(root.path()).unwrap();
		let base = archive.root().metadata().unwrap();
		let legacy = archive.legacy().metadata().unwrap();
		serde_json::to_vec(&serde_json::json!({
			"format":12, "root":[base.dev(),base.ino()],
			"legacy":[legacy.dev(),legacy.ino()], "archive":null, "shards":[]
		}))
		.unwrap()
	};
	let intent_path = root.path().join(audit::archive_store::SHARD_INTENT);
	let mut intent_file = std::fs::OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(&intent_path)
		.unwrap();
	std::io::Write::write_all(&mut intent_file, &intent).unwrap();
	intent_file.sync_all().unwrap();
	drop(intent_file);
	if mode == "group" {
		audit::enable_group_commit().unwrap();
	}
	let lowered = libc::rlimit {
		rlim_cur: 256,
		rlim_max: 256,
	};
	assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) }, 0);
	assert_eq!(limits(), (256, 256));
	let server = crate::mcp::server::OctofsServer::with_root(root.path().to_path_buf());
	let root_text = root.path().display().to_string();
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap()
		.block_on(async {
			let (client_io, server_io) = tokio::io::duplex(4096);
			let server_task = tokio::spawn(async move {
				let service = server.serve(server_io).await.unwrap();
				service.waiting().await.unwrap();
			});
			let client = tokio::time::timeout(
				Duration::from_secs(5),
				CapacityClient.serve_with_lifecycle(
					client_io,
					ClientLifecycleMode::Auto {
						preferred_versions: vec![ProtocolVersion::V_2026_07_28],
						legacy_version: None,
					},
				),
			)
			.await
			.unwrap()
			.unwrap();
			let error = tokio::time::timeout(
				Duration::from_secs(5),
				client.call_tool(
					CallToolRequestParams::new("host_list").with_arguments(serde_json::Map::new()),
				),
			)
			.await
			.unwrap()
			.unwrap_err();
			let ServiceError::McpError(error) = error else {
				panic!("expected MCP error: {error}");
			};
			assert_eq!(error.code, ErrorCode::INTERNAL_ERROR);
			assert!(error.data.is_none());
			assert!(error.message.contains("required=Some("));
			assert!(error.message.contains("soft=Some(256)"));
			assert!(error.message.contains("hard=Some(256)"));
			assert!(error.message.contains("dispatch refused"));
			assert!(!error.message.contains(&root_text));
			assert!(!error.message.contains("never-connect.invalid"));
			println!(
				"mode={mode} MCP code={} message={}",
				error.code.0, error.message
			);
			tokio::time::timeout(Duration::from_secs(5), client.cancel())
				.await
				.unwrap()
				.unwrap();
			tokio::time::timeout(Duration::from_secs(5), server_task)
				.await
				.unwrap()
				.unwrap();
		});
	assert_eq!(limits(), (256, 256));
	assert_eq!(std::fs::read(intent_path).unwrap(), intent);
	for name in [
		audit::archive_store::SHARD_ROOT,
		audit::archive_store::SHARD_ANCHOR,
	] {
		assert_eq!(
			std::fs::symlink_metadata(root.path().join(name))
				.unwrap_err()
				.kind(),
			std::io::ErrorKind::NotFound,
		);
	}
	assert_eq!(
		std::fs::read_dir(root.path().join(audit::STORE_NAME))
			.unwrap()
			.count(),
		0
	);
}

#[test]
fn usable_hard_limit_below_1024_keeps_the_dynamic_archive_contract() {
	const TEST: &str = "usable_hard_limit_below_1024_keeps_the_dynamic_archive_contract";
	if std::env::var_os(CHILD).is_none() {
		run_child(TEST, "hard-512", 256, Some(512));
		return;
	}
	let root = private_root();
	let config = serde_json::from_value(serde_json::json!({
		"state_dir":root.path(),
		"hosts":{"fixture":{"ssh_target":"never-connect.invalid", "platform":"linux",
			"remote_state_dir":"/never-launch", "allow_execute":false,
			"allow_pty":false, "allow_write":false}}
	}))
	.unwrap();
	crate::mcp::runtime::init_runtime(config).unwrap();
	let _guard = audit::store_lock().unwrap();
	let archive = audit::open_archive(root.path()).unwrap();
	archive.initialize_shards().unwrap();
	assert_eq!(
		std::fs::read_dir(root.path().join(audit::archive_store::SHARD_ROOT))
			.unwrap()
			.count(),
		256
	);
	assert!(limits().0 > 256 && limits().0 <= 512);
	assert_eq!(limits().1, 512);
}

#[test]
fn ordinary_archive_errors_do_not_expose_private_context() {
	let original = anyhow::anyhow!("private path /secret/runtime with untrusted contents");
	assert!(audit::archive_capacity_message(&original).is_none());
	let public = audit::intent_failure(original);
	assert_eq!(
		public.to_string(),
		"request audit intent unavailable; request was not dispatched"
	);
	assert!(audit::archive_capacity_message(&public).is_none());
}
