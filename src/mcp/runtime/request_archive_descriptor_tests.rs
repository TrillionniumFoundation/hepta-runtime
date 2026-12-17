// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real process limits exercise startup and the unchanged pinned archive owner.

use super::*;
use crate::mcp::runtime::{config, test_support};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const CHILD_CASE: &str = "HEPTA_TEST_ARCHIVE_DESCRIPTOR_CASE";

fn private_root() -> tempfile::TempDir {
	let root = test_support::physical_tempdir().unwrap();
	std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	root
}

fn isolated(case: &str, run: impl FnOnce()) {
	if std::env::var(CHILD_CASE).ok().as_deref() == Some(case) {
		run();
		return;
	}
	assert!(std::env::var_os(CHILD_CASE).is_none());
	let name = format!("mcp::runtime::request_audit::archive_store::descriptor_tests::{case}");
	let mut child = Command::new(std::env::current_exe().unwrap())
		.args(["--exact", &name, "--nocapture", "--test-threads=1"])
		.env(CHILD_CASE, case)
		.stdout(Stdio::inherit())
		.stderr(Stdio::inherit())
		.spawn()
		.unwrap();
	let deadline = Instant::now() + Duration::from_secs(60);
	loop {
		if let Some(status) = child.try_wait().unwrap() {
			assert!(
				status.success(),
				"original descriptor child {case} failed: {status}"
			);
			return;
		}
		if Instant::now() >= deadline {
			let _ = child.kill();
			let status = child.wait().unwrap();
			panic!("original descriptor child {case} exceeded its deadline: {status}");
		}
		std::thread::sleep(Duration::from_millis(10));
	}
}

fn limits() -> libc::rlimit {
	let mut value = libc::rlimit {
		rlim_cur: 0,
		rlim_max: 0,
	};
	assert_eq!(
		unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut value) },
		0
	);
	value
}

fn set_limits(soft: libc::rlim_t, hard: libc::rlim_t) {
	let value = libc::rlimit {
		rlim_cur: soft,
		rlim_max: hard,
	};
	assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &value) }, 0);
	assert_eq!(limits().rlim_cur, soft);
	assert_eq!(limits().rlim_max, hard);
}

fn configuration(state: &std::path::Path) -> config::RuntimeConfig {
	serde_json::from_value(serde_json::json!({
		"state_dir": state,
		"controller_workspace_roots": ["/synthetic/private-workspace"],
		"hosts": {"fixture": {
			"ssh_target": "never-connect-invalid",
			"remote_state_dir": "/synthetic/private-remote"
		}}
	}))
	.unwrap()
}

#[test]
fn startup_raises_only_own_soft_limit_and_real_layout_stays_pinned() {
	isolated(
		"startup_raises_only_own_soft_limit_and_real_layout_stays_pinned",
		|| {
			let root = private_root();
			let state = root.path().join("state");
			let hard = limits().rlim_max;
			assert!(
				hard >= 1024,
				"fixture requires an original hard limit of at least 1024"
			);
			set_limits(256, hard);
			config::init_runtime(configuration(&state)).unwrap();
			assert!(limits().rlim_cur > 256);
			assert_eq!(limits().rlim_max, hard);
			let archive = super::super::open_archive(&state).unwrap();
			archive.initialize_shards().unwrap();
			let layout = archive.0.layout.get().unwrap();
			assert_eq!(layout.shards.len(), SHARDS);
			archive.fence_at(archive.root()).unwrap();
			assert_eq!(limits().rlim_max, hard);
		},
	);
}

#[test]
fn insufficient_hard_limit_refuses_startup_before_state_creation() {
	isolated(
		"insufficient_hard_limit_refuses_startup_before_state_creation",
		|| {
			let root = private_root();
			let state = root.path().join("state");
			set_limits(256, 256);
			let error = config::init_runtime(configuration(&state))
				.unwrap_err()
				.to_string();
			assert!(error.contains("hard limit insufficient"), "{error}");
			assert!(error.contains("runtime startup"), "{error}");
			assert!(!state.exists());
			assert!(config::maybe_runtime_config().is_none());
			assert_eq!(limits().rlim_cur, 256);
			assert_eq!(limits().rlim_max, 256);
		},
	);
}

#[test]
fn insufficient_hard_limit_leaves_flat_archive_without_layout_intent() {
	isolated(
		"insufficient_hard_limit_leaves_flat_archive_without_layout_intent",
		|| {
			let root = private_root();
			set_limits(256, 256);
			let archive = super::super::open_archive(root.path()).unwrap();
			for name in [SHARD_ROOT, SHARD_ANCHOR, SHARD_INTENT] {
				assert!(named_stat(archive.root(), name).unwrap().is_none());
			}
			let error = archive.initialize_shards().unwrap_err().to_string();
			assert!(error.contains("hard limit insufficient"), "{error}");
			for name in [SHARD_ROOT, SHARD_ANCHOR, SHARD_INTENT] {
				assert!(named_stat(archive.root(), name).unwrap().is_none());
			}
			archive.fence_at(archive.root()).unwrap();
			assert!(archive.0.layout.get().is_none());
		},
	);
}

#[test]
fn startup_preserves_existing_high_soft_and_hard_limits() {
	isolated(
		"startup_preserves_existing_high_soft_and_hard_limits",
		|| {
			let root = private_root();
			let before = limits();
			assert!(before.rlim_max >= 1024);
			let soft = before.rlim_cur.max(1024);
			set_limits(soft, before.rlim_max);
			config::init_runtime(configuration(&root.path().join("state"))).unwrap();
			assert_eq!(limits().rlim_cur, soft);
			assert_eq!(limits().rlim_max, before.rlim_max);
		},
	);
}

#[test]
fn two_live_archives_keep_both_original_descriptor_sets() {
	isolated(
		"two_live_archives_keep_both_original_descriptor_sets",
		|| {
			let first_root = private_root();
			let second_root = private_root();
			let hard = limits().rlim_max;
			assert!(hard >= 1024);
			set_limits(256, hard);
			let first = super::super::open_archive(first_root.path()).unwrap();
			first.initialize_shards().unwrap();
			let first_limit = limits().rlim_cur;
			let original_fds: Vec<_> = first
				.0
				.layout
				.get()
				.unwrap()
				.shards
				.iter()
				.map(|f| f.as_raw_fd())
				.collect();
			let second = super::super::open_archive(second_root.path()).unwrap();
			second.initialize_shards().unwrap();
			assert!(limits().rlim_cur > first_limit);
			assert_eq!(limits().rlim_max, hard);
			assert_eq!(second.0.layout.get().unwrap().shards.len(), SHARDS);
			assert_eq!(
				first
					.0
					.layout
					.get()
					.unwrap()
					.shards
					.iter()
					.map(|f| f.as_raw_fd())
					.collect::<Vec<_>>(),
				original_fds
			);
			first.fence_at(first.root()).unwrap();
			second.fence_at(second.root()).unwrap();
		},
	);
}

#[test]
fn insufficient_hard_limit_preserves_original_interrupted_intent() {
	isolated(
		"insufficient_hard_limit_preserves_original_interrupted_intent",
		|| {
			let root = private_root();
			let archive = super::super::open_archive(root.path()).unwrap();
			assert!(archive
				.initialize_with(&mut |step| {
					if step == InitStep::ShardBound(3) {
						bail!("original interruption")
					}
					Ok(())
				})
				.is_err());
			let before =
				serde_json::to_vec(&read_intent(archive.root()).unwrap().unwrap()).unwrap();
			let original = named_stat(archive.root(), SHARD_ROOT).unwrap().unwrap();
			let identity_before = (original.st_dev, original.st_ino);
			set_limits(256, 256);
			let error = archive.initialize_shards().unwrap_err().to_string();
			assert!(error.contains("hard limit insufficient"), "{error}");
			assert_eq!(
				serde_json::to_vec(&read_intent(archive.root()).unwrap().unwrap()).unwrap(),
				before
			);
			let current = named_stat(archive.root(), SHARD_ROOT).unwrap().unwrap();
			assert_eq!((current.st_dev, current.st_ino), identity_before);
			assert!(named_stat(archive.root(), SHARD_ANCHOR).unwrap().is_none());
			assert!(archive.0.layout.get().is_none());
		},
	);
}

#[test]
fn insufficient_hard_limit_refuses_existing_layout_without_rebinding() {
	isolated(
		"insufficient_hard_limit_refuses_existing_layout_without_rebinding",
		|| {
			let root = private_root();
			let archive = super::super::open_archive(root.path()).unwrap();
			archive.initialize_shards().unwrap();
			let anchor = std::fs::read(root.path().join(SHARD_ANCHOR)).unwrap();
			let original = std::fs::metadata(root.path().join(SHARD_ROOT)).unwrap();
			let original_identity = identity(&original);
			drop(archive);
			set_limits(256, 256);
			let error = super::super::open_archive(root.path())
				.err()
				.expect("limited reopen must refuse")
				.to_string();
			assert!(error.contains("hard limit insufficient"), "{error}");
			assert!(error.contains("load request archive layout"), "{error}");
			assert_eq!(
				std::fs::read(root.path().join(SHARD_ANCHOR)).unwrap(),
				anchor
			);
			assert_eq!(
				identity(&std::fs::metadata(root.path().join(SHARD_ROOT)).unwrap()),
				original_identity
			);
			assert!(!root.path().join(SHARD_INTENT).exists());
			assert_eq!(
				std::fs::read_dir(root.path().join(SHARD_ROOT))
					.unwrap()
					.count(),
				SHARDS
			);
		},
	);
}
