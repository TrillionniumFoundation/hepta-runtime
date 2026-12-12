// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Filesystem and transport-owner tests; these do not claim a live SSH session.
use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

fn host() -> HostConfig {
	serde_json::from_value(serde_json::json!({
		"ssh_target": "ssh://fixture@127.0.0.1:22222",
		"remote_state_dir": "/synthetic/state"
	}))
	.unwrap()
}

fn hash(bytes: &[u8]) -> String {
	ring::digest::digest(&ring::digest::SHA256, bytes)
		.as_ref()
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

fn fixture() -> (tempfile::TempDir, HostConfig, Vec<u8>) {
	let directory = tempfile::tempdir().unwrap();
	let path = directory.path().join("operator known hosts");
	let bytes =
		b"# actual private test trust bytes\n[127.0.0.1]:22222 ssh-ed25519 AAAATEST\n".to_vec();
	std::fs::write(&path, &bytes).unwrap();
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
	let mut selected = host();
	selected.ssh_known_hosts_file = Some(path.to_str().unwrap().into());
	selected.ssh_known_hosts_sha256 = Some(hash(&bytes));
	(directory, selected, bytes)
}

fn runtime() -> tokio::runtime::Runtime {
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap()
}

fn prepared(host: &HostConfig) -> Result<Option<Snapshot>> {
	runtime().block_on(prepare(
		host,
		Instant::now() + std::time::Duration::from_secs(5),
	))
}

fn command(host: &HostConfig) -> super::super::PreparedSshCommand {
	runtime()
		.block_on(super::super::ssh_base(
			host,
			Instant::now() + std::time::Duration::from_secs(5),
		))
		.unwrap()
}

#[test]
fn execution_ssh_trust_none_preserves_direct_argv_and_has_no_snapshot() {
	let unselected = host();
	let prepared = command(&unselected);
	assert!(prepared.trust.is_none());
	let command = prepared.command.as_std();
	assert_eq!(command.get_program(), "ssh");
	let args: Vec<_> = command
		.get_args()
		.map(|arg| arg.to_str().unwrap())
		.collect();
	assert_eq!(
		args,
		[
			"-T",
			"-o",
			"BatchMode=yes",
			"-o",
			"ConnectTimeout=8",
			"-o",
			"StrictHostKeyChecking=yes",
			"-o",
			"ForwardAgent=no",
			"ssh://fixture@127.0.0.1:22222"
		]
	);
}

#[test]
fn execution_ssh_trust_selects_only_the_immutable_private_snapshot() {
	let (_directory, selected, bytes) = fixture();
	let prepared = command(&selected);
	let snapshot = prepared.trust.as_ref().unwrap();
	assert_eq!(std::fs::read(&snapshot.path).unwrap(), bytes);
	let args: Vec<String> = prepared
		.command
		.as_std()
		.get_args()
		.map(|arg| arg.to_str().unwrap().to_owned())
		.collect();
	let trust = format!("UserKnownHostsFile={}", snapshot.path);
	assert!(args
		.windows(2)
		.any(|pair| pair[0] == "-F" && pair[1] == "/dev/null"));
	for value in [
		"BatchMode=yes",
		"StrictHostKeyChecking=yes",
		"ForwardAgent=no",
		"GlobalKnownHostsFile=/dev/null",
		"KnownHostsCommand=none",
		"VerifyHostKeyDNS=no",
		"UpdateHostKeys=no",
		"ControlMaster=no",
		"ControlPath=none",
		"ControlPersist=no",
		trust.as_str(),
	] {
		assert_eq!(args.iter().filter(|arg| arg.as_str() == value).count(), 1);
	}
	assert!(!args.iter().any(|arg| arg.contains("operator known hosts")));
	assert_eq!(args.last().unwrap(), &selected.ssh_target);
}

#[test]
fn execution_ssh_trust_rejects_drift_and_retains_original_snapshot_bytes() {
	use std::os::unix::fs::FileExt;
	let (_directory, selected, bytes) = fixture();
	let snapshot = prepared(&selected).unwrap().unwrap();
	assert_eq!(std::fs::read(&snapshot.path).unwrap(), bytes);
	assert!(snapshot._file.write_at(b"X", 0).is_err());
	let path = selected.ssh_known_hosts_file.as_ref().unwrap();
	std::fs::write(path, b"changed operator file\n").unwrap();
	assert_eq!(std::fs::read(&snapshot.path).unwrap(), bytes);
	assert!(prepared(&selected).is_err());
	let mut wrong = selected.clone();
	wrong.ssh_known_hosts_sha256 = Some("0".repeat(64));
	assert!(prepared(&wrong).is_err());
}

#[test]
fn execution_ssh_trust_rejects_links_special_files_and_permissive_modes() {
	use std::ffi::CString;
	use std::os::unix::ffi::OsStrExt;
	let (directory, selected, bytes) = fixture();
	let original = std::path::Path::new(selected.ssh_known_hosts_file.as_ref().unwrap());
	let original_inode = std::fs::metadata(original).unwrap().ino();
	let mut changed = selected.clone();
	let link = directory.path().join("link");
	std::os::unix::fs::symlink(original, &link).unwrap();
	changed.ssh_known_hosts_file = Some(link.to_str().unwrap().into());
	assert!(prepared(&changed).is_err());
	std::fs::remove_file(&link).unwrap();
	std::fs::hard_link(original, &link).unwrap();
	assert!(prepared(&selected).is_err());
	std::fs::remove_file(&link).unwrap();
	for mode in [0o620, 0o602, 0o666] {
		std::fs::set_permissions(original, std::fs::Permissions::from_mode(mode)).unwrap();
		assert!(prepared(&selected).is_err());
	}
	std::fs::set_permissions(original, std::fs::Permissions::from_mode(0o600)).unwrap();
	let fifo = directory.path().join("fifo");
	let name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
	assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
	changed.ssh_known_hosts_file = Some(fifo.to_str().unwrap().into());
	assert!(prepared(&changed).is_err());
	changed.ssh_known_hosts_file = Some(directory.path().to_str().unwrap().into());
	assert!(prepared(&changed).is_err());
	assert_eq!(std::fs::read(original).unwrap(), bytes);
	assert_eq!(std::fs::metadata(original).unwrap().ino(), original_inode);
}

#[test]
fn execution_ssh_trust_rejects_empty_oversized_and_partial_selection() {
	let (directory, selected, _) = fixture();
	let empty = directory.path().join("empty");
	std::fs::write(&empty, []).unwrap();
	std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o600)).unwrap();
	let mut changed = selected.clone();
	changed.ssh_known_hosts_file = Some(empty.to_str().unwrap().into());
	changed.ssh_known_hosts_sha256 = Some(hash(&[]));
	assert!(prepared(&changed).is_err());
	let oversized = directory.path().join("oversized");
	let bytes = vec![b'x'; 1024 * 1024 + 1];
	std::fs::write(&oversized, &bytes).unwrap();
	std::fs::set_permissions(&oversized, std::fs::Permissions::from_mode(0o600)).unwrap();
	changed.ssh_known_hosts_file = Some(oversized.to_str().unwrap().into());
	changed.ssh_known_hosts_sha256 = Some(hash(&bytes));
	assert!(prepared(&changed).is_err());
	changed.ssh_known_hosts_file = None;
	assert!(prepared(&changed).is_err());
	changed.ssh_known_hosts_file = selected.ssh_known_hosts_file.clone();
	changed.ssh_known_hosts_sha256 = None;
	assert!(prepared(&changed).is_err());
}

#[test]
fn execution_ssh_trust_snapshot_is_held_by_the_original_transport_owner() {
	const CHILD: &str = "HEPTA_EXECUTION_TRUST_OWNER_CHILD";
	if std::env::var_os(CHILD).is_none() {
		let qualified = concat!(
			module_path!(),
			"::execution_ssh_trust_snapshot_is_held_by_the_original_transport_owner"
		);
		let name = qualified.split_once("::").unwrap().1;
		let output = std::process::Command::new(std::env::current_exe().unwrap())
			.args(["--exact", name, "--nocapture"])
			.env(CHILD, "1")
			.output()
			.unwrap();
		assert!(
			output.status.success(),
			"stdout={} stderr={}",
			String::from_utf8_lossy(&output.stdout),
			String::from_utf8_lossy(&output.stderr)
		);
		assert!(String::from_utf8_lossy(&output.stdout).contains("execution-trust-owner-verified"));
		return;
	}
	let (_directory, selected, bytes) = fixture();
	let snapshot = prepared(&selected).unwrap().unwrap();
	let snapshot_path = snapshot.path.clone();
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap();
	runtime.block_on(async {
		let owner = super::super::start_direct_transport().unwrap();
		let mut command = tokio::process::Command::new("/bin/cat");
		command.arg(snapshot_path);
		let output = super::super::capture_prepared(
			command,
			"private-custody-fixture",
			&[],
			tokio::time::Instant::now() + std::time::Duration::from_secs(5),
			move || Ok(snapshot),
		)
		.await
		.unwrap();
		assert!(output.status.success());
		assert_eq!(output.stdout, bytes);
		assert!(output.stderr.is_empty());
		owner.shutdown().await.unwrap();
	});
	println!("execution-trust-owner-verified");
}

fn assert_snapshot_released(path: &str, original: &std::fs::Metadata) {
	match std::fs::metadata(path) {
		Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::NotFound),
		Ok(current) => {
			// Another isolated operation may reuse the descriptor number. It must
			// not retain this original anonymous snapshot's device/inode identity.
			assert_ne!(
				(current.dev(), current.ino()),
				(original.dev(), original.ino())
			);
		}
	}
}

#[test]
fn execution_ssh_trust_original_deadline_drops_real_snapshot_before_continuation() {
	use std::sync::atomic::{AtomicBool, Ordering};
	use std::sync::Arc;
	let (_directory, selected, bytes) = fixture();
	let runtime = runtime();
	let deadline = Instant::now() + std::time::Duration::from_secs(2);
	let continued = Arc::new(AtomicBool::new(false));
	let observed = continued.clone();
	let (ready, waiting) = tokio::sync::oneshot::channel();
	// Exercise the production deadline wrapper with a real asynchronously
	// checked and sealed snapshot. Only the following wait is controlled.
	let mut work = Box::pin(within_deadline(deadline, async move {
		let snapshot = prepare_selected(&selected).await?.unwrap();
		ready.send(snapshot.path.clone()).unwrap();
		std::future::pending::<()>().await;
		observed.store(true, Ordering::SeqCst);
		Ok(snapshot)
	}));
	let path = runtime.block_on(async {
		tokio::select! {
			value = waiting => value.unwrap(),
			result = &mut work => panic!("preparation ended before its controlled wait: {}", result.is_ok()),
		}
	});
	let identity = std::fs::metadata(&path).unwrap();
	assert_eq!(std::fs::read(&path).unwrap(), bytes);
	let error = runtime.block_on(work).err().unwrap();
	assert!(error.to_string().contains("original deadline"));
	assert!(Instant::now() >= deadline);
	assert!(!continued.load(Ordering::SeqCst));
	assert_snapshot_released(&path, &identity);
}

#[test]
fn execution_ssh_trust_cancellation_drops_real_snapshot_without_detached_continuation() {
	use std::sync::atomic::{AtomicBool, Ordering};
	use std::sync::Arc;
	let (_directory, selected, bytes) = fixture();
	let runtime = runtime();
	let continued = Arc::new(AtomicBool::new(false));
	let observed = continued.clone();
	let (ready, waiting) = tokio::sync::oneshot::channel();
	let mut work = Box::pin(within_deadline(
		Instant::now() + std::time::Duration::from_secs(5),
		async move {
			let snapshot = prepare_selected(&selected).await?.unwrap();
			ready.send(snapshot.path.clone()).unwrap();
			std::future::pending::<()>().await;
			observed.store(true, Ordering::SeqCst);
			Ok(snapshot)
		},
	));
	let path = runtime.block_on(async {
		tokio::select! {
			value = waiting => value.unwrap(),
			result = &mut work => panic!("preparation ended before caller cancellation: {}", result.is_ok()),
		}
	});
	let identity = std::fs::metadata(&path).unwrap();
	assert_eq!(std::fs::read(&path).unwrap(), bytes);
	// This is cancellation of the actual future that owns the sealed File;
	// no test-only production hook or spawned preparation task is involved.
	drop(work);
	assert!(!continued.load(Ordering::SeqCst));
	assert_snapshot_released(&path, &identity);
}

#[test]
fn execution_ssh_trust_expired_request_never_enters_transport_submission() {
	use std::sync::atomic::{AtomicBool, Ordering};
	use std::sync::Arc;
	let (_directory, selected, _) = fixture();
	let entered = Arc::new(AtomicBool::new(false));
	let entry = entered.clone();
	let deadline = Instant::now();
	let error = runtime()
		.block_on(super::super::run_capture_until_with_entry(
			&selected,
			"unused-private-fixture-command",
			&[],
			deadline,
			move || {
				entry.store(true, Ordering::SeqCst);
				Ok(())
			},
		))
		.err()
		.unwrap();
	assert!(error.to_string().contains("original deadline"));
	assert!(!entered.load(Ordering::SeqCst));
}
