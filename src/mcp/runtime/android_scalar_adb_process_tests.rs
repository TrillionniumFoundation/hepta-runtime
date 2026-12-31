// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real host Child/pipe/group controls. These invoke only isolated Python fixtures,
//! never ADB, a device service, the Android image, or a Core/native business program.
use super::*;
use std::os::unix::fs::PermissionsExt;

struct OwnedFixture {
	flight: Option<Flight>,
	_root: tempfile::TempDir,
}
impl Drop for OwnedFixture {
	fn drop(&mut self) {
		if let Some(flight) = self.flight.take().filter(|flight| !flight.reaped) {
			transfer_cleanup(
				flight,
				None,
				"host control retained incomplete child".to_owned(),
			);
		}
	}
}
fn fixture(script: &str, input: &[u8], work: Duration) -> (OwnedFixture, CommandRequest) {
	let root = tempfile::tempdir().unwrap();
	std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let directory = File::open(root.path()).unwrap();
	let tool_path = Path::new("/usr/bin/python3").canonicalize().unwrap();
	let tool = open_regular(&tool_path).unwrap();
	let now = Instant::now();
	let request = CommandRequest {
		args: vec![
			"-I".to_owned(),
			"-S".to_owned(),
			"-c".to_owned(),
			script.to_owned(),
		],
		input: input.to_vec(),
		work_deadline: now + work,
		hard_deadline: now + work + Duration::from_secs(3),
		role: Role::Prerequisite,
	};
	let flight = Flight::spawn(&tool, &tool_path, &directory, root.path(), &request).unwrap();
	(
		OwnedFixture {
			flight: Some(flight),
			_root: root,
		},
		request,
	)
}
fn collect(
	fixture: &mut OwnedFixture,
	request: &CommandRequest,
	cancel: &AtomicBool,
) -> OwnedOutput {
	let limits = Limits {
		deadline: request.hard_deadline + Duration::from_secs(1),
		cancelled: cancel,
	};
	fixture
		.flight
		.as_mut()
		.unwrap()
		.collect(request, &limits)
		.unwrap()
}
#[test]
fn finite_input_and_both_streams_are_collected_before_original_child_reap() {
	let (mut fixture, request) = fixture(
		"import os,sys; d=sys.stdin.buffer.read(); os.write(1,d); os.write(2,b'fixture-stderr')",
		b"finite-frame",
		Duration::from_secs(1),
	);
	let out = collect(&mut fixture, &request, &AtomicBool::new(false));
	assert_eq!(out.returncode, 0);
	assert_eq!(out.stdout, b"finite-frame");
	assert_eq!(out.stderr, b"fixture-stderr");
	assert!(out.leader_reaped && out.original_group_empty && out.stdout_eof && out.stderr_eof);
	assert!(!out.timed_out && !out.cancelled);
	let flight = fixture.flight.as_ref().unwrap();
	assert!(flight.reaped && flight.start_ticks > 0);
	assert!(exited_without_reap(flight.pid).is_err()); // original child is no longer waitable.
}
#[test]
fn original_timeout_kills_group_and_drains_descendant_pipe_holders() {
	let script = "import os,time; p=os.fork(); os.write(1,(str(os.getpid())+'\\n').encode()); time.sleep(30)";
	let (mut fixture, request) = fixture(script, b"", Duration::from_millis(120));
	let out = collect(&mut fixture, &request, &AtomicBool::new(false));
	assert!(out.timed_out && out.returncode != 0);
	assert!(out.leader_reaped && out.original_group_empty && out.stdout_eof && out.stderr_eof);
	assert!(!out.cancelled);
	assert!(!out.stdout.is_empty());
}
#[test]
fn cancellation_uses_same_owned_child_and_preserves_full_cleanup() {
	let (mut fixture, request) =
		fixture("import time; time.sleep(30)", b"", Duration::from_secs(1));
	let cancel = Arc::new(AtomicBool::new(false));
	let peer = Arc::clone(&cancel);
	let thread = thread::spawn(move || {
		thread::sleep(Duration::from_millis(30));
		peer.store(true, Ordering::Release);
	});
	let out = collect(&mut fixture, &request, &cancel);
	thread.join().unwrap();
	assert!(out.cancelled && out.returncode != 0 && !out.timed_out);
	assert!(out.leader_reaped && out.original_group_empty && out.stdout_eof && out.stderr_eof);
}
#[test]
fn stream_overflow_fails_capture_while_reaping_the_original_owner() {
	let (mut fixture, request) = fixture(
		"import os; os.write(1,b'x'*1200000)",
		b"",
		Duration::from_secs(1),
	);
	let out = collect(&mut fixture, &request, &AtomicBool::new(false));
	assert!(out.capture_error.is_some());
	assert_eq!(out.stdout.len(), MAX_RECORD);
	assert!(out.leader_reaped && out.original_group_empty && out.stdout_eof && out.stderr_eof);
	assert!(out.validate().is_err());
}
#[test]
fn finite_input_is_kernel_sealed_against_mutation() {
	let mut file = sealed_input(b"fixed").unwrap();
	assert!(file.write_all(b"changed").is_err());
	file.seek(SeekFrom::Start(0)).unwrap();
	let mut actual = Vec::new();
	file.read_to_end(&mut actual).unwrap();
	assert_eq!(actual, b"fixed");
	// SAFETY: F_GET_SEALS queries an owned live memfd and has no side effect.
	let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
	assert_eq!(
		seals & (libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL),
		libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL
	);
}
#[test]
fn hard_deadline_hold_is_not_relabelled_success_by_later_cleanup() {
	let (mut fixture, mut request) =
		fixture("import time; time.sleep(30)", b"", Duration::from_secs(1));
	let flight = fixture.flight.as_ref().unwrap();
	let id = format!("{}-{}", flight.pid, flight.start_ticks);
	request.hard_deadline = Instant::now();
	let limits = Limits {
		deadline: Instant::now() + Duration::from_secs(2),
		cancelled: &AtomicBool::new(false),
	};
	assert!(fixture
		.flight
		.as_mut()
		.unwrap()
		.collect(&request, &limits)
		.is_err());
	let flight = fixture.flight.take().unwrap();
	transfer_cleanup(flight, None, "actual hard-deadline HOLD".to_owned());
	let end = Instant::now() + Duration::from_secs(2);
	loop {
		let row = cleanup_observations()
			.into_iter()
			.find(|x| x.id == id)
			.unwrap();
		assert!(!row.original_command_passed);
		if row.collection_complete {
			break;
		}
		assert!(
			Instant::now() < end,
			"retained original did not finish bounded fixture cleanup"
		);
		thread::sleep(Duration::from_millis(5));
	}
}
#[test]
fn wrong_tool_bytes_and_rebound_named_file_are_refused_by_real_file_custody() {
	let root = tempfile::tempdir().unwrap();
	let path = root.path().join("tool");
	std::fs::write(&path, b"first").unwrap();
	let file = open_regular(&path).unwrap();
	let old = Physical::of(&file).unwrap();
	assert_eq!(hash_file(&file, 32).unwrap(), digest(b"first"));
	std::fs::rename(&path, root.path().join("retained-original")).unwrap();
	std::fs::write(&path, b"first").unwrap();
	assert!(ensure_named(&path, &old).is_err());
	assert_eq!(hash_file(&file, 32).unwrap(), digest(b"first"));
}

// Real Child controls for the controller's newly exposed close/ownership query.
// The Custody value is a private tag fixture; it is never admitted as an ADB server.
pub(super) fn controller_custody(root: &Path) -> Arc<Custody> {
	let tool_path = Path::new("/usr/bin/python3").canonicalize().unwrap();
	let tool = open_regular(&tool_path).unwrap();
	let tool_identity = Physical::of(&tool).unwrap();
	let directory = File::open(root).unwrap();
	let md = directory.metadata().unwrap();
	let lock = root.join("controller-device.lock");
	let lease = OpenOptions::new()
		.read(true)
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(&lock)
		.unwrap();
	lease.try_lock().unwrap();
	let lease_identity = Physical::of(&lease).unwrap();
	let selection = Selection {
		profile: "android-static-scalar-adb-v1".to_owned(),
		adb: ToolSelection {
			path: tool_path,
			bytes: tool_identity.size,
			sha256: "a".repeat(64),
		},
		server: ServerSelection {
			pid: std::process::id(),
			start_ticks: 1,
			uid: md.uid(),
			executable_device: tool_identity.dev,
			executable_inode: tool_identity.ino,
			argv_sha256: "b".repeat(64),
			listener_inode: 1,
		},
		host_private_root: root.to_path_buf(),
		device_lock: lock,
		transport_id: 1,
		remote_namespace: "/data/local/tmp/hepta-android-a79e-ordinary-0123456789abcdef".to_owned(),
		remote_root: RemoteRoot {
			device_major: 1,
			device_minor: 1,
			inode: 1,
		},
		serial_sha256: "c".repeat(64),
		toybox_sha256: "d".repeat(64),
		device: DeviceIdentity {
			binding_sha256: "e".repeat(64),
			boot_id: "11111111-2222-3333-4444-555555555555".to_owned(),
			uid: 2000,
			owner_sha256: "f".repeat(64),
		},
		installation: InstallationIdentity {
			installation_sha256: "a".repeat(64),
			core_declaration_sha256: digest(CORE_DECLARATION.as_bytes()),
			parameter_types: vec!["u64".to_owned(); 6],
		},
	};
	Arc::new(Custody {
		selection,
		root: directory,
		root_identity: (md.dev(), md.ino(), md.mode(), md.uid(), md.gid()),
		lease,
		lease_identity,
		tool,
		tool_identity,
		server_pidfd: pidfd(std::process::id()).unwrap(),
	})
}
#[test]
fn controller_begin_close_collects_only_its_unreaped_real_child() {
	let (mut fixture, _) = fixture("import time;time.sleep(30)", b"", Duration::from_secs(1));
	let custody = controller_custody(fixture._root.path());
	let mut owner = AdbProcess {
		custody,
		pending: fixture.flight.take(),
		keeper: None,
		faulted: false,
	};
	let pid = owner.pending.as_ref().unwrap().pid;
	assert!(owner.pending_cleanup().unwrap());
	owner.begin_close();
	assert!(owner.faulted && owner.pending.is_none());
	let end = Instant::now() + Duration::from_secs(2);
	loop {
		if let Ok(false) = owner.pending_cleanup() {
			break;
		}
		assert!(Instant::now() < end);
		thread::sleep(Duration::from_millis(2));
	}
	assert!(exited_without_reap(pid).is_err());
	assert!(cleanup_observations()
		.iter()
		.any(|row| row.id.starts_with(&format!("{pid}-"))
			&& row.collection_complete
			&& !row.original_command_passed));
}
#[test]
fn controller_pending_query_does_not_adopt_another_custody_allocation() {
	let (mut fixture, _) = fixture("import time;time.sleep(30)", b"", Duration::from_secs(1));
	let first = controller_custody(fixture._root.path());
	let other_root = tempfile::tempdir().unwrap();
	std::fs::set_permissions(other_root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let other = controller_custody(other_root.path());
	let flight = fixture.flight.take().unwrap();
	let slot = Arc::new(Mutex::new(CleanupSlot {
		id: format!("{}-{}", flight.pid, flight.start_ticks),
		retained: Some(Retained {
			flight,
			_custody: Some(Arc::clone(&first)),
		}),
		done: false,
		last_error: Some("private controller ownership control".to_owned()),
	}));
	CLEANUP
		.get_or_init(|| Mutex::new(Vec::new()))
		.lock()
		.unwrap()
		.push(Arc::clone(&slot));
	let first_owner = AdbProcess {
		custody: first,
		pending: None,
		keeper: None,
		faulted: true,
	};
	let other_owner = AdbProcess {
		custody: other,
		pending: None,
		keeper: None,
		faulted: true,
	};
	assert!(first_owner.pending_cleanup().unwrap());
	assert!(!other_owner.pending_cleanup().unwrap());
	let end = Instant::now() + Duration::from_secs(2);
	loop {
		let mut held = slot.lock().unwrap();
		if held
			.retained
			.as_mut()
			.unwrap()
			.flight
			.cleanup_tick()
			.unwrap()
			.is_some()
		{
			held.retained = None;
			held.done = true;
			break;
		}
		drop(held);
		assert!(Instant::now() < end);
		thread::sleep(Duration::from_millis(2));
	}
	assert!(!first_owner.pending_cleanup().unwrap());
	assert!(!other_owner.pending_cleanup().unwrap());
}
