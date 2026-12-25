// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Host protocol controls. The private mock records requests and never invokes ADB.
use super::*;
use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt;
use std::rc::Rc;

#[derive(Clone, Copy)]
enum Mode {
	Running,
	Lost,
	Missing,
	WrongNonce,
	BadDigest,
	Failed,
	Incomplete,
	ExtraRecord,
}
#[derive(Clone)]
struct Seen {
	role: Role,
	args: Vec<String>,
	input: Vec<u8>,
}
struct Mock {
	mode: Mode,
	seen: Rc<RefCell<Vec<Seen>>>,
	selection: Selection,
}
fn selected() -> Selection {
	let serial = "host-control-device";
	let boot = "11111111-2222-3333-4444-555555555555";
	let fingerprint = "host-control-fingerprint";
	let mut binding = serial.as_bytes().to_vec();
	binding.push(0);
	binding.extend_from_slice(boot.as_bytes());
	binding.push(0);
	binding.extend_from_slice(fingerprint.as_bytes());
	Selection {
		profile: PROFILE.to_owned(),
		adb: ToolSelection {
			path: PathBuf::from("/usr/lib/android-sdk/platform-tools/adb"),
			bytes: 1,
			sha256: "a".repeat(64),
		},
		server: ServerSelection {
			pid: 1,
			start_ticks: 1,
			uid: 1000,
			executable_device: 1,
			executable_inode: 1,
			argv_sha256: "b".repeat(64),
			listener_inode: 1,
		},
		host_private_root: PathBuf::from("/tmp/host-only-adb-root"),
		device_lock: PathBuf::from("/tmp/host-only-existing-device.lock"),
		transport_id: 6,
		remote_namespace: "/data/local/tmp/hepta-android-a79e-ordinary-0123456789abcdef".to_owned(),
		remote_root: RemoteRoot {
			device_major: 253,
			device_minor: 4,
			inode: 12345,
		},
		serial_sha256: digest(serial.as_bytes()),
		toybox_sha256: "c".repeat(64),
		device: DeviceIdentity {
			binding_sha256: digest(&binding),
			boot_id: boot.to_owned(),
			uid: 2000,
			owner_sha256: "d".repeat(64),
		},
		installation: InstallationIdentity {
			installation_sha256: "e".repeat(64),
			core_declaration_sha256: digest(CORE_DECLARATION.as_bytes()),
			parameter_types: vec!["u64".to_owned(); 6],
		},
	}
}
fn prepared(s: &Selection, key: &str) -> PreparedCall {
	PreparedCall::prepare(
		ScalarCall {
			request_key: key.to_owned(),
			installation_sha256: s.installation.installation_sha256.clone(),
			arguments: (1..=6).map(|x| x.to_string()).collect(),
			timeout_ms: 100,
		},
		s.device.clone(),
		s.installation.clone(),
	)
	.unwrap()
}
fn from_frame(frame: &[u8], s: &Selection) -> OriginalIdentity {
	assert_eq!(frame.len(), FRAME_BYTES);
	assert_eq!(&frame[..8], b"HIASOP01");
	let n = u32::from_le_bytes(frame[28..32].try_into().unwrap()) as usize;
	let text =
		|range: std::ops::Range<usize>| std::str::from_utf8(&frame[range]).unwrap().to_owned();
	OriginalIdentity {
		request_key: text(32..32 + n),
		job_id: text(96..128),
		launch_nonce: text(128..160),
		request_sha256: text(160..224),
		installation_sha256: text(224..288),
		device: s.device.clone(),
	}
}
fn evidence(original: OriginalIdentity) -> TerminalEvidence {
	let stdout = b"1602885\n".to_vec();
	TerminalEvidence {
		original,
		returncode: 0,
		timed_out: false,
		cancelled: false,
		leader_reaped: true,
		original_group_empty: true,
		stdout_eof: true,
		stderr_eof: true,
		device_logs_durable: true,
		stdout_sha256: digest(&stdout),
		stderr_sha256: digest(b""),
		stdout,
		stderr: Vec::new(),
	}
}
fn state(identity: &OriginalIdentity, name: &str) -> Vec<u8> {
	let mut raw = serde_json::to_vec(&serde_json::json!({
		"state":name,"original":identity,"automatic_retry":false
	}))
	.unwrap();
	raw.push(b'\n');
	raw
}
impl CommandOwner for Mock {
	fn run(&mut self, request: &CommandRequest, limits: &Limits<'_>) -> Result<OwnedOutput> {
		limits.check()?;
		assert_eq!(
			&request.args[..6],
			["-H", "127.0.0.1", "-P", "5037", "-t", "6"]
		);
		self.seen.borrow_mut().push(Seen {
			role: request.role,
			args: request.args.clone(),
			input: request.input.clone(),
		});
		let tail = &request.args[6..];
		let raw = if tail == ["get-serialno"] {
			b"host-control-device\n".to_vec()
		} else if tail
			.last()
			.is_some_and(|x| x == "exec /system/bin/cat /proc/sys/kernel/random/boot_id")
		{
			format!("{}\n", self.selection.device.boot_id).into_bytes()
		} else if tail
			.last()
			.is_some_and(|x| x == "exec /system/bin/getprop ro.build.fingerprint")
		{
			b"host-control-fingerprint\n".to_vec()
		} else if tail
			.last()
			.is_some_and(|x| x == "exec /system/bin/toybox id -u")
		{
			format!("{}\n", self.selection.device.uid).into_bytes()
		} else if tail
			.last()
			.is_some_and(|x| x == "exec /system/bin/toybox sha256sum /system/bin/toybox")
		{
			format!("{}  /system/bin/toybox\n", self.selection.toybox_sha256).into_bytes()
		} else {
			assert_eq!(&tail[..2], ["shell", "-T"]);
			let expected_action = if request.role == Role::Business {
				"call"
			} else {
				"observe"
			};
			assert_eq!(
				tail[2],
				format!(
					"exec {} {} {}",
					self.selection.owner_path(),
					expected_action,
					self.selection.state_root()
				)
			);
			let identity = from_frame(&request.input, &self.selection);
			if request.role == Role::Business {
				if matches!(self.mode, Mode::Lost) {
					anyhow::bail!("lost after the one business send");
				}
				state(&identity, "RUNNING")
			} else if matches!(self.mode, Mode::Missing) {
				state(&identity, "UNKNOWN")
			} else {
				let mut terminal = evidence(identity);
				match self.mode {
					Mode::WrongNonce => terminal.original.launch_nonce = "f".repeat(32),
					Mode::BadDigest => terminal.stdout_sha256 = "f".repeat(64),
					Mode::Failed => {
						terminal.returncode = 7;
					}
					_ => {}
				}
				let mut raw = serde_json::to_vec(&terminal)?;
				raw.push(b'\n');
				if matches!(self.mode, Mode::ExtraRecord) {
					raw.extend_from_slice(b"{}\n");
				}
				raw
			}
		};
		Ok(OwnedOutput {
			returncode: 0,
			stdout: raw,
			stderr: Vec::new(),
			timed_out: false,
			cancelled: false,
			leader_reaped: true,
			original_group_empty: !matches!(self.mode, Mode::Incomplete),
			stdout_eof: true,
			stderr_eof: true,
			capture_error: None,
		})
	}
}
fn fixture(
	mode: Mode,
) -> (
	tempfile::TempDir,
	Journal,
	Session<Mock>,
	Rc<RefCell<Vec<Seen>>>,
) {
	let root = tempfile::tempdir().unwrap();
	std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let journal = Journal::open(root.path()).unwrap();
	let s = selected();
	let seen = Rc::new(RefCell::new(Vec::new()));
	let mock = Mock {
		mode,
		seen: Rc::clone(&seen),
		selection: s.clone(),
	};
	(
		root,
		journal,
		Session {
			selection: s,
			owner: mock,
			traffic: AdbTraffic::default(),
		},
		seen,
	)
}
fn limit(cancel: &AtomicBool) -> Limits<'_> {
	Limits {
		deadline: Instant::now() + Duration::from_secs(60),
		cancelled: cancel,
	}
}
fn dispatched(
	session: &mut Session<Mock>,
	journal: &mut Journal,
	key: &str,
	limits: &Limits<'_>,
) -> OriginalIdentity {
	let p = prepared(&session.selection, key);
	let out = session.call_once(journal, p, limits).unwrap();
	assert!(matches!(out, Outcome::Running(_) | Outcome::Unknown { .. }));
	journal.lookup(key).unwrap().unwrap()
}
#[test]
fn explicit_selection_uses_the_original_single_core_declaration() {
	let s = selected();
	s.validate().unwrap();
	let mut wrong = s.clone();
	wrong.installation.core_declaration_sha256 = "0".repeat(64);
	assert!(wrong.validate().is_err());
	let mut wrong = s;
	wrong.installation.parameter_types[0] = "i64".to_owned();
	assert!(wrong.validate().is_err());
}
#[test]
fn unsupported_profile_or_namespace_refuses_before_any_command() {
	for (profile, namespace) in [
		("default", selected().remote_namespace),
		(PROFILE, "/data/local/tmp/some-other-project".to_owned()),
	] {
		let (_root, mut journal, mut session, seen) = fixture(Mode::Running);
		let p = prepared(&session.selection, "profile");
		session.selection.profile = profile.to_owned();
		session.selection.remote_namespace = namespace;
		assert!(session
			.call_once(&mut journal, p, &limit(&AtomicBool::new(false)))
			.is_err());
		assert!(seen.borrow().is_empty());
		assert!(journal.lookup("profile").unwrap().is_none());
	}
}
#[test]
fn fixed_frame_binds_original_nonce_root_and_declared_arguments() {
	let s = selected();
	let intent = LaunchIntent::new(prepared(&s, "frame")).unwrap();
	let frame = encode_frame(&intent, &s.remote_root).unwrap();
	assert_eq!(from_frame(&frame, &s), intent.original);
	assert_eq!(u32::from_le_bytes(frame[16..20].try_into().unwrap()), 2000);
	assert_eq!(u32::from_le_bytes(frame[608..612].try_into().unwrap()), 253);
	assert_eq!(
		u64::from_le_bytes(frame[616..624].try_into().unwrap()),
		12345
	);
	for i in 0..6 {
		assert_eq!(
			u64::from_le_bytes(frame[528 + i * 8..536 + i * 8].try_into().unwrap()),
			i as u64 + 1
		);
		assert_eq!(frame[576 + i], 64);
	}
	assert!(frame[624..].iter().all(|x| *x == 0));
}
#[test]
fn new_call_has_exactly_one_business_attempt_and_closed_prerequisites() {
	let (_root, mut journal, mut session, seen) = fixture(Mode::Running);
	let identity = dispatched(
		&mut session,
		&mut journal,
		"once",
		&limit(&AtomicBool::new(false)),
	);
	assert_eq!(identity.request_key, "once");
	assert_eq!(
		session.traffic,
		AdbTraffic {
			prerequisite_process_attempts: 5,
			business_process_attempts: 1,
			original_observation_process_attempts: 0
		}
	);
	assert_eq!(
		seen.borrow()
			.iter()
			.filter(|r| r.role == Role::Business)
			.count(),
		1
	);
	for row in seen.borrow().iter() {
		assert!(!row
			.args
			.iter()
			.any(|x| x == "start-server" || x == "kill-server" || x == "install"));
	}
}
#[test]
fn repeated_call_preserves_original_and_performs_no_additional_transport() {
	let (_root, mut journal, mut session, seen) = fixture(Mode::Running);
	let cancel = AtomicBool::new(false);
	let limits = limit(&cancel);
	let original = dispatched(&mut session, &mut journal, "repeated", &limits);
	let before = seen.borrow().len();
	let p = prepared(&session.selection, "repeated");
	let out = session.call_once(&mut journal, p, &limits).unwrap();
	assert!(matches!(out, Outcome::Unknown { original: ref got, .. } if got == &original));
	assert_eq!(seen.borrow().len(), before);
	assert_eq!(journal.traffic().business_dispatch_attempts, 1);
}
#[test]
fn lost_dispatch_recovers_only_by_observing_the_same_intent() {
	let (_root, mut journal, mut session, seen) = fixture(Mode::Lost);
	let cancel = AtomicBool::new(false);
	let limits = limit(&cancel);
	let original = dispatched(&mut session, &mut journal, "lost", &limits);
	assert_eq!(session.traffic.business_process_attempts, 1);
	let p = prepared(&session.selection, "lost");
	assert!(matches!(
		session.call_once(&mut journal, p, &limits).unwrap(),
		Outcome::Unknown { .. }
	));
	let before = seen.borrow().len();
	let out = session
		.observe_original(&mut journal, &original, &limits)
		.unwrap();
	assert!(matches!(out, Outcome::Terminal { .. }));
	assert_eq!(seen.borrow().len(), before + 6);
	assert_eq!(session.traffic.business_process_attempts, 1);
	assert_eq!(session.traffic.original_observation_process_attempts, 1);
	let frames: Vec<_> = seen
		.borrow()
		.iter()
		.filter(|r| !r.input.is_empty())
		.map(|r| from_frame(&r.input, &session.selection))
		.collect();
	assert!(frames.iter().all(|x| x == &original));
}
#[test]
fn restart_observes_original_without_reallocating_job_or_nonce() {
	let (root, mut journal, mut session, _) = fixture(Mode::Lost);
	let cancel = AtomicBool::new(false);
	let limits = limit(&cancel);
	let original = dispatched(&mut session, &mut journal, "restart", &limits);
	drop(journal);
	let mut reopened = Journal::open(root.path()).unwrap();
	let out = session
		.observe_original(&mut reopened, &original, &limits)
		.unwrap();
	assert!(matches!(out, Outcome::Terminal { evidence, .. } if evidence.original == original));
	assert_eq!(reopened.traffic().business_dispatch_attempts, 0);
}
#[test]
fn absent_intent_refuses_before_even_prerequisite_reads() {
	let (_root, mut journal, mut session, seen) = fixture(Mode::Running);
	let original = LaunchIntent::new(prepared(&session.selection, "missing"))
		.unwrap()
		.original;
	assert!(session
		.observe_original(&mut journal, &original, &limit(&AtomicBool::new(false)))
		.is_err());
	assert!(seen.borrow().is_empty());
}
#[test]
fn deleted_intent_with_dispatch_and_running_cannot_become_another_call() {
	let (root, mut journal, mut session, seen) = fixture(Mode::Running);
	let cancel = AtomicBool::new(false);
	let limits = limit(&cancel);
	let original = dispatched(&mut session, &mut journal, "deleted", &limits);
	std::fs::remove_file(root.path().join("deleted.intent")).unwrap();
	seen.borrow_mut().clear();
	let p = prepared(&session.selection, "deleted");
	assert!(session.call_once(&mut journal, p, &limits).is_err());
	assert!(session
		.observe_original(&mut journal, &original, &limits)
		.is_err());
	assert!(seen.borrow().is_empty());
	assert!(root.path().join("deleted.dispatch").is_file());
	assert!(root.path().join("deleted.running").is_file());
}
#[test]
fn rebound_expected_nonce_refuses_before_transport() {
	let (_root, mut journal, mut session, seen) = fixture(Mode::Running);
	let cancel = AtomicBool::new(false);
	let limits = limit(&cancel);
	let mut original = dispatched(&mut session, &mut journal, "rebound", &limits);
	seen.borrow_mut().clear();
	original.launch_nonce = "f".repeat(32);
	assert!(session
		.observe_original(&mut journal, &original, &limits)
		.is_err());
	assert!(seen.borrow().is_empty());
}
#[test]
fn changed_device_epoch_is_unknown_without_any_device_read() {
	let (_root, mut journal, mut session, seen) = fixture(Mode::Running);
	let cancel = AtomicBool::new(false);
	let limits = limit(&cancel);
	let original = dispatched(&mut session, &mut journal, "boot", &limits);
	seen.borrow_mut().clear();
	session.selection.device.boot_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_owned();
	let out = session
		.observe_original(&mut journal, &original, &limits)
		.unwrap();
	assert!(matches!(out, Outcome::Unknown { .. }));
	assert!(seen.borrow().is_empty());
}
#[test]
fn wrong_remote_nonce_or_stream_digest_never_publishes_terminal() {
	for mode in [Mode::WrongNonce, Mode::BadDigest, Mode::ExtraRecord] {
		let (root, mut journal, mut session, _) = fixture(mode);
		let cancel = AtomicBool::new(false);
		let limits = limit(&cancel);
		let original = dispatched(&mut session, &mut journal, "invalid", &limits);
		assert!(matches!(
			session
				.observe_original(&mut journal, &original, &limits)
				.unwrap(),
			Outcome::Unknown { .. }
		));
		assert!(!root.path().join("invalid.terminal").exists());
		assert_eq!(session.traffic.business_process_attempts, 1);
	}
}
#[test]
fn failed_original_terminal_is_retained_as_failure_without_redispatch() {
	let (_root, mut journal, mut session, seen) = fixture(Mode::Failed);
	let cancel = AtomicBool::new(false);
	let limits = limit(&cancel);
	let original = dispatched(&mut session, &mut journal, "failed", &limits);
	let out = session
		.observe_original(&mut journal, &original, &limits)
		.unwrap();
	assert!(matches!(out, Outcome::Terminal { evidence, .. } if evidence.returncode == 7));
	let before = seen.borrow().len();
	let again = session
		.observe_original(&mut journal, &original, &limits)
		.unwrap();
	assert!(matches!(again, Outcome::Terminal { evidence, .. } if evidence.returncode == 7));
	assert_eq!(seen.borrow().len(), before);
	assert_eq!(session.traffic.business_process_attempts, 1);
}
#[test]
fn missing_device_record_remains_unknown_and_cannot_trigger_start() {
	let (_root, mut journal, mut session, _) = fixture(Mode::Missing);
	let cancel = AtomicBool::new(false);
	let limits = limit(&cancel);
	let original = dispatched(&mut session, &mut journal, "device_missing", &limits);
	let out = session
		.observe_original(&mut journal, &original, &limits)
		.unwrap();
	assert!(matches!(out, Outcome::Unknown { .. }));
	assert_eq!(session.traffic.business_process_attempts, 1);
	assert_eq!(session.traffic.original_observation_process_attempts, 1);
}
#[test]
fn cancelled_or_expired_original_limits_refuse_before_transport_and_intent() {
	for expired in [false, true] {
		let (_root, mut journal, mut session, seen) = fixture(Mode::Running);
		let cancel = AtomicBool::new(!expired);
		let limits = Limits {
			deadline: if expired {
				Instant::now()
			} else {
				Instant::now() + Duration::from_secs(60)
			},
			cancelled: &cancel,
		};
		let p = prepared(&session.selection, "stopped");
		assert!(session.call_once(&mut journal, p, &limits).is_err());
		assert!(seen.borrow().is_empty());
		assert!(journal.lookup("stopped").unwrap().is_none());
	}
}
#[test]
fn insufficient_remaining_time_keeps_the_new_intent_unknown_without_adb_spawn() {
	let (_root, mut journal, mut session, seen) = fixture(Mode::Running);
	let cancel = AtomicBool::new(false);
	let limits = Limits {
		deadline: Instant::now() + Duration::from_millis(10),
		cancelled: &cancel,
	};
	let p = prepared(&session.selection, "short");
	let out = session.call_once(&mut journal, p, &limits).unwrap();
	assert!(matches!(out, Outcome::Unknown { .. }));
	assert!(seen.borrow().is_empty());
	assert_eq!(session.traffic.business_process_attempts, 0);
	assert!(journal.lookup("short").unwrap().is_some());
}
#[test]
fn incomplete_transport_custody_never_becomes_a_successful_device_record() {
	let (root, mut journal, mut session, seen) = fixture(Mode::Incomplete);
	let cancel = AtomicBool::new(false);
	let limits = limit(&cancel);
	let p = prepared(&session.selection, "incomplete");
	let out = session.call_once(&mut journal, p, &limits).unwrap();
	assert!(matches!(out, Outcome::Unknown { .. }));
	assert_eq!(seen.borrow().len(), 1); // First prerequisite already failed custody.
	assert_eq!(session.traffic.business_process_attempts, 0);
	assert!(!root.path().join("incomplete.running").exists());
}
#[test]
fn fixed_frame_rejects_rebound_original_and_zero_installed_inode() {
	let s = selected();
	let mut intent = LaunchIntent::new(prepared(&s, "bad_frame")).unwrap();
	intent.original.request_sha256 = "0".repeat(64);
	assert!(encode_frame(&intent, &s.remote_root).is_err());
	let intent = LaunchIntent::new(prepared(&s, "zero")).unwrap();
	let mut root = s.remote_root;
	root.inode = 0;
	assert!(encode_frame(&intent, &root).is_err());
}
#[test]
fn synchronous_response_processing_cannot_extend_the_original_deadline() {
	struct Delayed;
	impl CommandOwner for Delayed {
		fn run(&mut self, _: &CommandRequest, limits: &Limits<'_>) -> Result<OwnedOutput> {
			std::thread::sleep(
				limits.deadline.saturating_duration_since(Instant::now())
					+ Duration::from_millis(2),
			);
			Ok(OwnedOutput {
				returncode: 0,
				stdout: b"x\n".to_vec(),
				stderr: Vec::new(),
				timed_out: false,
				cancelled: false,
				leader_reaped: true,
				original_group_empty: true,
				stdout_eof: true,
				stderr_eof: true,
				capture_error: None,
			})
		}
	}
	let cancel = AtomicBool::new(false);
	let limits = Limits {
		deadline: Instant::now() + Duration::from_millis(3020),
		cancelled: &cancel,
	};
	let mut s = Session {
		selection: selected(),
		owner: Delayed,
		traffic: AdbTraffic::default(),
	};
	assert!(s
		.command(
			vec!["get-serialno".to_owned()],
			Vec::new(),
			Role::Prerequisite,
			Duration::from_millis(1),
			&limits
		)
		.is_err());
}
