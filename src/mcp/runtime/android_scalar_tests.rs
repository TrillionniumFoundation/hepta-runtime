// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! No-device controls for the original Android intent and observation boundary.
use super::*;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::time::Duration;
use tempfile::TempDir;

// Only these deadline controls select a clock. It stays fixed through the real
// journal I/O, then advances at the transport boundary being exercised.
thread_local! {
	static OBSERVATION_NOW: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}
pub(super) fn observation_now(real_now: Instant) -> Instant {
	OBSERVATION_NOW.with(|clock| clock.get().unwrap_or(real_now))
}
struct ObservationClock {
	previous: Option<Instant>,
	// A guard must restore the same thread whose clock it selected.
	_thread: std::marker::PhantomData<std::rc::Rc<()>>,
}
impl ObservationClock {
	fn at(now: Instant) -> Self {
		Self {
			previous: OBSERVATION_NOW.with(|clock| clock.replace(Some(now))),
			_thread: std::marker::PhantomData,
		}
	}
	fn advance_to(now: Instant) {
		OBSERVATION_NOW.with(|clock| {
			let previous = clock.get().expect("a scoped observation clock");
			assert!(now >= previous);
			clock.set(Some(now));
		});
	}
}
impl Drop for ObservationClock {
	fn drop(&mut self) {
		OBSERVATION_NOW.with(|clock| clock.set(self.previous));
	}
}

#[test]
fn deadline_test_clock_is_thread_local_and_restored_after_scope_or_panic() {
	let real_now = Instant::now();
	assert_eq!(observation_now(real_now), real_now);
	{
		let selected = real_now + Duration::from_secs(1);
		let _clock = ObservationClock::at(selected);
		assert_eq!(observation_now(real_now), selected);
		std::thread::spawn(move || {
			assert_eq!(observation_now(real_now), real_now);
			let result = std::panic::catch_unwind(|| {
				let other = real_now + Duration::from_secs(2);
				let _clock = ObservationClock::at(other);
				assert_eq!(observation_now(real_now), other);
				panic!("exercise scoped test-clock restoration");
			});
			assert!(result.is_err());
			assert_eq!(observation_now(real_now), real_now);
		})
		.join()
		.unwrap();
		assert_eq!(observation_now(real_now), selected);
		{
			let nested = selected + Duration::from_millis(100);
			let _clock = ObservationClock::at(nested);
			assert_eq!(observation_now(real_now), nested);
		}
		assert_eq!(observation_now(real_now), selected);
	}
	assert_eq!(observation_now(real_now), real_now);
}

fn device() -> DeviceIdentity {
	DeviceIdentity {
		binding_sha256: "a".repeat(64),
		boot_id: "12345678-1234-1234-1234-123456789abc".into(),
		uid: 2000,
		owner_sha256: "b".repeat(64),
	}
}
fn prepared() -> PreparedCall {
	PreparedCall::prepare(
		ScalarCall {
			request_key: "original_key".into(),
			installation_sha256: "c".repeat(64),
			arguments: vec!["42".into()],
			timeout_ms: 20_000,
		},
		device(),
		InstallationIdentity {
			installation_sha256: "c".repeat(64),
			core_declaration_sha256: digest(CORE_DECLARATION.as_bytes()),
			parameter_types: vec!["u64".into()],
		},
	)
	.unwrap()
}
fn root() -> TempDir {
	let root = tempfile::tempdir().unwrap();
	fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
	root
}
fn limits(cancelled: &AtomicBool) -> Limits<'_> {
	Limits {
		deadline: Instant::now() + Duration::from_secs(10),
		cancelled,
	}
}
fn terminal(original: &OriginalIdentity) -> TerminalEvidence {
	TerminalEvidence {
		original: original.clone(),
		returncode: 0,
		timed_out: false,
		cancelled: false,
		leader_reaped: true,
		original_group_empty: true,
		stdout_eof: true,
		stderr_eof: true,
		device_logs_durable: true,
		stdout: b"42\n".to_vec(),
		stderr: vec![],
		stdout_sha256: digest(b"42\n"),
		stderr_sha256: digest(b""),
	}
}
#[derive(Default)]
struct Fake {
	starts: usize,
	reads: usize,
	lose_start: bool,
	bad_ack: bool,
	evidence: Option<TerminalEvidence>,
	missing: bool,
	running: bool,
	on_start: Option<Box<dyn FnMut()>>,
	on_read: Option<Box<dyn FnMut()>>,
}
impl StartTransport for Fake {
	fn start_original(&mut self, intent: &LaunchIntent) -> Result<OriginalIdentity> {
		self.starts += 1;
		if let Some(f) = &mut self.on_start {
			f();
		}
		if self.lose_start {
			anyhow::bail!("lost transport after original dispatch");
		}
		let mut original = intent.original.clone();
		if self.bad_ack {
			original.launch_nonce = "f".repeat(32);
		}
		Ok(original)
	}
}
impl ObserveTransport for Fake {
	fn read_original(&mut self, original: &OriginalIdentity) -> Result<OriginalRead> {
		self.reads += 1;
		if let Some(f) = &mut self.on_read {
			f();
		}
		if self.missing {
			return Ok(OriginalRead::Missing);
		}
		if self.running {
			return Ok(OriginalRead::Running(original.clone()));
		}
		Ok(OriginalRead::Terminal(
			self.evidence.clone().unwrap_or_else(|| terminal(original)),
		))
	}
}
fn started(journal: &mut Journal, fake: &mut Fake, cancel: &AtomicBool) -> OriginalIdentity {
	let result = journal
		.call_once(prepared(), fake, &limits(cancel))
		.unwrap();
	assert!(!result.automatic_business_retry());
	journal.lookup("original_key").unwrap().unwrap()
}
fn put(path: &Path, raw: &[u8]) {
	let mut f = OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(path)
		.unwrap();
	f.write_all(raw).unwrap();
	f.sync_all().unwrap();
}

#[test]
fn exact_generated_declaration_drives_argument_checks() {
	let p = prepared();
	assert!(p.validate().is_ok());
	let d: serde_json::Value = serde_json::from_str(CORE_DECLARATION).unwrap();
	assert_eq!(d["target"], "aarch64-linux-android");
	for (ty, arg) in [
		("u8", "255"),
		("u32", "4294967295"),
		("u64", "18446744073709551615"),
	] {
		let mut call = p.call.clone();
		call.arguments = vec![arg.into()];
		let mut install = p.installation.clone();
		install.parameter_types = vec![ty.into()];
		assert!(PreparedCall::prepare(call, p.device.clone(), install).is_ok());
	}
	for bad in ["01", "-1", "+1", " 1", "18446744073709551616"] {
		let mut c = p.call.clone();
		c.arguments = vec![bad.into()];
		assert!(PreparedCall::prepare(c, p.device.clone(), p.installation.clone()).is_err());
	}
	let mut c = p.call.clone();
	c.arguments = vec!["256".into()];
	let mut i = p.installation.clone();
	i.parameter_types = vec!["u8".into()];
	assert!(PreparedCall::prepare(c, p.device.clone(), i).is_err());
	let mut i = p.installation.clone();
	i.parameter_types = vec!["f64".into()];
	assert!(PreparedCall::prepare(p.call.clone(), p.device.clone(), i).is_err());
	let mut i = p.installation.clone();
	i.core_declaration_sha256 = "d".repeat(64);
	assert!(PreparedCall::prepare(p.call.clone(), p.device.clone(), i).is_err());
}

#[test]
fn request_schema_arity_deadline_and_key_are_closed() {
	let p = prepared();
	let mut v = serde_json::to_value(&p.call).unwrap();
	v["executable"] = serde_json::json!("/tmp/evil");
	assert!(serde_json::from_value::<ScalarCall>(v).is_err());
	for bad in ["../x", "", "x/y", "x\n"] {
		let mut c = p.call.clone();
		c.request_key = bad.into();
		assert!(PreparedCall::prepare(c, p.device.clone(), p.installation.clone()).is_err());
	}
	for timeout in [0, 20_001] {
		let mut c = p.call.clone();
		c.timeout_ms = timeout;
		assert!(PreparedCall::prepare(c, p.device.clone(), p.installation.clone()).is_err());
	}
	let mut c = p.call.clone();
	c.arguments.push("2".into());
	assert!(PreparedCall::prepare(c, p.device.clone(), p.installation.clone()).is_err());
}

#[test]
fn a_fresh_intent_dispatches_once_and_duplicate_never_replays() {
	let r = root();
	let mut j = Journal::open(r.path()).unwrap();
	let c = AtomicBool::new(false);
	let mut f = Fake::default();
	let original = started(&mut j, &mut f, &c);
	let before = fs::read(r.path().join("original_key.intent")).unwrap();
	assert!(matches!(
		j.call_once(prepared(), &mut f, &limits(&c)).unwrap(),
		Outcome::Unknown { .. }
	));
	assert_eq!(f.starts, 1);
	assert_eq!(f.reads, 0);
	assert_eq!(
		j.traffic(),
		Traffic {
			business_dispatch_attempts: 1,
			observation_read_attempts: 0
		}
	);
	assert_eq!(j.lookup("original_key").unwrap(), Some(original));
	assert_eq!(
		before,
		fs::read(r.path().join("original_key.intent")).unwrap()
	);
}

#[test]
fn lost_start_survives_restart_and_only_observes_the_original() {
	let r = root();
	let c = AtomicBool::new(false);
	let mut f = Fake {
		lose_start: true,
		..Fake::default()
	};
	let mut j = Journal::open(r.path()).unwrap();
	assert!(matches!(
		j.call_once(prepared(), &mut f, &limits(&c)).unwrap(),
		Outcome::Unknown { .. }
	));
	let original = j.lookup("original_key").unwrap().unwrap();
	drop(j);
	let mut reopened = Journal::open(r.path()).unwrap();
	assert!(matches!(
		reopened.call_once(prepared(), &mut f, &limits(&c)).unwrap(),
		Outcome::Unknown { .. }
	));
	let value = reopened
		.observe_original(&original, &device(), &mut f, &limits(&c))
		.unwrap();
	assert!(matches!(value, Outcome::Terminal { .. }));
	assert_eq!(f.starts, 1);
	assert_eq!(f.reads, 1);
	assert_eq!(
		reopened.traffic(),
		Traffic {
			business_dispatch_attempts: 0,
			observation_read_attempts: 1
		}
	);
}

#[test]
fn an_intent_without_dispatch_marker_is_never_replayed() {
	let r = root();
	let c = AtomicBool::new(false);
	let mut f = Fake::default();
	let mut j = Journal::open(r.path()).unwrap();
	let intent = LaunchIntent::new(prepared()).unwrap();
	j.publish_new("original_key.intent", &canonical(&intent).unwrap())
		.unwrap();
	assert!(matches!(
		j.call_once(prepared(), &mut f, &limits(&c)).unwrap(),
		Outcome::Unknown { .. }
	));
	assert_eq!(f.starts, 0);
	assert!(!r.path().join("original_key.dispatch").exists());
}

#[test]
fn changed_request_key_binding_is_rejected_before_dispatch() {
	let r = root();
	let c = AtomicBool::new(false);
	let mut f = Fake::default();
	let mut j = Journal::open(r.path()).unwrap();
	started(&mut j, &mut f, &c);
	let p = prepared();
	let mut call = p.call.clone();
	call.arguments[0] = "43".into();
	let other = PreparedCall::prepare(call, p.device, p.installation).unwrap();
	assert!(j.call_once(other, &mut f, &limits(&c)).is_err());
	assert_eq!(f.starts, 1);
}

#[test]
fn missing_or_deleted_original_rejects_before_read_or_start() {
	let r = root();
	let c = AtomicBool::new(false);
	let mut f = Fake::default();
	let mut j = Journal::open(r.path()).unwrap();
	let absent = LaunchIntent::new(prepared()).unwrap().original;
	assert!(j
		.observe_original(&absent, &device(), &mut f, &limits(&c))
		.is_err());
	let original = started(&mut j, &mut f, &c);
	fs::remove_file(r.path().join("original_key.intent")).unwrap();
	assert!(j
		.observe_original(&original, &device(), &mut f, &limits(&c))
		.is_err());
	assert_eq!(f.starts, 1);
	assert_eq!(f.reads, 0);
}

#[test]
fn all_original_identity_mismatches_fail_before_observation() {
	let r = root();
	let c = AtomicBool::new(false);
	let mut f = Fake::default();
	let mut j = Journal::open(r.path()).unwrap();
	let original = started(&mut j, &mut f, &c);
	for which in 0..7 {
		let mut wrong = original.clone();
		match which {
			0 => wrong.launch_nonce = "e".repeat(32),
			1 => wrong.job_id = "e".repeat(32),
			2 => wrong.request_sha256 = "e".repeat(64),
			3 => wrong.installation_sha256 = "e".repeat(64),
			4 => wrong.device.uid += 1,
			5 => wrong.device.boot_id = "22345678-1234-1234-1234-123456789abc".into(),
			_ => wrong.device.owner_sha256 = "e".repeat(64),
		}
		assert!(j
			.observe_original(&wrong, &device(), &mut f, &limits(&c))
			.is_err());
	}
	assert_eq!(f.reads, 0);
	assert_eq!(f.starts, 1);
}

#[test]
fn reboot_or_changed_device_owner_stays_unknown_without_transport() {
	let r = root();
	let c = AtomicBool::new(false);
	let mut f = Fake::default();
	let mut j = Journal::open(r.path()).unwrap();
	let original = started(&mut j, &mut f, &c);
	for which in 0..3 {
		let mut now = device();
		match which {
			0 => now.uid += 1,
			1 => now.boot_id = "22345678-1234-1234-1234-123456789abc".into(),
			_ => now.owner_sha256 = "e".repeat(64),
		}
		let value = j
			.observe_original(&original, &now, &mut f, &limits(&c))
			.unwrap();
		assert!(matches!(value, Outcome::Unknown { .. }));
		assert!(!value.automatic_business_retry());
	}
	assert_eq!(f.reads, 0);
	assert_eq!(f.starts, 1);
}

#[test]
fn incomplete_or_forged_terminal_never_becomes_durable_success() {
	for which in 0..10 {
		let r = root();
		let c = AtomicBool::new(false);
		let mut f = Fake::default();
		let mut j = Journal::open(r.path()).unwrap();
		let original = started(&mut j, &mut f, &c);
		let mut t = terminal(&original);
		match which {
			0 => t.leader_reaped = false,
			1 => t.original_group_empty = false,
			2 => t.stdout_eof = false,
			3 => t.stderr_eof = false,
			4 => t.device_logs_durable = false,
			5 => t.stdout_sha256 = "0".repeat(64),
			6 => t.original.launch_nonce = "f".repeat(32),
			7 => t.stdout = vec![0; MAX_STREAM + 1],
			8 => t.timed_out = true,
			_ => t.cancelled = true,
		}
		f.evidence = Some(t);
		assert!(j
			.observe_original(&original, &device(), &mut f, &limits(&c))
			.is_err());
		assert!(!r.path().join("original_key.terminal").exists());
		assert_eq!(f.starts, 1);
		assert_eq!(f.reads, 1);
	}
}
#[test]
fn actual_failed_terminal_is_retained_as_failed_and_cached_read_has_no_effect() {
	let r = root();
	let c = AtomicBool::new(false);
	let mut f = Fake::default();
	let mut j = Journal::open(r.path()).unwrap();
	let original = started(&mut j, &mut f, &c);
	let mut t = terminal(&original);
	t.returncode = 17;
	f.evidence = Some(t);
	let first = j
		.observe_original(&original, &device(), &mut f, &limits(&c))
		.unwrap();
	assert!(matches!(&first,Outcome::Terminal{evidence,..} if evidence.returncode==17));
	let second = j
		.observe_original(&original, &device(), &mut f, &limits(&c))
		.unwrap();
	assert_eq!(first, second);
	assert_eq!(f.reads, 1);
	assert_eq!(f.starts, 1);
}
#[test]
fn symlink_and_hardlink_intents_are_refused_without_transport() {
	for hard in [false, true] {
		let r = root();
		let c = AtomicBool::new(false);
		let mut f = Fake::default();
		let mut j = Journal::open(r.path()).unwrap();
		let original = started(&mut j, &mut f, &c);
		let p = r.path().join("original_key.intent");
		let saved = r.path().join("retained-original");
		fs::rename(&p, &saved).unwrap();
		if hard {
			fs::hard_link(&saved, &p).unwrap();
		} else {
			symlink(&saved, &p).unwrap();
		}
		assert!(j
			.observe_original(&original, &device(), &mut f, &limits(&c))
			.is_err());
		assert_eq!(f.reads, 0);
		assert_eq!(f.starts, 1);
	}
}
#[test]
fn wrong_root_mode_symlink_and_lock_file_are_refused() {
	let r = root();
	fs::set_permissions(r.path(), fs::Permissions::from_mode(0o755)).unwrap();
	assert!(Journal::open(r.path()).is_err());
	fs::set_permissions(r.path(), fs::Permissions::from_mode(0o700)).unwrap();
	let parent = root();
	symlink(r.path(), parent.path().join("alias")).unwrap();
	assert!(Journal::open(&parent.path().join("alias")).is_err());
	put(&r.path().join("external"), b"");
	symlink(r.path().join("external"), r.path().join(".owner.lock")).unwrap();
	assert!(Journal::open(r.path()).is_err());
}
#[test]
fn a_second_owner_is_refused_and_close_releases_only_its_lease() {
	let r = root();
	let j = Journal::open(r.path()).unwrap();
	assert!(Journal::open(r.path()).is_err());
	drop(j);
	assert!(Journal::open(r.path()).is_ok());
}
#[test]
fn same_bytes_new_inode_during_read_is_not_an_original_witness() {
	let r = root();
	let c = AtomicBool::new(false);
	let mut f = Fake::default();
	let mut j = Journal::open(r.path()).unwrap();
	let original = started(&mut j, &mut f, &c);
	let path = r.path().join("original_key.intent");
	let raw = fs::read(&path).unwrap();
	let before = fs::metadata(&path).unwrap().ino();
	f.on_read = Some(Box::new(move || {
		fs::rename(&path, path.with_extension("old")).unwrap();
		put(&path, &raw);
		assert_ne!(before, fs::metadata(&path).unwrap().ino());
	}));
	assert!(j
		.observe_original(&original, &device(), &mut f, &limits(&c))
		.is_err());
	assert!(!r.path().join("original_key.terminal").exists());
	assert_eq!(f.starts, 1);
}
#[test]
fn deadline_and_cancel_before_start_do_not_create_an_intent() {
	for cancel in [false, true] {
		let r = root();
		let c = AtomicBool::new(cancel);
		let mut f = Fake::default();
		let mut j = Journal::open(r.path()).unwrap();
		let l = Limits {
			deadline: if cancel {
				Instant::now() + Duration::from_secs(1)
			} else {
				Instant::now() - Duration::from_millis(1)
			},
			cancelled: &c,
		};
		assert!(j.call_once(prepared(), &mut f, &l).is_err());
		assert_eq!(f.starts, 0);
		assert!(!r.path().join("original_key.intent").exists());
	}
}
#[test]
fn a_late_synchronous_read_cannot_publish_a_terminal() {
	let r = root();
	let c = AtomicBool::new(false);
	let mut f = Fake::default();
	let mut j = Journal::open(r.path()).unwrap();
	let original = started(&mut j, &mut f, &c);
	let now = Instant::now();
	let _clock = ObservationClock::at(now);
	f.on_read = Some(Box::new(move || {
		ObservationClock::advance_to(now + Duration::from_millis(100));
	}));
	let l = Limits {
		deadline: now + Duration::from_millis(50),
		cancelled: &c,
	};
	assert_eq!(
		j.observe_original(&original, &device(), &mut f, &l)
			.unwrap_err()
			.to_string(),
		"original observation deadline exhausted"
	);
	assert_eq!(f.reads, 1);
	assert_eq!(f.starts, 1);
	assert!(!r.path().join("original_key.terminal").exists());
}
#[test]
fn a_late_start_is_unknown_and_never_replayed() {
	let r = root();
	let c = AtomicBool::new(false);
	let mut f = Fake::default();
	let mut j = Journal::open(r.path()).unwrap();
	let now = Instant::now();
	let _clock = ObservationClock::at(now);
	f.on_start = Some(Box::new(move || {
		ObservationClock::advance_to(now + Duration::from_millis(100));
	}));
	let l = Limits {
		deadline: now + Duration::from_millis(50),
		cancelled: &c,
	};
	assert!(matches!(
		j.call_once(prepared(), &mut f, &l).unwrap(),
		Outcome::Unknown { ref reason, .. }
			if reason == "original observation deadline exhausted"
	));
	assert!(matches!(
		j.call_once(prepared(), &mut f, &limits(&c)).unwrap(),
		Outcome::Unknown { .. }
	));
	assert_eq!(f.starts, 1);
}
#[test]
fn malformed_existing_intent_is_not_repaired_or_reexecuted() {
	for raw in [
		b"{}".as_slice(),
		b"{\"schema\":\"x\",\"extra\":1}\n".as_slice(),
	] {
		let r = root();
		let c = AtomicBool::new(false);
		let mut f = Fake::default();
		let mut j = Journal::open(r.path()).unwrap();
		put(&r.path().join("original_key.intent"), raw);
		assert!(j.call_once(prepared(), &mut f, &limits(&c)).is_err());
		assert_eq!(f.starts, 0);
		assert_eq!(raw, fs::read(r.path().join("original_key.intent")).unwrap());
	}
}
#[test]
fn malformed_existing_terminal_is_not_overwritten() {
	let r = root();
	let c = AtomicBool::new(false);
	let mut f = Fake::default();
	let mut j = Journal::open(r.path()).unwrap();
	let original = started(&mut j, &mut f, &c);
	put(&r.path().join("original_key.terminal"), b"partial");
	assert!(j
		.observe_original(&original, &device(), &mut f, &limits(&c))
		.is_err());
	assert_eq!(f.reads, 0);
	assert_eq!(
		fs::read(r.path().join("original_key.terminal")).unwrap(),
		b"partial"
	);
}
#[test]
fn lock_rebinding_and_root_rebinding_are_refused_before_read() {
	for root_swap in [false, true] {
		let r = root();
		let c = AtomicBool::new(false);
		let mut f = Fake::default();
		let path = r.path().to_path_buf();
		let mut j = Journal::open(&path).unwrap();
		let original = started(&mut j, &mut f, &c);
		if root_swap {
			let saved = path.with_extension("held-root");
			fs::rename(&path, &saved).unwrap();
			fs::create_dir(&path).unwrap();
			fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
			assert!(j
				.observe_original(&original, &device(), &mut f, &limits(&c))
				.is_err());
			fs::remove_dir(&path).unwrap();
			fs::rename(saved, &path).unwrap();
		} else {
			fs::rename(path.join(".owner.lock"), path.join(".owner.old")).unwrap();
			put(&path.join(".owner.lock"), b"");
			assert!(j
				.observe_original(&original, &device(), &mut f, &limits(&c))
				.is_err());
		}
		assert_eq!(f.reads, 0);
	}
}
#[test]
fn missing_and_running_device_records_do_not_dispatch_a_second_effect() {
	let r = root();
	let c = AtomicBool::new(false);
	let mut f = Fake::default();
	let mut j = Journal::open(r.path()).unwrap();
	let original = started(&mut j, &mut f, &c);
	f.missing = true;
	assert!(matches!(
		j.observe_original(&original, &device(), &mut f, &limits(&c))
			.unwrap(),
		Outcome::Unknown { .. }
	));
	f.missing = false;
	f.running = true;
	assert!(matches!(
		j.observe_original(&original, &device(), &mut f, &limits(&c))
			.unwrap(),
		Outcome::Running(_)
	));
	assert_eq!(f.starts, 1);
	assert_eq!(f.reads, 2);
}
#[test]
fn a_wrong_start_acknowledgement_retains_the_exact_original_for_observation() {
	let r = root();
	let c = AtomicBool::new(false);
	let mut f = Fake {
		bad_ack: true,
		..Fake::default()
	};
	let mut j = Journal::open(r.path()).unwrap();
	assert!(matches!(
		j.call_once(prepared(), &mut f, &limits(&c)).unwrap(),
		Outcome::Unknown { .. }
	));
	assert!(!r.path().join("original_key.running").exists());
	let original = j.lookup("original_key").unwrap().unwrap();
	assert_ne!(original.launch_nonce, "f".repeat(32));
	assert!(matches!(
		j.call_once(prepared(), &mut f, &limits(&c)).unwrap(),
		Outcome::Unknown { .. }
	));
	assert_eq!(f.starts, 1);
}

#[test]
fn named_pipe_intent_is_refused_without_waiting_or_transport() {
	let r = root();
	let c = AtomicBool::new(false);
	let mut f = Fake::default();
	let mut j = Journal::open(r.path()).unwrap();
	let original = started(&mut j, &mut f, &c);
	let path = r.path().join("original_key.intent");
	fs::remove_file(&path).unwrap();
	let name = CString::new(path.to_string_lossy().as_bytes()).unwrap();
	// SAFETY: the CString remains live; the new FIFO is inside this private test root.
	assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
	assert!(j
		.observe_original(&original, &device(), &mut f, &limits(&c))
		.is_err());
	assert_eq!(f.reads, 0);
	assert_eq!(f.starts, 1);
	assert!(!r.path().join("original_key.terminal").exists());
}

fn assert_orphan_record_refused_without_repair(suffix: &str) {
	let r = root();
	let c = AtomicBool::new(false);
	let mut first = Fake::default();
	let mut j = Journal::open(r.path()).unwrap();
	let original = started(&mut j, &mut first, &c);
	assert!(matches!(
		j.observe_original(&original, &device(), &mut first, &limits(&c))
			.unwrap(),
		Outcome::Terminal { .. }
	));
	let directory_identity = j.directory_identity;
	let lock_identity = j.lease_identity.clone();
	drop(j);
	for name in ["intent", "dispatch", "running", "terminal"] {
		if name != suffix {
			fs::remove_file(r.path().join(format!("original_key.{name}"))).unwrap();
		}
	}
	let retained = r.path().join(format!("original_key.{suffix}"));
	let bytes = fs::read(&retained).unwrap();
	let physical = Physical::of(&File::open(&retained).unwrap()).unwrap();
	let mut reopened = Journal::open(r.path()).unwrap();
	assert_eq!(reopened.directory_identity, directory_identity);
	assert_eq!(reopened.lease_identity, lock_identity);
	assert!(reopened.lookup("original_key").unwrap().is_none());
	let mut retry = Fake::default();
	let result = reopened.call_once(prepared(), &mut retry, &limits(&c));
	assert_eq!(
		retry.starts, 0,
		"orphan {suffix} dispatched a new business call"
	);
	assert_eq!(retry.reads, 0);
	assert_eq!(reopened.traffic(), Traffic::default());
	assert!(
		!r.path().join("original_key.intent").exists(),
		"orphan {suffix} created a new intent"
	);
	for name in ["dispatch", "running", "terminal"] {
		assert_eq!(
			r.path().join(format!("original_key.{name}")).exists(),
			name == suffix
		);
	}
	let error = result.unwrap_err();
	assert!(
		error.to_string().contains("orphan original record"),
		"{error:#}"
	);
	assert_eq!(fs::read(&retained).unwrap(), bytes);
	assert_eq!(
		Physical::of(&File::open(&retained).unwrap()).unwrap(),
		physical
	);
	assert_eq!(reopened.directory_identity, directory_identity);
	assert_eq!(reopened.lease_identity, lock_identity);
}

#[test]
fn orphan_dispatch_record_rejects_before_new_intent() {
	assert_orphan_record_refused_without_repair("dispatch");
}
#[test]
fn orphan_running_record_rejects_before_business_dispatch() {
	assert_orphan_record_refused_without_repair("running");
}
#[test]
fn orphan_terminal_record_rejects_before_business_dispatch() {
	assert_orphan_record_refused_without_repair("terminal");
}
