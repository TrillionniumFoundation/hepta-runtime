// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::io::Read as _;
use std::time::Duration;
use tempfile::TempDir;

const SCOPE: &str = "1111111111111111111111111111111111111111111111111111111111111111";
fn limits(cancelled: &AtomicBool) -> Limits<'_> {
	Limits {
		deadline: Instant::now() + Duration::from_secs(5),
		cancelled,
	}
}
fn prepared(key: &str) -> PreparedCall {
	PreparedCall::prepare(
		ScalarCall {
			request_key: key.to_owned(),
			installation_sha256: "b".repeat(64),
			arguments: vec!["7".to_owned()],
			timeout_ms: 100,
		},
		DeviceIdentity {
			binding_sha256: "c".repeat(64),
			owner_sha256: "d".repeat(64),
			boot_id: "00000000-0000-0000-0000-000000000001".to_owned(),
			uid: 2000,
		},
		InstallationIdentity {
			installation_sha256: "b".repeat(64),
			core_declaration_sha256: digest(CORE_DECLARATION.as_bytes()),
			parameter_types: vec!["u64".to_owned()],
		},
	)
	.expect("Core preparation")
}
#[derive(Default)]
struct Start(usize);
impl StartTransport for Start {
	fn start_original(&mut self, intent: &LaunchIntent) -> Result<OriginalIdentity> {
		self.0 += 1;
		Ok(intent.original.clone())
	}
}
struct Read;
impl ObserveTransport for Read {
	fn read_original(&mut self, original: &OriginalIdentity) -> Result<OriginalRead> {
		let stdout = b"1602885\n".to_vec();
		Ok(OriginalRead::Terminal(TerminalEvidence {
			original: original.clone(),
			returncode: 0,
			timed_out: false,
			cancelled: false,
			leader_reaped: true,
			original_group_empty: true,
			stdout_eof: true,
			stderr_eof: true,
			device_logs_durable: true,
			stdout_sha256: digest(&stdout),
			stderr_sha256: digest(&[]),
			stdout,
			stderr: Vec::new(),
		}))
	}
}
struct Fixture {
	temp: TempDir,
	plan: controller::FilePin,
	original: OriginalIdentity,
	next: PreparedCall,
}
impl Fixture {
	fn new() -> Self {
		let temp = tempfile::tempdir().expect("private fixture");
		let root = temp.path().join("journal");
		std::fs::create_dir(&root).expect("root");
		std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("mode");
		let plan = controller::FilePin {
			path: "/operator/pinned-plan".into(),
			bytes: 100,
			sha256: "a".repeat(64),
		};
		let cancelled = AtomicBool::new(false);
		let mut journal = Journal::open(&root).expect("journal");
		let mut ns = RuntimeNamespace::open(&journal, &plan, RuntimeMode::Fresh).expect("fresh");
		let call = prepared("original");
		ns.reserve(&journal, SCOPE, &call)
			.expect("first reservation");
		let Outcome::Running(original) = journal
			.call_once(call, &mut Start::default(), &limits(&cancelled))
			.expect("first call")
		else {
			panic!("running");
		};
		assert!(matches!(
			journal
				.observe_original(&original, &original.device, &mut Read, &limits(&cancelled))
				.expect("terminal"),
			Outcome::Terminal { .. }
		));
		drop(ns);
		drop(journal);
		Self {
			temp,
			plan,
			original,
			next: prepared("next"),
		}
	}
	fn root(&self) -> PathBuf {
		self.temp.path().join("journal")
	}
	fn journal(&self) -> Journal {
		Journal::open(&self.root()).expect("original journal")
	}
	fn body(&self, journal: &Journal) -> Permit {
		let ns = RuntimeNamespace::open(journal, &self.plan, RuntimeMode::ObserveOnly)
			.expect("old observe");
		let records = names(journal)
			.expect("inventory")
			.into_iter()
			.map(|name| {
				let held = Held::capture(journal, &name).expect("actual record");
				(
					name,
					Member {
						bytes: held.raw.len() as u64,
						sha256: digest(&held.raw),
						physical_sha256: digest(&canonical(&held.physical).expect("physical")),
					},
				)
			})
			.collect();
		Permit {
			schema: "hepta.runtime.android-scalar-resume-one-call.v1".to_owned(),
			operator_plan_sha256: self.plan.sha256.clone(),
			namespace: ns.session.namespace,
			scope_sha256: SCOPE.to_owned(),
			journal_identity_sha256: digest(
				&canonical(&journal.directory_identity).expect("root identity"),
			),
			records,
			next: self.next.clone(),
		}
	}
	fn write(&self, body: &Permit) -> (controller::FilePin, String) {
		let path = self.temp.path().join("permit");
		let raw = canonical(body).expect("permit");
		let mut file = OpenOptions::new()
			.read(true)
			.write(true)
			.create_new(true)
			.mode(0o600)
			.open(&path)
			.expect("private permit");
		file.write_all(&raw).expect("write permit");
		file.sync_all().expect("sync permit");
		let identity =
			digest(&canonical(&Physical::of(&file).expect("physical")).expect("identity"));
		(
			controller::FilePin {
				path,
				bytes: raw.len() as u64,
				sha256: digest(&raw),
			},
			identity,
		)
	}
	fn permit(&self, journal: &Journal) -> (controller::FilePin, String) {
		self.write(&self.body(journal))
	}
	fn change<T: Serialize>(&self, name: &str, value: &T) {
		let p = self.root().join(name);
		std::fs::write(&p, canonical(value).expect("canonical")).expect("change fixture record");
	}
}
fn open(
	f: &Fixture,
	journal: &Journal,
	pin: &(controller::FilePin, String),
) -> Result<RuntimeNamespace> {
	let cancelled = AtomicBool::new(false);
	RuntimeNamespace::open_resume(journal, &f.plan, &pin.0, &pin.1, &limits(&cancelled))
}
#[test]
fn same_original_namespace_allows_only_one_exact_new_business_call() {
	let f = Fixture::new();
	let mut journal = f.journal();
	let pin = f.permit(&journal);
	let original_session = journal.read_member(SESSION).unwrap();
	let original_owner = journal.read_member(OWNER).unwrap();
	let mut ns = open(&f, &journal, &pin).expect("explicit continuation");
	let cancelled = AtomicBool::new(false);
	let mut start = Start::default();
	ns.reserve_selected(&journal, SCOPE, &f.next, &limits(&cancelled))
		.expect("consume before reserve");
	assert_eq!(
		std::fs::metadata(&pin.0.path).unwrap().mode() & 0o7777,
		0o400
	);
	let Outcome::Running(next) = journal
		.call_once(f.next.clone(), &mut start, &limits(&cancelled))
		.unwrap()
	else {
		panic!("running");
	};
	assert_eq!(start.0, 1);
	assert!(matches!(
		journal
			.observe_original(&next, &next.device, &mut Read, &limits(&cancelled))
			.unwrap(),
		Outcome::Terminal { .. }
	));
	ns.observe(&journal, SCOPE, &next)
		.expect("same namespace observation");
	assert!(ns
		.reserve_selected(&journal, SCOPE, &f.next, &limits(&cancelled))
		.is_err());
	assert!(ns
		.reserve_selected(&journal, SCOPE, &prepared("third"), &limits(&cancelled))
		.is_err());
	assert!(matches!(
		journal
			.call_once(f.next.clone(), &mut start, &limits(&cancelled))
			.unwrap(),
		Outcome::Unknown { .. }
	));
	assert_eq!(start.0, 1);
	assert_eq!(journal.read_member(SESSION).unwrap(), original_session);
	assert_eq!(journal.read_member(OWNER).unwrap(), original_owner);
	ns.recheck(&journal).unwrap();
	drop(ns);
	drop(journal);
	let mut journal = f.journal();
	let mut observer = RuntimeNamespace::open(&journal, &f.plan, RuntimeMode::ObserveOnly).unwrap();
	observer.observe(&journal, SCOPE, &next).unwrap();
	assert!(matches!(
		journal
			.observe_original(&next, &next.device, &mut Read, &limits(&cancelled))
			.unwrap(),
		Outcome::Terminal { .. }
	));
	assert_eq!(journal.traffic().business_dispatch_attempts, 0);
	assert_eq!(journal.traffic().observation_read_attempts, 0);
	assert!(open(&f, &journal, &pin).is_err());
}
#[test]
fn prepared_call_or_scope_drift_refuses_before_permit_consumption() {
	for field in ["key", "args", "timeout", "device", "installation", "scope"] {
		let f = Fixture::new();
		let journal = f.journal();
		let pin = f.permit(&journal);
		let mut ns = open(&f, &journal, &pin).unwrap();
		let mut call = f.next.call.clone();
		let mut dev = f.next.device.clone();
		let mut inst = f.next.installation.clone();
		match field {
			"key" => call.request_key = "other".into(),
			"args" => call.arguments = vec!["8".into()],
			"timeout" => call.timeout_ms = 101,
			"device" => dev.binding_sha256 = "e".repeat(64),
			"installation" => {
				inst.installation_sha256 = "f".repeat(64);
				call.installation_sha256 = inst.installation_sha256.clone();
			}
			_ => {}
		}
		let changed = PreparedCall::prepare(call, dev, inst).unwrap();
		let cancelled = AtomicBool::new(false);
		let wrong_scope = "2".repeat(64);
		assert!(
			ns.reserve_selected(
				&journal,
				if field == "scope" {
					wrong_scope.as_str()
				} else {
					SCOPE
				},
				&changed,
				&limits(&cancelled)
			)
			.is_err(),
			"{field}"
		);
		assert_eq!(
			std::fs::metadata(&pin.0.path).unwrap().mode() & 0o7777,
			0o600
		);
		assert!(!f.root().join("next.runtime").exists());
		assert_eq!(journal.traffic().business_dispatch_attempts, 0);
	}
}
#[test]
fn complete_pinned_history_detects_each_missing_record_and_total_original_loss() {
	for suffix in RECORD_SUFFIXES.into_iter().chain(["all"]) {
		let f = Fixture::new();
		let journal = f.journal();
		let pin = f.permit(&journal);
		for selected in RECORD_SUFFIXES {
			if suffix == "all" || suffix == selected {
				std::fs::remove_file(f.root().join(format!("original.{selected}"))).unwrap();
			}
		}
		assert!(open(&f, &journal, &pin).is_err(), "{suffix}");
		assert_eq!(journal.traffic().business_dispatch_attempts, 0);
		assert!(!f.root().join("next.runtime").exists());
	}
}
#[test]
fn self_consistent_incomplete_or_orphan_history_is_still_rejected() {
	for suffix in RECORD_SUFFIXES {
		let f = Fixture::new();
		let journal = f.journal();
		std::fs::remove_file(f.root().join(format!("original.{suffix}"))).unwrap();
		let pin = f.permit(&journal);
		assert!(open(&f, &journal, &pin).is_err(), "{suffix}");
		assert_eq!(journal.traffic().business_dispatch_attempts, 0);
	}
}
#[test]
fn unknown_member_is_not_a_continuation_record_even_with_self_consistent_pin() {
	let f = Fixture::new();
	let journal = f.journal();
	journal.publish_new("unrelated", b"evidence").unwrap();
	let pin = f.permit(&journal);
	assert!(open(&f, &journal, &pin).is_err());
	assert_eq!(
		journal.read_member("unrelated").unwrap().unwrap(),
		b"evidence"
	);
}
#[test]
fn unsuccessful_or_incompletely_collected_originals_cannot_authorize_new_work() {
	for field in [
		"leader",
		"group",
		"stdout",
		"stderr",
		"durable",
		"failed",
		"timeout",
		"cancelled",
	] {
		let f = Fixture::new();
		let journal = f.journal();
		let mut terminal: TerminalEvidence =
			decode(&journal.read_member("original.terminal").unwrap().unwrap()).unwrap();
		match field {
			"leader" => terminal.leader_reaped = false,
			"group" => terminal.original_group_empty = false,
			"stdout" => terminal.stdout_eof = false,
			"stderr" => terminal.stderr_eof = false,
			"durable" => terminal.device_logs_durable = false,
			"timeout" => {
				terminal.returncode = 124;
				terminal.timed_out = true;
			}
			"cancelled" => {
				terminal.returncode = 125;
				terminal.cancelled = true;
			}
			_ => terminal.returncode = 1,
		}
		f.change("original.terminal", &terminal);
		let pin = f.permit(&journal);
		assert!(open(&f, &journal, &pin).is_err(), "{field}");
		assert_eq!(journal.traffic().business_dispatch_attempts, 0);
	}
}
#[test]
fn self_consistent_wrong_original_nonce_is_rejected() {
	for suffix in ["dispatch", "running", "terminal"] {
		let f = Fixture::new();
		let journal = f.journal();
		let mut wrong = f.original.clone();
		wrong.launch_nonce = "f".repeat(32);
		if suffix == "terminal" {
			let mut v: TerminalEvidence =
				decode(&journal.read_member("original.terminal").unwrap().unwrap()).unwrap();
			v.original = wrong;
			f.change("original.terminal", &v);
		} else {
			f.change(&format!("original.{suffix}"), &wrong);
		}
		let pin = f.permit(&journal);
		assert!(open(&f, &journal, &pin).is_err(), "{suffix}");
	}
}
#[test]
fn self_consistent_reservation_rebinding_is_rejected() {
	for field in ["namespace", "scope", "request", "key"] {
		let f = Fixture::new();
		let journal = f.journal();
		let mut v: Reservation =
			decode(&journal.read_member("original.runtime").unwrap().unwrap()).unwrap();
		match field {
			"namespace" => v.namespace = "f".repeat(32),
			"scope" => v.scope_sha256 = "e".repeat(64),
			"key" => v.request_key = "other".into(),
			_ => v.request_sha256 = "a".repeat(64),
		}
		f.change("original.runtime", &v);
		let pin = f.permit(&journal);
		assert!(open(&f, &journal, &pin).is_err(), "{field}");
	}
}
#[test]
fn different_installation_or_device_in_operator_next_call_does_not_change_existing_scope() {
	for field in ["installation", "device"] {
		let f = Fixture::new();
		let journal = f.journal();
		let mut body = f.body(&journal);
		let mut c = f.next.call.clone();
		let mut d = f.next.device.clone();
		let mut i = f.next.installation.clone();
		if field == "device" {
			d.binding_sha256 = "e".repeat(64);
		} else {
			i.installation_sha256 = "f".repeat(64);
			c.installation_sha256 = i.installation_sha256.clone();
		}
		body.next = PreparedCall::prepare(c, d, i).unwrap();
		let pin = f.write(&body);
		assert!(open(&f, &journal, &pin).is_err(), "{field}");
	}
}
#[test]
fn operator_plan_namespace_owner_and_root_must_all_match() {
	for field in ["plan", "namespace", "scope", "root", "oldkey"] {
		let f = Fixture::new();
		let journal = f.journal();
		let mut body = f.body(&journal);
		match field {
			"plan" => body.operator_plan_sha256 = "e".repeat(64),
			"namespace" => body.namespace = "f".repeat(32),
			"scope" => body.scope_sha256 = "2".repeat(64),
			"oldkey" => body.next = prepared("original"),
			_ => body.journal_identity_sha256 = "a".repeat(64),
		}
		let pin = f.write(&body);
		assert!(open(&f, &journal, &pin).is_err(), "{field}");
	}
}

#[test]
fn unchanged_bytes_with_replaced_original_inode_are_rejected_before_consumption() {
	let f = Fixture::new();
	let journal = f.journal();
	let pin = f.permit(&journal);
	let mut ns = open(&f, &journal, &pin).unwrap();
	let path = f.root().join("original.terminal");
	let raw = std::fs::read(&path).unwrap();
	std::fs::remove_file(&path).unwrap();
	let mut file = OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(&path)
		.unwrap();
	file.write_all(&raw).unwrap();
	file.sync_all().unwrap();
	let cancelled = AtomicBool::new(false);
	assert!(ns
		.reserve_selected(&journal, SCOPE, &f.next, &limits(&cancelled))
		.is_err());
	assert_eq!(
		std::fs::metadata(&pin.0.path).unwrap().mode() & 0o7777,
		0o600
	);
	assert!(!f.root().join("next.runtime").exists());
}
#[test]
fn changing_or_recreating_consumed_permit_cannot_restore_its_pinned_identity() {
	for repair in ["chmod", "replace"] {
		let f = Fixture::new();
		let journal = f.journal();
		let pin = f.permit(&journal);
		let mut ns = open(&f, &journal, &pin).unwrap();
		let cancelled = AtomicBool::new(false);
		ns.reserve_selected(&journal, SCOPE, &f.next, &limits(&cancelled))
			.unwrap();
		drop(ns);
		std::fs::remove_file(f.root().join("next.runtime")).unwrap();
		if repair == "chmod" {
			std::fs::set_permissions(&pin.0.path, std::fs::Permissions::from_mode(0o600)).unwrap();
		} else {
			let raw = std::fs::read(&pin.0.path).unwrap();
			std::fs::remove_file(&pin.0.path).unwrap();
			let mut file = OpenOptions::new()
				.write(true)
				.create_new(true)
				.mode(0o600)
				.open(&pin.0.path)
				.unwrap();
			file.write_all(&raw).unwrap();
			file.sync_all().unwrap();
		}
		assert!(open(&f, &journal, &pin).is_err(), "{repair}");
		assert!(!f.root().join("next.intent").exists());
		assert_eq!(journal.traffic().business_dispatch_attempts, 0);
	}
}
#[test]
fn removal_of_every_new_record_does_not_reset_independent_consumption_anchor() {
	let f = Fixture::new();
	let mut journal = f.journal();
	let pin = f.permit(&journal);
	let mut ns = open(&f, &journal, &pin).unwrap();
	let cancelled = AtomicBool::new(false);
	let mut start = Start::default();
	ns.reserve_selected(&journal, SCOPE, &f.next, &limits(&cancelled))
		.unwrap();
	let Outcome::Running(next) = journal
		.call_once(f.next.clone(), &mut start, &limits(&cancelled))
		.unwrap()
	else {
		panic!("running");
	};
	journal
		.observe_original(&next, &next.device, &mut Read, &limits(&cancelled))
		.unwrap();
	drop(ns);
	for suffix in RECORD_SUFFIXES {
		std::fs::remove_file(f.root().join(format!("next.{suffix}"))).unwrap();
	}
	assert!(open(&f, &journal, &pin).is_err());
	assert_eq!(
		std::fs::metadata(&pin.0.path).unwrap().mode() & 0o7777,
		0o400
	);
	assert_eq!(start.0, 1);
}
#[test]
fn permit_path_type_links_mode_and_unknown_fields_are_closed() {
	for kind in ["missing", "symlink", "hardlink", "mode", "fields", "inside"] {
		let f = Fixture::new();
		let journal = f.journal();
		let mut pin = f.permit(&journal);
		match kind {
			"missing" => std::fs::remove_file(&pin.0.path).unwrap(),
			"symlink" => {
				let actual = f.temp.path().join("actual");
				std::fs::rename(&pin.0.path, &actual).unwrap();
				std::os::unix::fs::symlink(actual, &pin.0.path).unwrap();
			}
			"hardlink" => std::fs::hard_link(&pin.0.path, f.temp.path().join("alias")).unwrap(),
			"mode" => std::fs::set_permissions(&pin.0.path, std::fs::Permissions::from_mode(0o644))
				.unwrap(),
			"inside" => {
				let inside = f.root().join("permit");
				std::fs::rename(&pin.0.path, &inside).unwrap();
				pin.0.path = inside;
			}
			_ => {
				let mut value: serde_json::Value =
					serde_json::from_slice(&std::fs::read(&pin.0.path).unwrap()).unwrap();
				value["unapproved"] = serde_json::json!(true);
				let raw = canonical(&value).unwrap();
				std::fs::write(&pin.0.path, &raw).unwrap();
				let file = File::open(&pin.0.path).unwrap();
				file.sync_all().unwrap();
				pin.0.bytes = raw.len() as u64;
				pin.0.sha256 = digest(&raw);
				pin.1 = digest(&canonical(&Physical::of(&file).unwrap()).unwrap());
			}
		}
		assert!(open(&f, &journal, &pin).is_err(), "{kind}");
		assert!(!f.root().join("next.runtime").exists());
	}
}
#[test]
fn actual_permit_and_journal_locks_refuse_concurrent_owners() {
	let f = Fixture::new();
	let journal = f.journal();
	let pin = f.permit(&journal);
	assert!(Journal::open(&f.root()).is_err());
	let ns = open(&f, &journal, &pin).unwrap();
	assert!(open(&f, &journal, &pin).is_err());
	let held = OpenOptions::new()
		.read(true)
		.write(true)
		.open(&pin.0.path)
		.unwrap();
	assert!(held.try_lock().is_err());
	drop(ns);
	held.try_lock().expect("original permit owner collected");
}
#[test]
fn new_reservation_collision_after_consumption_never_restores_the_permit() {
	let f = Fixture::new();
	let journal = f.journal();
	let pin = f.permit(&journal);
	let mut ns = open(&f, &journal, &pin).unwrap();
	let cancelled = AtomicBool::new(false);
	ns.resume
		.as_mut()
		.unwrap()
		.authorize(&journal, SCOPE, &f.next, &limits(&cancelled))
		.unwrap();
	journal
		.publish_new("next.runtime", b"foreign reservation")
		.unwrap();
	assert!(ns.publish_reservation(&journal, SCOPE, &f.next).is_err());
	assert_eq!(
		std::fs::metadata(&pin.0.path).unwrap().mode() & 0o7777,
		0o400
	);
	assert_eq!(
		journal.read_member("next.runtime").unwrap().unwrap(),
		b"foreign reservation"
	);
	assert!(!f.root().join("next.intent").exists());
	assert!(ns
		.resume
		.as_mut()
		.unwrap()
		.authorize(&journal, SCOPE, &f.next, &limits(&cancelled))
		.is_err());
	assert_eq!(journal.traffic().business_dispatch_attempts, 0);
}
#[test]
fn original_deadline_and_cancellation_refuse_without_spending_authorization() {
	for kind in ["load-expired", "call-expired", "call-cancelled"] {
		let f = Fixture::new();
		let journal = f.journal();
		let pin = f.permit(&journal);
		let cancelled = AtomicBool::new(false);
		if kind == "load-expired" {
			assert!(RuntimeNamespace::open_resume(
				&journal,
				&f.plan,
				&pin.0,
				&pin.1,
				&Limits {
					deadline: Instant::now(),
					cancelled: &cancelled
				}
			)
			.is_err());
		} else {
			let mut ns = open(&f, &journal, &pin).unwrap();
			if kind == "call-cancelled" {
				cancelled.store(true, Ordering::Release);
			}
			let deadline = if kind == "call-expired" {
				Instant::now()
			} else {
				Instant::now() + Duration::from_secs(1)
			};
			assert!(ns
				.reserve_selected(
					&journal,
					SCOPE,
					&f.next,
					&Limits {
						deadline,
						cancelled: &cancelled
					}
				)
				.is_err());
		}
		assert_eq!(
			std::fs::metadata(&pin.0.path).unwrap().mode() & 0o7777,
			0o600
		);
		assert!(!f.root().join("next.runtime").exists());
	}
}
#[test]
fn replaced_root_or_original_owner_never_authorizes_new_business() {
	for kind in ["root", "owner", "lock"] {
		let f = Fixture::new();
		let journal = f.journal();
		let pin = f.permit(&journal);
		let mut ns = open(&f, &journal, &pin).unwrap();
		match kind {
			"root" => {
				std::fs::rename(f.root(), f.temp.path().join("old-root")).unwrap();
				std::fs::create_dir(f.root()).unwrap();
			}
			name => {
				let path = f.root().join(if name == "owner" {
					OWNER
				} else {
					".owner.lock"
				});
				let raw = std::fs::read(&path).unwrap();
				std::fs::remove_file(&path).unwrap();
				let mut file = OpenOptions::new()
					.write(true)
					.create_new(true)
					.mode(0o600)
					.open(path)
					.unwrap();
				file.write_all(&raw).unwrap();
				file.sync_all().unwrap();
			}
		}
		let cancelled = AtomicBool::new(false);
		assert!(
			ns.reserve_selected(&journal, SCOPE, &f.next, &limits(&cancelled))
				.is_err(),
			"{kind}"
		);
		assert_eq!(
			std::fs::metadata(&pin.0.path).unwrap().mode() & 0o7777,
			0o600
		);
		assert_eq!(journal.traffic().business_dispatch_attempts, 0);
	}
}
#[derive(Serialize, Deserialize)]
struct ChildInput {
	root: PathBuf,
	plan: controller::FilePin,
	permit: controller::FilePin,
	physical_sha256: String,
	next: PreparedCall,
	action: String,
}
#[test]
fn child_consumption_boundary_entry() {
	let Ok(path) = std::env::var("HIA_ANDROID_RESUME_CHILD_INPUT") else {
		return;
	};
	let cfg: ChildInput = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
	let journal = Journal::open(&cfg.root).unwrap();
	let cancelled = AtomicBool::new(false);
	let mut ns = RuntimeNamespace::open_resume(
		&journal,
		&cfg.plan,
		&cfg.permit,
		&cfg.physical_sha256,
		&limits(&cancelled),
	)
	.unwrap();
	if cfg.action == "exit-after-consume" {
		ns.resume
			.as_mut()
			.unwrap()
			.authorize(&journal, SCOPE, &cfg.next, &limits(&cancelled))
			.unwrap();
		assert!(!cfg.root.join("next.runtime").exists());
		// SAFETY: this dedicated child owns only test files and exits without unwinding.
		unsafe { libc::_exit(0) }
	}
	assert_eq!(cfg.action, "write-failure-after-consume");
	// SAFETY: only this dedicated child changes its own limit and signal disposition.
	unsafe {
		assert_ne!(libc::signal(libc::SIGXFSZ, libc::SIG_IGN), libc::SIG_ERR);
		let limit = libc::rlimit {
			rlim_cur: 0,
			rlim_max: 0,
		};
		assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
	}
	let error = ns
		.reserve_selected(&journal, SCOPE, &cfg.next, &limits(&cancelled))
		.unwrap_err();
	assert!(
		error
			.chain()
			.filter_map(|e| e.downcast_ref::<std::io::Error>())
			.any(|e| e.raw_os_error() == Some(libc::EFBIG)),
		"actual file-size refusal: {error:#}"
	);
	assert_eq!(
		std::fs::metadata(&cfg.permit.path).unwrap().mode() & 0o7777,
		0o400
	);
	assert!(!cfg.root.join("next.intent").exists());
	assert_eq!(journal.traffic().business_dispatch_attempts, 0);
	// SAFETY: deliberately model process loss immediately after the durable failure boundary.
	unsafe { libc::_exit(0) }
}
#[test]
fn real_child_exit_and_write_failure_keep_spent_permit_without_dispatch() {
	for action in ["exit-after-consume", "write-failure-after-consume"] {
		let f = Fixture::new();
		let journal = f.journal();
		let pin = f.permit(&journal);
		let input = ChildInput {
			root: f.root(),
			plan: f.plan.clone(),
			permit: pin.0.clone(),
			physical_sha256: pin.1.clone(),
			next: f.next.clone(),
			action: action.to_owned(),
		};
		let path = f.temp.path().join("child-input.json");
		std::fs::write(&path, canonical(&input).unwrap()).unwrap();
		drop(journal);
		let mut child = std::process::Command::new(std::env::current_exe().unwrap())
			.args(["child_consumption_boundary_entry", "--test-threads=1"])
			.env("HIA_ANDROID_RESUME_CHILD_INPUT", &path)
			.stdin(std::process::Stdio::null())
			.stdout(std::process::Stdio::null())
			.stderr(std::process::Stdio::piped())
			.spawn()
			.unwrap();
		let deadline = Instant::now() + Duration::from_secs(3);
		let status = loop {
			if let Some(status) = child.try_wait().unwrap() {
				break status;
			}
			if Instant::now() >= deadline {
				let _ = child.kill();
				let _ = child.wait();
				panic!("owned boundary child exceeded original bound");
			}
			std::thread::sleep(Duration::from_millis(1));
		};
		let mut error = String::new();
		if let Some(mut stream) = child.stderr.take() {
			stream.read_to_string(&mut error).unwrap();
		}
		assert!(status.success(), "{action}: {error}");
		let journal = f.journal();
		assert!(open(&f, &journal, &pin).is_err(), "{action}");
		assert_eq!(
			std::fs::metadata(&pin.0.path).unwrap().mode() & 0o7777,
			0o400
		);
		assert!(!f.root().join("next.intent").exists());
		assert!(!f.root().join("next.dispatch").exists());
		if action == "exit-after-consume" {
			assert!(!f.root().join("next.runtime").exists());
		} else {
			assert_eq!(
				std::fs::metadata(f.root().join("next.runtime"))
					.unwrap()
					.len(),
				0
			);
		}
		assert_eq!(journal.traffic().business_dispatch_attempts, 0);
	}
}
