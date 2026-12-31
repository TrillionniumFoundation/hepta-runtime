// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::os::unix::fs::PermissionsExt;
use tempfile::TempDir;
struct Fixture {
	directory: TempDir,
	pin: controller::FilePin,
}
impl Fixture {
	fn new() -> Self {
		let directory = tempfile::tempdir().expect("private namespace");
		std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
			.expect("mode");
		Self {
			directory,
			pin: controller::FilePin {
				path: PathBuf::from("/operator/pinned-plan"),
				bytes: 200,
				sha256: "a".repeat(64),
			},
		}
	}
	fn journal(&self) -> Journal {
		Journal::open(self.directory.path()).expect("journal")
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
			boot_id: "00000000-0000-0000-0000-000000000001".to_owned(),
			uid: 2000,
			owner_sha256: "d".repeat(64),
		},
		InstallationIdentity {
			installation_sha256: "b".repeat(64),
			core_declaration_sha256: digest(CORE_DECLARATION.as_bytes()),
			parameter_types: vec!["u64".to_owned()],
		},
	)
	.expect("original Core preparation")
}
#[derive(Default)]
struct Start {
	calls: usize,
}
impl StartTransport for Start {
	fn start_original(&mut self, intent: &LaunchIntent) -> Result<OriginalIdentity> {
		self.calls += 1;
		Ok(intent.original.clone())
	}
}
fn dispatch(journal: &mut Journal, call: PreparedCall, start: &mut Start) -> OriginalIdentity {
	let cancelled = AtomicBool::new(false);
	let limits = Limits {
		deadline: Instant::now() + std::time::Duration::from_secs(1),
		cancelled: &cancelled,
	};
	let result = journal.call_once(call, start, &limits).expect("dispatch");
	let Outcome::Running(original) = result else {
		panic!("actual original running");
	};
	original
}
#[test]
fn runtime_reservation_prevents_dispatch_after_all_original_records_are_deleted() {
	let f = Fixture::new();
	let mut journal = f.journal();
	let owner = "1".repeat(64);
	let mut ns = RuntimeNamespace::open(&journal, &f.pin, RuntimeMode::Fresh).expect("fresh");
	let call = prepared("lost");
	ns.reserve(&journal, &owner, &call).expect("reserve");
	let mut start = Start::default();
	let original = dispatch(&mut journal, call.clone(), &mut start);
	for suffix in ["intent", "dispatch", "running"] {
		std::fs::remove_file(f.directory.path().join(format!("lost.{suffix}")))
			.expect("remove original");
	}
	assert!(ns.reserve(&journal, &owner, &call).is_err());
	assert!(ns.observe(&journal, &owner, &original).is_err());
	assert_eq!(start.calls, 1);
	assert!(f.directory.path().join("lost.runtime").is_file());
}
#[test]
fn fresh_restart_refuses_and_recovery_can_only_observe_the_bound_original() {
	let f = Fixture::new();
	let owner = "1".repeat(64);
	let mut start = Start::default();
	let original = {
		let mut journal = f.journal();
		let mut ns = RuntimeNamespace::open(&journal, &f.pin, RuntimeMode::Fresh).expect("fresh");
		let call = prepared("original");
		ns.reserve(&journal, &owner, &call).expect("reserve");
		dispatch(&mut journal, call, &mut start)
	};
	let journal = f.journal();
	assert!(RuntimeNamespace::open(&journal, &f.pin, RuntimeMode::Fresh).is_err());
	let mut recovery =
		RuntimeNamespace::open(&journal, &f.pin, RuntimeMode::ObserveOnly).expect("recovery");
	recovery
		.observe(&journal, &owner, &original)
		.expect("bound original");
	assert!(recovery
		.reserve(&journal, &owner, &prepared("another"))
		.is_err());
	assert_eq!(start.calls, 1);
}
#[test]
fn wrong_scope_and_rebound_original_are_rejected_before_a_new_dispatch() {
	let f = Fixture::new();
	let mut journal = f.journal();
	let owner = "1".repeat(64);
	let mut ns = RuntimeNamespace::open(&journal, &f.pin, RuntimeMode::Fresh).expect("fresh");
	let call = prepared("original");
	ns.reserve(&journal, &owner, &call).expect("reserve");
	let mut start = Start::default();
	let mut original = dispatch(&mut journal, call, &mut start);
	assert!(ns
		.reserve(&journal, &"2".repeat(64), &prepared("other"))
		.is_err());
	assert!(ns.observe(&journal, &"2".repeat(64), &original).is_err());
	original.launch_nonce = "e".repeat(32);
	assert!(ns.observe(&journal, &owner, &original).is_err());
	assert_eq!(start.calls, 1);
	assert!(!f.directory.path().join("other.runtime").exists());
}
#[test]
fn same_bytes_owner_inode_replacement_is_not_adopted() {
	let f = Fixture::new();
	let journal = f.journal();
	let mut ns = RuntimeNamespace::open(&journal, &f.pin, RuntimeMode::Fresh).expect("fresh");
	let owner = "1".repeat(64);
	ns.reserve(&journal, &owner, &prepared("first"))
		.expect("reserve");
	let p = f.directory.path().join(OWNER);
	let raw = std::fs::read(&p).expect("raw");
	std::fs::rename(&p, f.directory.path().join("retained-owner")).expect("retain old");
	journal
		.publish_new(OWNER, &raw)
		.expect("same bytes new inode");
	assert!(ns.reserve(&journal, &owner, &prepared("second")).is_err());
	assert!(!f.directory.path().join("second.runtime").exists());
}
#[test]
fn fresh_namespace_refuses_unrelated_evidence_without_mutating_it() {
	let f = Fixture::new();
	let journal = f.journal();
	std::fs::write(f.directory.path().join("prior"), b"evidence").expect("prior");
	assert!(RuntimeNamespace::open(&journal, &f.pin, RuntimeMode::Fresh).is_err());
	assert_eq!(
		std::fs::read(f.directory.path().join("prior")).expect("retained"),
		b"evidence"
	);
	assert!(!f.directory.path().join(SESSION).exists());
}
#[test]
fn recovery_requires_original_plan_and_owner_and_never_creates_missing_bindings() {
	let f = Fixture::new();
	{
		let journal = f.journal();
		let mut ns = RuntimeNamespace::open(&journal, &f.pin, RuntimeMode::Fresh).expect("fresh");
		ns.reserve(&journal, &"1".repeat(64), &prepared("reserved"))
			.expect("reserve");
	}
	let journal = f.journal();
	let mut changed = f.pin.clone();
	changed.sha256 = "f".repeat(64);
	assert!(RuntimeNamespace::open(&journal, &changed, RuntimeMode::ObserveOnly).is_err());
	std::fs::remove_file(f.directory.path().join(OWNER)).expect("remove owner");
	assert!(RuntimeNamespace::open(&journal, &f.pin, RuntimeMode::ObserveOnly).is_err());
	assert!(!f.directory.path().join(OWNER).exists());
}
#[test]
fn reservation_deleted_after_publication_never_becomes_permission_to_dispatch() {
	let f = Fixture::new();
	let journal = f.journal();
	let mut ns = RuntimeNamespace::open(&journal, &f.pin, RuntimeMode::Fresh).expect("fresh");
	let call = prepared("reserved");
	ns.reserve(&journal, &"1".repeat(64), &call)
		.expect("reserve");
	std::fs::remove_file(f.directory.path().join("reserved.runtime")).expect("delete");
	assert!(ns.reserve(&journal, &"1".repeat(64), &call).is_err());
	assert!(ns.recheck(&journal).is_err());
	assert!(!f.directory.path().join("reserved.intent").exists());
}
#[test]
fn namespace_symlink_and_unknown_fields_are_refused_in_recovery() {
	let f = Fixture::new();
	{
		let journal = f.journal();
		let mut ns = RuntimeNamespace::open(&journal, &f.pin, RuntimeMode::Fresh).expect("fresh");
		ns.reserve(&journal, &"1".repeat(64), &prepared("reserved"))
			.expect("reserve");
	}
	let journal = f.journal();
	let p = f.directory.path().join(SESSION);
	let raw = std::fs::read(&p).expect("session");
	std::fs::rename(&p, f.directory.path().join("original-session")).expect("retain");
	std::os::unix::fs::symlink("original-session", &p).expect("alias");
	assert!(RuntimeNamespace::open(&journal, &f.pin, RuntimeMode::ObserveOnly).is_err());
	std::fs::remove_file(&p).expect("remove alias");
	let mut value: serde_json::Value = serde_json::from_slice(&raw).expect("json");
	value["extra"] = true.into();
	journal
		.publish_new(SESSION, &canonical(&value).expect("encode"))
		.expect("unknown");
	assert!(RuntimeNamespace::open(&journal, &f.pin, RuntimeMode::ObserveOnly).is_err());
}
