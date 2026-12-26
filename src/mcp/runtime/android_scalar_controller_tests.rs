// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Host-only controller controls. The synthetic NOFOLLOW documents below are
//! private parser fixtures, never claimed as device execution or qualification.
//! Only the sealed test backend can consume them; no ADB process is started.
use super::*;
use serde_json::{json, Value};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::atomic::AtomicUsize;

#[derive(Default)]
struct Counts {
	opens: AtomicUsize,
	starts: AtomicUsize,
	reads: AtomicUsize,
	pending: AtomicBool,
	lost: AtomicBool,
	block: AtomicBool,
	entered: AtomicBool,
	late: AtomicBool,
}
struct Fake {
	counts: Arc<Counts>,
	_lease: File,
}
impl Fake {
	fn open(selection: &Selection, counts: &Arc<Counts>) -> Result<Self> {
		counts.opens.fetch_add(1, Ordering::SeqCst);
		let lease = OpenOptions::new()
			.read(true)
			.write(true)
			.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
			.open(&selection.device_lock)?;
		lease.try_lock()?;
		Ok(Self {
			counts: Arc::clone(counts),
			_lease: lease,
		})
	}
}
struct SendOnce<'a, 'b> {
	counts: &'a Counts,
	limits: &'a Limits<'b>,
}
impl StartTransport for SendOnce<'_, '_> {
	fn start_original(&mut self, intent: &LaunchIntent) -> Result<OriginalIdentity> {
		self.counts.starts.fetch_add(1, Ordering::SeqCst);
		self.counts.entered.store(true, Ordering::Release);
		while self.counts.block.load(Ordering::Acquire) {
			ensure!(
				Instant::now() < self.limits.deadline,
				"private blocking fixture deadline"
			);
			thread::sleep(Duration::from_millis(1));
		}
		self.limits.check()?;
		ensure!(
			!self.counts.lost.load(Ordering::Acquire),
			"private lost dispatch"
		);
		Ok(intent.original.clone())
	}
}
struct ReadOnce<'a> {
	counts: &'a Counts,
}
impl ObserveTransport for ReadOnce<'_> {
	fn read_original(&mut self, original: &OriginalIdentity) -> Result<OriginalRead> {
		self.counts.reads.fetch_add(1, Ordering::SeqCst);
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
impl Backend for Fake {
	fn call_once(
		&mut self,
		journal: &mut Journal,
		prepared: PreparedCall,
		limits: &Limits<'_>,
	) -> Result<Outcome> {
		let result = journal.call_once(
			prepared,
			&mut SendOnce {
				counts: &self.counts,
				limits,
			},
			limits,
		)?;
		if self.counts.late.load(Ordering::Acquire) {
			while Instant::now() < limits.deadline {
				thread::sleep(Duration::from_millis(1));
			}
		}
		Ok(result)
	}
	fn observe_original(
		&mut self,
		journal: &mut Journal,
		original: &OriginalIdentity,
		limits: &Limits<'_>,
	) -> Result<Outcome> {
		journal.observe_original(
			original,
			&original.device,
			&mut ReadOnce {
				counts: &self.counts,
			},
			limits,
		)
	}
	fn traffic(&self) -> AdbTraffic {
		AdbTraffic {
			business_process_attempts: self.counts.starts.load(Ordering::Acquire) as u64,
			original_observation_process_attempts: self.counts.reads.load(Ordering::Acquire) as u64,
			prerequisite_process_attempts: 0,
		}
	}
	fn begin_close(&mut self) {}
	fn pending_cleanup(&self) -> Result<bool> {
		Ok(self.counts.pending.load(Ordering::Acquire))
	}
}
fn deadline() -> Instant {
	Instant::now() + Duration::from_secs(3)
}
fn write(path: &Path, raw: &[u8]) -> FilePin {
	std::fs::write(path, raw).unwrap();
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
	FilePin {
		path: path.to_path_buf(),
		bytes: raw.len() as u64,
		sha256: digest(raw),
	}
}
fn json_file(path: &Path, value: &Value) -> FilePin {
	write(path, &canonical(value).unwrap())
}
struct Fixture {
	_root: tempfile::TempDir,
	plan: FilePin,
	plan_value: Value,
	nofollow: FilePin,
	nofollow_value: Value,
	selection: Selection,
	journal: PathBuf,
	counts: Arc<Counts>,
}
impl Fixture {
	fn new() -> Self {
		let root = tempfile::tempdir().unwrap();
		std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
		let journal = root.path().join("journal");
		let private = root.path().join("private");
		for path in [&journal, &private] {
			std::fs::create_dir(path).unwrap();
			std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
		}
		let lock = root.path().join("existing-device.lock");
		write(&lock, b"");
		let image_raw = include_bytes!("android_scalar_controller_image_fixture.json");
		let image_pin = write(&root.path().join("image.json"), image_raw);
		let image: Value = serde_json::from_slice(image_raw).unwrap();
		let selection = Selection {
			profile: "android-static-scalar-adb-v1".to_owned(),
			adb: super::super::adb::ToolSelection {
				path: PathBuf::from("/usr/lib/android-sdk/platform-tools/adb"),
				bytes: 1,
				sha256: "a".repeat(64),
			},
			server: super::super::adb::ServerSelection {
				pid: 1,
				start_ticks: 1,
				uid: 1000,
				executable_device: 1,
				executable_inode: 1,
				argv_sha256: "b".repeat(64),
				listener_inode: 1,
			},
			host_private_root: private,
			device_lock: lock.clone(),
			transport_id: 6,
			remote_namespace: "/data/local/tmp/hepta-android-a79e-ordinary-0123456789abcdef"
				.to_owned(),
			remote_root: super::super::adb::RemoteRoot {
				device_major: 253,
				device_minor: 4,
				inode: 12345,
			},
			serial_sha256: "c".repeat(64),
			toybox_sha256: "d".repeat(64),
			device: DeviceIdentity {
				binding_sha256: "e".repeat(64),
				boot_id: "11111111-2222-3333-4444-555555555555".to_owned(),
				uid: 2000,
				owner_sha256: image["owner_elf"]["sha256"].as_str().unwrap().to_owned(),
			},
			installation: InstallationIdentity {
				installation_sha256: image_pin.sha256.clone(),
				core_declaration_sha256: digest(CORE_DECLARATION.as_bytes()),
				parameter_types: vec!["u64".to_owned(); 6],
			},
		};
		let input = json_file(
			&root.path().join("nofollow-input.json"),
			&json!({
				"schema":"hepta.audit.android-finite-owner-device-nofollow.v1.input","ready":true,
				"driver":{"bytes":25783,"sha256":"83a9f44e4d6d94374f5e700022dea8e41dc90083e8e985e4c8f42d5d873a9ddf"},
				"budgets":{"whole":240,"read":5,"push":10,"call":23,"native_work":20,"cleanup":3,"closure_reserve":30},
				"installation_image":image_pin,"device_namespace":selection.remote_namespace
			}),
		);
		let state = format!("{}/state", selection.remote_namespace);
		let installed = write(
			&root.path().join("INSTALLATION.bin"),
			&admission::installation_frame(&selection).unwrap(),
		);
		let empty = write(&root.path().join("empty.bin"), b"");
		let success = write(
			&root.path().join("installed.stdout"),
			b"{\"installed\":true}\n",
		);
		let facts = std::fs::metadata(&lock).unwrap();
		let mut report = json!({
			"schema":"hepta.audit.android-finite-owner-device-nofollow.v1","status":"PASS_ANDROID_AARCH64_NOFOLLOW_COMPONENT",
			"closure_errors":[],"whole_seconds":240,"elapsed_seconds":1.0,"device_installations":1,"input":input,
			"device_namespace":selection.remote_namespace,"device_before":selection.device,
			"device_after":{"binding_sha256":selection.device.binding_sha256,"boot_id":selection.device.boot_id,"uid":selection.device.uid},
			"root_identities":{state.clone():{"device":libc::makedev(253,4),"inode":12345,"uid":2000,"mode":0o40700}},
			"nofollow_refusals":[
				{"case":"ancestor-symlink","state_path":format!("{}/ancestor-link/state",selection.remote_namespace),"returncode":2,"stdout_empty":true,"all_state_metadata_unchanged":true,"state_members_remained_empty":true,"business_dispatches":0},
				{"case":"final-symlink","state_path":format!("{}/final-link",selection.remote_namespace),"returncode":2,"stdout_empty":true,"all_state_metadata_unchanged":true,"state_members_remained_empty":true,"business_dispatches":0}
			],
			"commands":[
				{"label":"ancestor-symlink","status":"COMPLETED","seconds":5,"returncode":2,"expected_returncode":2,"elapsed_seconds":0.1,"stdout":empty,"stderr":empty},
				{"label":"final-symlink","status":"COMPLETED","seconds":5,"returncode":2,"expected_returncode":2,"elapsed_seconds":0.1,"stdout":empty,"stderr":empty},
				{"label":"canonical-install-control","status":"COMPLETED","seconds":5,"returncode":0,"expected_returncode":0,"elapsed_seconds":0.1,"stdout":success,"stderr":empty}
			],
			"device_owner":{"source":image["owner_elf"],"path":format!("{}/android-scalar-owner.elf",selection.remote_namespace)},
			"retained_device_records":{format!("{state}/.owner.lock"):empty,format!("{state}/INSTALLATION"):installed},
			"installation_request":installed,
			"device_lock":{"path":lock,"exclusive_nonblocking_acquired":true,"physical":{
				"st_dev":facts.dev(),"st_ino":facts.ino(),"st_mode":facts.mode(),"st_uid":facts.uid(),"st_gid":facts.gid(),"st_nlink":facts.nlink(),"st_size":facts.len(),
				"st_mtime_ns":facts.mtime()*1_000_000_000+facts.mtime_nsec(),"st_ctime_ns":facts.ctime()*1_000_000_000+facts.ctime_nsec()
			}}
		});
		for key in [
			"canonical_install_control_passed",
			"target_nofollow_verified_for_ancestor_and_final_symlink",
			"installation_retained",
			"device_namespace_retained_for_bound_followup",
			"source_content_physical_unchanged",
			"tools_unchanged",
			"all_captured_inputs_content_physical_unchanged",
			"lock_identity_unchanged",
			"device_lock_closed",
		] {
			report[key] = json!(true);
		}
		for key in [
			"global_services_changed",
			"automatic_retry",
			"runtime_mcp_qualified",
			"whole_android_installation_qualified",
		] {
			report[key] = json!(false);
		}
		for key in [
			"business_dispatch_attempts",
			"native_calls_confirmed",
			"original_observation_attempts",
			"negative_observation_attempts",
		] {
			report[key] = json!(0);
		}
		let nofollow = json_file(&root.path().join("nofollow.json"), &report);
		let plan_value = json!({"schema":"hepta.runtime.android-scalar-operator-plan.v1","ready":true,"profile":"android-static-scalar-adb-v1","selection":selection,"journal_root":journal,"image_manifest":image_pin,"nofollow_report":nofollow});
		let plan = json_file(&root.path().join("plan.json"), &plan_value);
		Self {
			_root: root,
			plan,
			plan_value,
			nofollow,
			nofollow_value: report,
			selection,
			journal,
			counts: Arc::new(Counts::default()),
		}
	}
	fn plan_changed(&mut self) {
		self.plan = json_file(&self.plan.path, &self.plan_value);
	}
	fn report_changed(&mut self) {
		self.nofollow = json_file(&self.nofollow.path, &self.nofollow_value);
		self.plan_value["nofollow_report"] = serde_json::to_value(&self.nofollow).unwrap();
		self.plan_changed();
	}
	fn open(&self) -> Result<Entry<Fake>> {
		let counts = Arc::clone(&self.counts);
		Entry::open_with(&self.plan, deadline(), move |s, _| Fake::open(s, &counts))
	}
	fn call(&self, key: &str) -> Vec<u8> {
		canonical(&json!({"action":"call_once","call":{"request_key":key,"installation_sha256":self.selection.installation.installation_sha256,"arguments":["1","2","3","4","5","6"],"timeout_ms":20}})).unwrap()
	}
	fn unlockable(&self) -> bool {
		let f = OpenOptions::new()
			.read(true)
			.write(true)
			.open(&self.selection.device_lock)
			.unwrap();
		f.try_lock().is_ok()
	}
}
fn parse(raw: Vec<u8>) -> Value {
	serde_json::from_slice(&raw).unwrap()
}
fn original(value: &Value) -> OriginalIdentity {
	serde_json::from_value(value["outcome"]["original"].clone()).unwrap()
}
fn observation(original: &OriginalIdentity) -> Vec<u8> {
	canonical(&json!({"action":"observe_original","original":original})).unwrap()
}
#[test]
fn default_selection_does_not_open_any_android_resource() {
	assert!(open_selected(None, deadline()).unwrap().is_none());
}
#[test]
fn disabled_plan_is_refused_before_backend_or_journal_lease() {
	let mut f = Fixture::new();
	f.plan_value["ready"] = json!(false);
	f.plan_changed();
	assert!(f
		.open()
		.err()
		.unwrap()
		.to_string()
		.contains("not qualified"));
	assert_eq!(f.counts.opens.load(Ordering::SeqCst), 0);
	assert!(!f.journal.join(".owner.lock").exists());
	assert!(AndroidController::open(&f.plan, deadline()).is_err());
}
#[test]
fn missing_target_evidence_is_refused_without_backend_open() {
	for key in ["selection", "image_manifest", "nofollow_report"] {
		let mut f = Fixture::new();
		f.plan_value[key] = Value::Null;
		f.plan_changed();
		assert!(f.open().is_err());
		assert_eq!(f.counts.opens.load(Ordering::SeqCst), 0);
		assert!(!f.journal.join(".owner.lock").exists());
	}
}
#[test]
fn wrong_image_epoch_or_installed_root_is_refused_before_backend() {
	for which in 0..3 {
		let mut f = Fixture::new();
		match which {
			0 => f.plan_value["image_manifest"]["sha256"] = json!("a".repeat(64)),
			1 => {
				f.plan_value["selection"]["device"]["boot_id"] =
					json!("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
			}
			_ => f.plan_value["selection"]["remote_root"]["inode"] = json!(54321),
		}
		f.plan_changed();
		assert!(f.open().is_err());
		assert_eq!(f.counts.opens.load(Ordering::SeqCst), 0);
	}
}
#[test]
fn missing_symlink_control_or_failed_original_gate_is_refused() {
	for which in 0..3 {
		let mut f = Fixture::new();
		match which {
			0 => f.nofollow_value["nofollow_refusals"]
				.as_array_mut()
				.unwrap()
				.pop(),
			1 => {
				f.nofollow_value["status"] = json!("FAIL");
				None
			}
			_ => {
				f.nofollow_value["commands"][1]["returncode"] = json!(0);
				None
			}
		};
		f.report_changed();
		assert!(f.open().is_err());
		assert_eq!(f.counts.opens.load(Ordering::SeqCst), 0);
	}
}
#[test]
fn input_alias_links_and_writable_permissions_are_refused() {
	for which in 0..3 {
		let f = Fixture::new();
		match which {
			0 => {
				let original = f.plan.path.with_extension("original");
				std::fs::rename(&f.plan.path, &original).unwrap();
				symlink(original, &f.plan.path).unwrap();
			}
			1 => {
				std::fs::hard_link(&f.plan.path, f.plan.path.with_extension("alias")).unwrap();
			}
			_ => std::fs::set_permissions(&f.plan.path, std::fs::Permissions::from_mode(0o620))
				.unwrap(),
		}
		assert!(f.open().is_err());
		assert_eq!(f.counts.opens.load(Ordering::SeqCst), 0);
	}
}
#[test]
fn explicit_unknown_plan_fields_cannot_enter_default_or_device_mode() {
	let mut f = Fixture::new();
	f.plan_value["fallback"] = json!(true);
	f.plan_changed();
	assert!(f.open().is_err());
	assert_eq!(f.counts.opens.load(Ordering::SeqCst), 0);
}
#[test]
fn unknown_request_action_or_fields_have_zero_dispatch() {
	let f = Fixture::new();
	let entry = f.open().unwrap();
	for value in [
		json!({"action":"install"}),
		json!({"action":"call_once","call":{},"fallback":true}),
	] {
		assert!(entry
			.handle(&canonical(&value).unwrap(), deadline())
			.is_err());
	}
	assert_eq!(f.counts.starts.load(Ordering::SeqCst), 0);
	assert_eq!(f.counts.reads.load(Ordering::SeqCst), 0);
	assert!(entry.close(deadline()).collection_complete);
}
#[test]
fn same_key_observation_keeps_the_original_and_never_reexecutes() {
	let f = Fixture::new();
	let entry = f.open().unwrap();
	let first = parse(entry.handle(&f.call("one"), deadline()).unwrap());
	let id = original(&first);
	let repeated = parse(entry.handle(&f.call("one"), deadline()).unwrap());
	assert_eq!(repeated["outcome"]["state"], "UNKNOWN");
	assert_eq!(original(&repeated), id);
	let terminal = parse(entry.handle(&observation(&id), deadline()).unwrap());
	assert_eq!(terminal["outcome"]["state"], "TERMINAL");
	let retained = parse(entry.handle(&observation(&id), deadline()).unwrap());
	assert_eq!(retained["outcome"], terminal["outcome"]);
	assert_eq!(f.counts.starts.load(Ordering::SeqCst), 1);
	assert_eq!(f.counts.reads.load(Ordering::SeqCst), 1);
	assert_eq!(terminal["automatic_business_retry"], false);
	assert_eq!(terminal["runtime_mcp_qualified"], false);
	assert!(entry.close(deadline()).collection_complete);
}
#[test]
fn missing_and_rebound_originals_cannot_dispatch_or_observe() {
	let f = Fixture::new();
	let entry = f.open().unwrap();
	let first = parse(entry.handle(&f.call("one"), deadline()).unwrap());
	let mut id = original(&first);
	id.request_key = "missing".to_owned();
	assert!(entry.handle(&observation(&id), deadline()).is_err());
	id = original(&first);
	id.launch_nonce = "a".repeat(32);
	assert!(entry.handle(&observation(&id), deadline()).is_err());
	assert_eq!(f.counts.starts.load(Ordering::SeqCst), 1);
	assert_eq!(f.counts.reads.load(Ordering::SeqCst), 0);
	entry.close(deadline());
}
#[test]
fn lost_dispatch_remains_unknown_and_recovery_only_reads_original() {
	let f = Fixture::new();
	f.counts.lost.store(true, Ordering::Release);
	let entry = f.open().unwrap();
	let unknown = parse(entry.handle(&f.call("lost"), deadline()).unwrap());
	assert_eq!(unknown["outcome"]["state"], "UNKNOWN");
	let id = original(&unknown);
	assert_eq!(
		parse(entry.handle(&f.call("lost"), deadline()).unwrap())["outcome"]["state"],
		"UNKNOWN"
	);
	let terminal = parse(entry.handle(&observation(&id), deadline()).unwrap());
	assert_eq!(terminal["outcome"]["state"], "TERMINAL");
	assert_eq!(f.counts.starts.load(Ordering::SeqCst), 1);
	assert_eq!(f.counts.reads.load(Ordering::SeqCst), 1);
	entry.close(deadline());
}
#[test]
fn source_replacement_is_refused_before_any_business_dispatch() {
	let f = Fixture::new();
	let entry = f.open().unwrap();
	let raw = std::fs::read(&f.nofollow.path).unwrap();
	std::fs::rename(&f.nofollow.path, f.nofollow.path.with_extension("old")).unwrap();
	write(&f.nofollow.path, &raw);
	assert!(entry.handle(&f.call("changed"), deadline()).is_err());
	assert_eq!(f.counts.starts.load(Ordering::SeqCst), 0);
	let closed = entry.close(deadline());
	assert!(closed.collection_complete);
	assert!(closed.error.is_some());
	assert!(f.unlockable());
}
#[test]
fn expired_or_cancelled_entry_never_creates_a_business_intent() {
	let f = Fixture::new();
	let entry = f.open().unwrap();
	assert!(entry.handle(&f.call("late"), Instant::now()).is_err());
	entry.cancel();
	assert!(entry.handle(&f.call("cancelled"), deadline()).is_err());
	assert_eq!(f.counts.starts.load(Ordering::SeqCst), 0);
	assert!(!f.journal.join("late.intent").exists());
	assert!(!f.journal.join("cancelled.intent").exists());
	entry.close(deadline());
}
#[test]
fn blocking_call_preserves_leases_until_close_can_collect_it() {
	let f = Fixture::new();
	f.counts.block.store(true, Ordering::Release);
	let entry = Arc::new(f.open().unwrap());
	let peer = Arc::clone(&entry);
	let call = f.call("blocked");
	let worker = thread::spawn(move || peer.handle(&call, Instant::now() + Duration::from_secs(2)));
	let end = deadline();
	while !f.counts.entered.load(Ordering::Acquire) {
		assert!(Instant::now() < end);
		thread::sleep(Duration::from_millis(1));
	}
	let hold = entry.close(Instant::now() + Duration::from_millis(10));
	assert!(!hold.collection_complete);
	assert!(!f.unlockable());
	assert!(Journal::open(&f.journal).is_err());
	f.counts.block.store(false, Ordering::Release);
	assert!(worker.join().unwrap().is_err());
	let closed = entry.close(deadline());
	assert!(closed.collection_complete);
	assert!(f.unlockable());
	assert!(Journal::open(&f.journal).is_ok());
}
#[test]
fn dropping_pending_controller_retains_real_journal_and_device_leases() {
	let f = Fixture::new();
	let entry = f.open().unwrap();
	let id = entry.id.clone();
	f.counts.pending.store(true, Ordering::Release);
	drop(entry);
	assert!(!f.unlockable());
	assert!(Journal::open(&f.journal).is_err());
	let end = deadline();
	loop {
		if let Ok(rows) = retained_controller_observations() {
			let row = rows.iter().find(|r| r.controller_id == id).unwrap();
			assert!(!row.collection_complete && !row.original_command_passed);
			break;
		}
		assert!(Instant::now() < end);
		thread::sleep(Duration::from_millis(1));
	}
	f.counts.pending.store(false, Ordering::Release);
	let end = deadline();
	loop {
		if retained_controller_observations().is_ok_and(|rows| {
			rows.iter().any(|r| {
				r.controller_id == id && r.collection_complete && !r.original_command_passed
			})
		}) {
			break;
		}
		assert!(Instant::now() < end);
		thread::sleep(Duration::from_millis(2));
	}
	assert!(f.unlockable());
	assert!(Journal::open(&f.journal).is_ok());
}
#[test]
fn second_controller_cannot_reuse_an_owned_device_session() {
	let f = Fixture::new();
	let first = f.open().unwrap();
	assert!(f.open().is_err());
	assert_eq!(f.counts.starts.load(Ordering::SeqCst), 0);
	first.close(deadline());
	assert!(f.open().is_ok());
}
#[test]
fn synchronous_tail_crossing_deadline_does_not_publish_a_success_response() {
	let f = Fixture::new();
	let entry = f.open().unwrap();
	f.counts.late.store(true, Ordering::Release);
	assert!(entry
		.handle(&f.call("tail"), Instant::now() + Duration::from_millis(300))
		.is_err());
	assert_eq!(f.counts.starts.load(Ordering::SeqCst), 1);
	assert!(f.journal.join("tail.intent").is_file());
	f.counts.late.store(false, Ordering::Release);
	assert_eq!(
		parse(entry.handle(&f.call("tail"), deadline()).unwrap())["outcome"]["state"],
		"UNKNOWN"
	);
	assert_eq!(f.counts.starts.load(Ordering::SeqCst), 1);
	entry.close(deadline());
}

#[test]
fn frozen_2c709_image_is_admitted_without_device_dispatch() {
	let f = Fixture::new();
	let image: Value = serde_json::from_slice(include_bytes!(
		"android_scalar_controller_image_fixture.json"
	))
	.unwrap();
	assert_eq!(
		image["core_commit"],
		"2c709ca06a1bacae6aaf836644401a57364edd10"
	);
	assert_eq!(
		image["core_tree"],
		"7b6fc3177292698cb6fab2993f58807bd43a8fbf"
	);
	let entry = f.open().unwrap();
	assert_eq!(f.counts.opens.load(Ordering::SeqCst), 1);
	assert_eq!(f.counts.starts.load(Ordering::SeqCst), 0);
	assert_eq!(f.counts.reads.load(Ordering::SeqCst), 0);
	assert!(entry.close(deadline()).collection_complete);
	assert!(f.unlockable());
}
#[test]
fn historical_nofollow_producer_is_refused_before_backend_or_journal() {
	let mut f = Fixture::new();
	let old_input: FilePin = serde_json::from_value(f.nofollow_value["input"].clone()).unwrap();
	let mut input: Value =
		serde_json::from_slice(&std::fs::read(&old_input.path).unwrap()).unwrap();
	input["driver"]["sha256"] =
		json!("eae60e24afe7be36258f434809dc7b9889e8632b5107776ce75cb7ccf0bfc950");
	let rebound = json_file(&old_input.path, &input);
	f.nofollow_value["input"] = serde_json::to_value(rebound).unwrap();
	f.report_changed();
	let error = f.open().err().unwrap();
	assert!(error
		.to_string()
		.contains("NOFOLLOW producer source differs"));
	assert_eq!(f.counts.opens.load(Ordering::SeqCst), 0);
	assert_eq!(f.counts.starts.load(Ordering::SeqCst), 0);
	assert_eq!(f.counts.reads.load(Ordering::SeqCst), 0);
	assert!(!f.journal.join(".owner.lock").exists());
}
