// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real OS keeper controls, using only private Python children and real flock files.
//! No ADB executable, Android image, device service, or native program is invoked.
use super::*;
use std::os::unix::fs::PermissionsExt;

const FD_ENV: &str = "HEPTA_ANDROID_TEST_KEEPER_FDS";
const DEATH_ENV: &str = "HEPTA_ANDROID_TEST_KEEPER_CONTROLLER";
fn test_name(name: &str) -> String {
	format!("{}::{name}", module_path!().split_once("::").unwrap().1)
}
pub(super) fn select_entry(command: &mut Command, numbers: &[i32]) {
	command.args([
		"--exact",
		&test_name("keeper_subprocess_entry"),
		"--nocapture",
		"--test-threads",
		"1",
	]);
	command.env(
		FD_ENV,
		numbers
			.iter()
			.map(i32::to_string)
			.collect::<Vec<_>>()
			.join(","),
	);
}
#[test]
fn keeper_subprocess_entry() {
	let Some(value) = std::env::var_os(FD_ENV) else {
		return;
	};
	let mut args = vec![std::ffi::OsString::from(ENTRY)];
	args.extend(
		value
			.to_str()
			.unwrap()
			.split(',')
			.map(std::ffi::OsString::from),
	);
	let result = entry(&args).unwrap();
	if let Err(error) = result {
		eprintln!("keeper host fixture: {error:#}");
		std::process::exit(89);
	}
}
fn publish(root: &Path, name: &str, value: &serde_json::Value) -> Result<()> {
	let pending = root.join(format!("{name}.tmp"));
	let mut f = OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(&pending)?;
	f.write_all(&serde_json::to_vec(value)?)?;
	f.sync_all()?;
	std::fs::rename(pending, root.join(name))?;
	File::open(root)?.sync_all()?;
	Ok(())
}
pub(super) fn observe_fixture_start(
	c: &Custody,
	f: &mut Flight,
	pause: bool,
	cancel: &AtomicBool,
) -> Result<()> {
	ensure!(
		f.capture_error.is_none(),
		"actual fixture child admission failed"
	);
	publish(
		&c.selection.host_private_root,
		"keeper-ready.json",
		&serde_json::json!({
			"keeper":std::process::id(),"child":f.pid,"start_ticks":f.start_ticks,
			"keeper_start":proc_stat(std::process::id())?.3
		}),
	)?;
	if !pause {
		return Ok(());
	}
	let end = Instant::now() + Duration::from_secs(3);
	let release = c.selection.host_private_root.join("allow-collection");
	while !cancel.load(Ordering::Acquire) && !release.exists() {
		ensure!(Instant::now() < end, "host fixture pause expired");
		thread::sleep(Duration::from_millis(1));
	}
	if cancel.load(Ordering::Acquire) {
		f.signal_original_group()?;
		while !exited_without_reap(f.pid)? {
			ensure!(Instant::now() < end, "host fixture did not exit");
			thread::sleep(Duration::from_millis(1));
		}
		publish(
			&c.selection.host_private_root,
			"keeper-unreaped.json",
			&serde_json::json!({
				"child":f.pid,"start_ticks":f.start_ticks,"lease_held":Physical::of(&c.lease)? == c.lease_identity
			}),
		)?;
		while !release.exists() {
			ensure!(Instant::now() < end, "host collection barrier expired");
			thread::sleep(Duration::from_millis(1));
		}
	}
	Ok(())
}
fn wait_file(path: &Path, bound: Duration) -> serde_json::Value {
	let end = Instant::now() + bound;
	loop {
		match std::fs::read(path) {
			Ok(raw) => return serde_json::from_slice(&raw).unwrap(),
			Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
			Err(e) => panic!("{e}"),
		}
		assert!(
			Instant::now() < end,
			"fixture file absent: {}",
			path.display()
		);
		thread::sleep(Duration::from_millis(1));
	}
}
struct Fixture {
	root: tempfile::TempDir,
	custody: Arc<Custody>,
	flight: Option<KeeperFlight>,
	request: CommandRequest,
	cancel: AtomicBool,
}
impl Fixture {
	fn new(script: &str, work: Duration, pause: bool) -> Self {
		let root = tempfile::tempdir().unwrap();
		std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
		let custody = super::super::tests::controller_custody(root.path());
		let now = Instant::now();
		let request = CommandRequest {
			args: vec!["-I".into(), "-S".into(), "-c".into(), script.into()],
			input: b"finite-frame".to_vec(),
			work_deadline: now + work,
			hard_deadline: now + work + Duration::from_secs(3),
			role: Role::Prerequisite,
		};
		let cancel = AtomicBool::new(false);
		let limits = Limits {
			deadline: request.hard_deadline + Duration::from_secs(1),
			cancelled: &cancel,
		};
		let mut packet = Packet::new(&custody, &request, &limits).unwrap();
		packet.host_fixture = true;
		packet.pause_before_collection = pause;
		let flight = KeeperFlight::spawn_packet(&custody, packet, &request, &limits).unwrap();
		Self {
			root,
			custody,
			flight: Some(flight),
			request,
			cancel,
		}
	}
	fn finish(&mut self) -> Result<OwnedOutput> {
		let limits = Limits {
			deadline: self.request.hard_deadline + Duration::from_secs(1),
			cancelled: &self.cancel,
		};
		self.flight
			.as_mut()
			.unwrap()
			.collect(&self.request, &limits)
	}
	fn lease_available(&self) -> bool {
		let f = OpenOptions::new()
			.read(true)
			.write(true)
			.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
			.open(&self.custody.selection.device_lock)
			.unwrap();
		f.try_lock().is_ok()
	}
	fn release_barrier(&self) {
		std::fs::write(self.root.path().join("allow-collection"), b"release\n").unwrap();
	}
}
impl Drop for Fixture {
	fn drop(&mut self) {
		self.release_barrier();
		if let Some(f) = self.flight.take().filter(|f| !f.collection_complete) {
			retain(
				f,
				Arc::clone(&self.custody),
				"host fixture ended with keeper custody pending".into(),
			);
		}
	}
}
#[test]
fn keeper_normal_return_binds_full_streams_child_reap_and_no_socket_inheritance() {
	let script="import os,sys,stat; n=0\nfor x in os.listdir('/proc/self/fd'):\n try: n+=stat.S_ISSOCK(os.fstat(int(x)).st_mode)\n except OSError: pass\nos.write(1,str(n).encode()+b'|'+sys.stdin.buffer.read());os.write(2,b'host-stderr')";
	let mut fixture = Fixture::new(script, Duration::from_secs(2), false);
	let out = fixture.finish().unwrap();
	assert_eq!(out.returncode, 0);
	assert_eq!(out.stdout, b"0|finite-frame");
	assert_eq!(out.stderr, b"host-stderr");
	assert!(out.leader_reaped && out.original_group_empty && out.stdout_eof && out.stderr_eof);
	assert!(!out.timed_out && !out.cancelled);
	let f = fixture.flight.as_ref().unwrap();
	assert!(f.collection_complete && f.reaped);
	assert!(exited_without_reap(f.pid).is_err());
	assert!(
		!fixture.lease_available(),
		"resident still owns the same session lease"
	);
}
#[test]
fn keeper_timeout_cannot_release_custody_before_exact_collection() {
	let mut fixture = Fixture::new(
		"import time;time.sleep(30)",
		Duration::from_millis(150),
		false,
	);
	wait_file(
		&fixture.root.path().join("keeper-ready.json"),
		Duration::from_secs(1),
	);
	let outcome = fixture.finish();
	assert!(
		outcome.is_err()
			|| outcome
				.as_ref()
				.is_ok_and(|out| out.timed_out || out.cancelled)
	);
	assert!(fixture.flight.as_ref().unwrap().collection_complete);
	assert!(!fixture.lease_available());
}
#[test]
fn keeper_cancellation_waits_for_unreaped_barrier_and_keeps_same_lease() {
	let mut fixture = Fixture::new("import time;time.sleep(30)", Duration::from_secs(2), true);
	let ready = wait_file(
		&fixture.root.path().join("keeper-ready.json"),
		Duration::from_secs(1),
	);
	fixture.cancel.store(true, Ordering::Release);
	fixture.flight.as_mut().unwrap().cancel();
	let row = wait_file(
		&fixture.root.path().join("keeper-unreaped.json"),
		Duration::from_secs(1),
	);
	assert_eq!(row["child"], ready["child"]);
	let pid = u32::try_from(row["child"].as_u64().unwrap()).unwrap();
	assert_eq!(proc_stat(pid).unwrap().0, 'Z');
	assert_eq!(
		parent_pid(pid).unwrap(),
		fixture.flight.as_ref().unwrap().pid
	);
	assert!(!fixture.lease_available());
	assert!(!fixture.flight.as_ref().unwrap().collection_complete);
	fixture.release_barrier();
	assert!(fixture.finish().is_err());
	assert!(fixture.flight.as_ref().unwrap().collection_complete);
	assert!(!Path::new(&format!("/proc/{pid}")).exists());
}
#[test]
fn keeper_hard_deadline_is_unknown_until_cleanup_receipt_and_never_new_success() {
	let mut fixture = Fixture::new("import time;time.sleep(30)", Duration::from_secs(2), true);
	wait_file(
		&fixture.root.path().join("keeper-ready.json"),
		Duration::from_secs(1),
	);
	fixture.request.hard_deadline = Instant::now();
	assert!(fixture.finish().is_err());
	assert!(!fixture.flight.as_ref().unwrap().collection_complete);
	assert!(!fixture.lease_available());
	wait_file(
		&fixture.root.path().join("keeper-unreaped.json"),
		Duration::from_secs(1),
	);
	fixture.release_barrier();
	let f = fixture.flight.take().unwrap();
	let id = format!("keeper-{}-{}", f.pid, f.start_ticks);
	retain(
		f,
		Arc::clone(&fixture.custody),
		"actual host hard-deadline refusal".into(),
	);
	let end = Instant::now() + Duration::from_secs(2);
	loop {
		let row = observations().into_iter().find(|x| x.id == id).unwrap();
		assert!(!row.original_command_passed);
		if row.collection_complete {
			break;
		}
		assert!(Instant::now() < end);
		thread::sleep(Duration::from_millis(2));
	}
	assert!(!pending(&fixture.custody).unwrap());
}
#[test]
fn keeper_rejects_inherited_file_rebinding_before_original_spawn() {
	let root = tempfile::tempdir().unwrap();
	std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let custody = super::super::tests::controller_custody(root.path());
	let now = Instant::now();
	let request = CommandRequest {
		args: vec![
			"-I".into(),
			"-S".into(),
			"-c".into(),
			"raise RuntimeError('must not run')".into(),
		],
		input: Vec::new(),
		role: Role::Prerequisite,
		work_deadline: now + Duration::from_secs(2),
		hard_deadline: now + Duration::from_secs(5),
	};
	let cancel = AtomicBool::new(false);
	let limits = Limits {
		deadline: now + Duration::from_secs(6),
		cancelled: &cancel,
	};
	let mut packet = Packet::new(&custody, &request, &limits).unwrap();
	packet.host_fixture = true;
	packet.lease.ino += 1;
	let mut f = KeeperFlight::spawn_packet(&custody, packet, &request, &limits).unwrap();
	assert!(f.collect(&request, &limits).is_err());
	assert!(f.reaped && f.collection_complete);
	assert!(!root.path().join("keeper-ready.json").exists());
}

struct Subreaper {
	prior: i32,
}
impl Subreaper {
	fn enter() -> Self {
		let mut prior = 0_i32;
		// SAFETY: only this isolated host test's child-adoption role is changed.
		assert_eq!(
			unsafe { libc::prctl(libc::PR_GET_CHILD_SUBREAPER, &mut prior, 0, 0, 0) },
			0
		);
		assert_eq!(
			unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) },
			0
		);
		Self { prior }
	}
}
impl Drop for Subreaper {
	fn drop(&mut self) {
		// SAFETY: restore the setting saved before this isolated host control.
		unsafe {
			libc::prctl(libc::PR_SET_CHILD_SUBREAPER, self.prior, 0, 0, 0);
		}
	}
}
struct ExactChild {
	pid: u32,
	start: u64,
	fd: File,
}
impl ExactChild {
	fn bind(pid: u32, parent: u32, start: u64) -> Self {
		let fd = pidfd(pid).unwrap();
		assert_eq!(parent_pid(pid).unwrap(), parent);
		assert_eq!(proc_stat(pid).unwrap().3, start);
		Self { pid, start, fd }
	}
	fn kill_owned(&self) -> Result<()> {
		ensure!(
			proc_stat(self.pid)?.3 == self.start && parent_pid(self.pid)? == std::process::id(),
			"host fixture is not our exact adopted child"
		);
		let _ = exited_without_reap(self.pid)?;
		// SAFETY: the kernel parent relation and unreaped identity bind the pidfd.
		let rc = unsafe {
			libc::syscall(
				libc::SYS_pidfd_send_signal,
				self.fd.as_raw_fd(),
				libc::SIGKILL,
				std::ptr::null::<libc::siginfo_t>(),
				0,
			)
		};
		ensure!(
			rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH),
			"signal exact host fixture"
		);
		Ok(())
	}
	fn wait_owned(&self) -> Result<()> {
		ensure!(
			parent_pid(self.pid)? == std::process::id() && proc_stat(self.pid)?.3 == self.start,
			"host fixture adoption differs"
		);
		let end = Instant::now() + Duration::from_secs(2);
		while !exited_without_reap(self.pid)? {
			ensure!(Instant::now() < end, "host fixture did not exit");
			thread::sleep(Duration::from_millis(1));
		}
		let mut status = 0;
		// SAFETY: this remains the exact unreaped adopted Child.
		ensure!(
			unsafe { libc::waitpid(self.pid as i32, &mut status, 0) } == self.pid as i32,
			"reap exact host fixture"
		);
		ensure!(
			pidfd_exited(&self.fd)? && exited_without_reap(self.pid).is_err(),
			"host fixture collection incomplete"
		);
		Ok(())
	}
}
struct DeathTree {
	parent: Option<Child>,
	keeper: Option<ExactChild>,
	original: Option<ExactChild>,
	root: PathBuf,
}
impl DeathTree {
	fn close(&mut self) -> Result<()> {
		if let Some(parent) = self.parent.as_mut() {
			if parent.try_wait()?.is_none() {
				parent.kill()?;
				parent.wait()?;
			}
			self.parent = None;
		}
		std::fs::write(self.root.join("allow-collection"), b"release\n")?;
		if let Some(keeper) = self.keeper.take() {
			let end = Instant::now() + Duration::from_secs(2);
			while !pidfd_exited(&keeper.fd)? && Instant::now() < end {
				thread::sleep(Duration::from_millis(1));
			}
			if !pidfd_exited(&keeper.fd)? {
				keeper.kill_owned()?;
			}
			keeper.wait_owned()?;
		}
		if let Some(child) = self.original.take() {
			if Path::new(&format!("/proc/{}", child.pid)).exists() {
				child.kill_owned()?;
				child.wait_owned()?;
			}
		}
		Ok(())
	}
}
impl Drop for DeathTree {
	fn drop(&mut self) {
		if let Err(e) = self.close() {
			eprintln!("private keeper test cleanup: {e:#}");
		}
	}
}
#[test]
fn controller_sigkill_retains_lease_until_original_child_is_collected() {
	if let Some(root) = std::env::var_os(DEATH_ENV) {
		let root = PathBuf::from(root);
		assert_eq!(root.canonicalize().unwrap(), root);
		let custody = super::super::tests::controller_custody(&root);
		let now = Instant::now();
		let request = CommandRequest {
			args: vec![
				"-I".into(),
				"-S".into(),
				"-c".into(),
				"import time;time.sleep(30)".into(),
			],
			input: Vec::new(),
			role: Role::Prerequisite,
			work_deadline: now + Duration::from_secs(5),
			hard_deadline: now + Duration::from_secs(8),
		};
		let cancel = AtomicBool::new(false);
		let limits = Limits {
			deadline: now + Duration::from_secs(9),
			cancelled: &cancel,
		};
		let mut packet = Packet::new(&custody, &request, &limits).unwrap();
		packet.host_fixture = true;
		packet.pause_before_collection = true;
		let keeper = KeeperFlight::spawn_packet(&custody, packet, &request, &limits).unwrap();
		assert!(keeper.error.is_none());
		let _owner = AdbProcess {
			custody,
			pending: None,
			keeper: Some(keeper),
			faulted: false,
		};
		let ready = wait_file(&root.join("keeper-ready.json"), Duration::from_secs(2));
		publish(&root,"controller-ready.json",&serde_json::json!({"controller":std::process::id(),"keeper":ready["keeper"],"child":ready["child"]})).unwrap();
		loop {
			thread::sleep(Duration::from_millis(5));
		}
	}
	let root = tempfile::tempdir().unwrap();
	std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let _subreaper = Subreaper::enter();
	let mut tree = DeathTree {
		parent: None,
		keeper: None,
		original: None,
		root: root.path().to_path_buf(),
	};
	let out = OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(root.path().join("controller.stdout"))
		.unwrap();
	let err = OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(root.path().join("controller.stderr"))
		.unwrap();
	let parent = Command::new(std::env::current_exe().unwrap())
		.args([
			"--exact",
			&test_name("controller_sigkill_retains_lease_until_original_child_is_collected"),
			"--nocapture",
			"--test-threads",
			"1",
		])
		.env_clear()
		.env("PATH", "/usr/bin:/bin")
		.env(DEATH_ENV, root.path())
		.stdin(Stdio::null())
		.stdout(Stdio::from(out))
		.stderr(Stdio::from(err))
		.spawn()
		.unwrap();
	let parent_id = parent.id();
	tree.parent = Some(parent);
	let a = wait_file(
		&root.path().join("controller-ready.json"),
		Duration::from_secs(3),
	);
	assert_eq!(a["controller"], parent_id);
	let ready = wait_file(
		&root.path().join("keeper-ready.json"),
		Duration::from_secs(1),
	);
	let kid = u32::try_from(ready["keeper"].as_u64().unwrap()).unwrap();
	let pid = u32::try_from(ready["child"].as_u64().unwrap()).unwrap();
	tree.keeper = Some(ExactChild::bind(
		kid,
		parent_id,
		ready["keeper_start"].as_u64().unwrap(),
	));
	tree.original = Some(ExactChild::bind(
		pid,
		kid,
		ready["start_ticks"].as_u64().unwrap(),
	));
	assert!(!pidfd_exited(&tree.original.as_ref().unwrap().fd).unwrap());
	let lease = OpenOptions::new()
		.read(true)
		.write(true)
		.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
		.open(root.path().join("controller-device.lock"))
		.unwrap();
	assert!(lease.try_lock().is_err());
	let mut parent = tree.parent.take().unwrap();
	parent.kill().unwrap();
	assert_eq!(parent.wait().unwrap().signal(), Some(libc::SIGKILL));
	wait_file(
		&root.path().join("keeper-unreaped.json"),
		Duration::from_secs(2),
	);
	assert_eq!(proc_stat(pid).unwrap().0, 'Z');
	assert_eq!(parent_pid(pid).unwrap(), kid);
	assert_eq!(parent_pid(kid).unwrap(), std::process::id());
	assert!(!pidfd_exited(&tree.keeper.as_ref().unwrap().fd).unwrap());
	let blocked = lease.try_lock().is_err();
	assert!(
		blocked,
		"parent SIGKILL must not release the lease while the keeper has an unreaped original child"
	);
	let observed = serde_json::json!({"controller_killed":true,"direct_keeper_alive":true,"original_child_unreaped":true,"lease_still_unavailable":blocked});
	tree.close().unwrap();
	assert!(!Path::new(&format!("/proc/{pid}")).exists());
	assert!(lease.try_lock().is_ok());
	println!("{observed}");
}
#[test]
fn keeper_sigkill_has_no_collection_receipt_and_retains_unknown_custody() {
	let _subreaper = Subreaper::enter();
	let mut fixture = Fixture::new("import time;time.sleep(30)", Duration::from_secs(2), false);
	let ready = wait_file(
		&fixture.root.path().join("keeper-ready.json"),
		Duration::from_secs(1),
	);
	let kid = fixture.flight.as_ref().unwrap().pid;
	let pid = u32::try_from(ready["child"].as_u64().unwrap()).unwrap();
	let original = ExactChild::bind(pid, kid, ready["start_ticks"].as_u64().unwrap());
	fixture.flight.as_mut().unwrap().child.kill().unwrap();
	let mut f = fixture.flight.take().unwrap();
	let end = Instant::now() + Duration::from_secs(2);
	let error = loop {
		if let Err(error) = f.tick() {
			break error;
		}
		assert!(!f.collection_complete);
		assert!(Instant::now() < end);
		thread::sleep(Duration::from_millis(1));
	};
	assert!(f.reaped && !f.collection_complete);
	assert!(format!("{error:#}").contains("collection receipt"));
	assert_eq!(parent_pid(pid).unwrap(), std::process::id());
	assert!(
		!pidfd_exited(&original.fd).unwrap(),
		"actual child must still expose the failure window"
	);
	let id = format!("keeper-{}-{}", f.pid, f.start_ticks);
	retain(
		f,
		Arc::clone(&fixture.custody),
		"actual host keeper SIGKILL without receipt".into(),
	);
	assert!(pending(&fixture.custody).unwrap());
	assert!(!fixture.lease_available());
	// The outer test is now the kernel parent. This cleanup is not a production
	// collection receipt and cannot turn the retained UNKNOWN into success.
	original.kill_owned().unwrap();
	original.wait_owned().unwrap();
	let row = observations().into_iter().find(|row| row.id == id).unwrap();
	assert!(!row.collection_complete && !row.original_command_passed);
	assert!(pending(&fixture.custody).unwrap());
	assert!(!fixture.lease_available());
}
#[test]
fn keeper_entry_is_explicit_and_rejects_stdio_or_repeated_descriptors() {
	assert!(entry(&[std::ffi::OsString::from("normal-runtime")]).is_none());
	for tail in [vec![], vec!["0", "4", "5", "6"], vec!["4", "4", "5", "6"]] {
		let mut args = vec![std::ffi::OsString::from(ENTRY)];
		args.extend(tail.into_iter().map(std::ffi::OsString::from));
		assert!(entry(&args).unwrap().is_err());
	}
}

#[test]
fn business_child_never_inherits_the_original_global_admission_fd() {
	let fence = crate::mcp::runtime::android_scalar_effect_test_support::FenceFixture::new(
		"admitting",
		"v4",
	);
	let permit =
		crate::mcp::runtime::android_scalar_effect_test_support::actual_admission().unwrap();
	let path = serde_json::to_string(&fence.root.join(".owner.lock").to_string_lossy()).unwrap();
	let script=format!("import os,sys\ns=os.stat({path});n=0\nfor x in os.listdir('/proc/self/fd'):\n try:\n  t=os.fstat(int(x));n+=((t.st_dev,t.st_ino)==(s.st_dev,s.st_ino))\n except OSError: pass\nos.write(1,str(n).encode()+b'|'+sys.stdin.buffer.read())");
	let inherited = crate::mcp::runtime::effect_owner_fence::retain_owned_lock(&permit).unwrap();
	let mut fixture = with_effect_lock(inherited, || {
		Ok(Fixture::new(&script, Duration::from_secs(2), true))
	})
	.unwrap();
	drop(permit);
	wait_file(
		&fixture.root.path().join("keeper-ready.json"),
		Duration::from_secs(1),
	);
	let global_blocked = !fence.exclusive_available();
	fixture.release_barrier();
	let out = fixture.finish().unwrap();
	assert!(
		global_blocked,
		"keeper did not retain the original shared authority FD"
	);
	assert_eq!(out.stdout, b"0|finite-frame");
	assert!(out.stderr.is_empty());
	assert_eq!(out.returncode, 0);
	assert!(out.leader_reaped && out.original_group_empty && out.stdout_eof && out.stderr_eof);
	assert!(fixture.flight.as_ref().unwrap().collection_complete);
	assert!(fence.exclusive_available());
}

#[test]
fn controller_sigkill_retains_global_effect_fence_until_original_child_is_collected() {
	if let Some(root) = std::env::var_os(DEATH_ENV) {
		let root = PathBuf::from(root);
		assert_eq!(root.canonicalize().unwrap(), root);
		let _fence =
			crate::mcp::runtime::android_scalar_effect_test_support::FenceFixture::for_subprocess(
				&root,
			);
		let permit =
			crate::mcp::runtime::android_scalar_effect_test_support::actual_admission().unwrap();
		let custody = super::super::tests::controller_custody(&root);
		let now = Instant::now();
		let request = CommandRequest {
			args: vec![
				"-I".into(),
				"-S".into(),
				"-c".into(),
				"import time;time.sleep(30)".into(),
			],
			input: Vec::new(),
			role: Role::Prerequisite,
			work_deadline: now + Duration::from_secs(5),
			hard_deadline: now + Duration::from_secs(8),
		};
		let cancel = AtomicBool::new(false);
		let limits = Limits {
			deadline: now + Duration::from_secs(9),
			cancelled: &cancel,
		};
		let inherited =
			crate::mcp::runtime::effect_owner_fence::retain_owned_lock(&permit).unwrap();
		let keeper = with_effect_lock(inherited, || {
			let mut packet = Packet::new(&custody, &request, &limits)?;
			packet.host_fixture = true;
			packet.pause_before_collection = true;
			KeeperFlight::spawn_packet(&custody, packet, &request, &limits)
		})
		.unwrap();
		assert!(keeper.error.is_none());
		let _owner = AdbProcess {
			custody,
			pending: None,
			keeper: Some(keeper),
			faulted: false,
		};
		let ready = wait_file(&root.join("keeper-ready.json"), Duration::from_secs(2));
		publish(&root,"controller-ready.json",&serde_json::json!({"controller":std::process::id(),"keeper":ready["keeper"],"child":ready["child"]})).unwrap();
		loop {
			thread::sleep(Duration::from_millis(5));
		}
	}
	let root = tempfile::tempdir().unwrap();
	std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let _subreaper = Subreaper::enter();
	let mut tree = DeathTree {
		parent: None,
		keeper: None,
		original: None,
		root: root.path().to_path_buf(),
	};
	let out = OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(root.path().join("controller.stdout"))
		.unwrap();
	let err = OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(root.path().join("controller.stderr"))
		.unwrap();
	let parent = Command::new(std::env::current_exe().unwrap())
		.args([
			"--exact",
			&test_name(
				"controller_sigkill_retains_global_effect_fence_until_original_child_is_collected",
			),
			"--nocapture",
			"--test-threads",
			"1",
		])
		.env_clear()
		.env("PATH", "/usr/bin:/bin")
		.env(DEATH_ENV, root.path())
		.stdin(Stdio::null())
		.stdout(Stdio::from(out))
		.stderr(Stdio::from(err))
		.spawn()
		.unwrap();
	let parent_id = parent.id();
	tree.parent = Some(parent);
	let a = wait_file(
		&root.path().join("controller-ready.json"),
		Duration::from_secs(3),
	);
	assert_eq!(a["controller"], parent_id);
	let ready = wait_file(
		&root.path().join("keeper-ready.json"),
		Duration::from_secs(1),
	);
	let kid = u32::try_from(ready["keeper"].as_u64().unwrap()).unwrap();
	let pid = u32::try_from(ready["child"].as_u64().unwrap()).unwrap();
	tree.keeper = Some(ExactChild::bind(
		kid,
		parent_id,
		ready["keeper_start"].as_u64().unwrap(),
	));
	tree.original = Some(ExactChild::bind(
		pid,
		kid,
		ready["start_ticks"].as_u64().unwrap(),
	));
	assert!(!pidfd_exited(&tree.original.as_ref().unwrap().fd).unwrap());
	let lease = OpenOptions::new()
		.read(true)
		.write(true)
		.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
		.open(root.path().join("controller-device.lock"))
		.unwrap();
	assert!(lease.try_lock().is_err());
	let effect = OpenOptions::new()
		.read(true)
		.write(true)
		.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
		.open(root.path().join("global-effect/.owner.lock"))
		.unwrap();
	assert!(!crate::mcp::runtime::android_scalar_effect_test_support::exclusive(&effect));
	let mut parent = tree.parent.take().unwrap();
	parent.kill().unwrap();
	assert_eq!(parent.wait().unwrap().signal(), Some(libc::SIGKILL));
	wait_file(
		&root.path().join("keeper-unreaped.json"),
		Duration::from_secs(2),
	);
	assert_eq!(proc_stat(pid).unwrap().0, 'Z');
	assert_eq!(parent_pid(pid).unwrap(), kid);
	assert_eq!(parent_pid(kid).unwrap(), std::process::id());
	assert!(!pidfd_exited(&tree.keeper.as_ref().unwrap().fd).unwrap());
	let blocked = lease.try_lock().is_err();
	let global_blocked =
		!crate::mcp::runtime::android_scalar_effect_test_support::exclusive(&effect);
	assert!(
		global_blocked,
		"controller death released global admission before exact keeper collection"
	);
	assert!(
		blocked,
		"parent SIGKILL must not release the lease while the keeper has an unreaped original child"
	);
	let observed = serde_json::json!({"controller_killed":true,"direct_keeper_alive":true,"original_child_unreaped":true,"lease_still_unavailable":blocked,"global_fence_still_unavailable":global_blocked});
	tree.close().unwrap();
	assert!(!Path::new(&format!("/proc/{pid}")).exists());
	assert!(lease.try_lock().is_ok());
	assert!(crate::mcp::runtime::android_scalar_effect_test_support::exclusive(&effect));
	println!("{observed}");
}
