// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Original-child admission, cancellation and shutdown regressions; no SSH server.
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Condvar;
use tokio::task::JoinHandle;

#[path = "ssh_direct_entry_tests.rs"]
mod entry_tests;

#[derive(Default)]
pub(super) struct Hooks {
	pub spawned: AtomicU64,
	pub last_spawned_pid: AtomicU64,
	pub after_commit: Mutex<Option<Arc<Gate>>>,
	pub panic_after_registration: AtomicBool,
	pub child: Mutex<Option<ChildHooks>>,
}

#[derive(Default)]
pub(super) struct ChildHooks {
	pub before_reap: Mutex<Option<Arc<Gate>>>,
	pub unconfirmed_wait: bool,
}

#[derive(Default)]
pub(super) struct Gate {
	reached: AtomicBool,
	released: Mutex<bool>,
	changed: Condvar,
}
impl Gate {
	pub fn block(&self) {
		self.reached.store(true, Ordering::Release);
		let mut released = self.released.lock().unwrap();
		while !*released {
			released = self.changed.wait(released).unwrap();
		}
	}
	fn release(&self) {
		*self.released.lock().unwrap() = true;
		self.changed.notify_all();
	}
}
struct ReleaseGate(Arc<Gate>);
impl Drop for ReleaseGate {
	fn drop(&mut self) {
		self.0.release();
	}
}

struct Owner(Arc<Proxy>);
impl Owner {
	fn new() -> Self {
		Self(Proxy::start().unwrap())
	}
	async fn finish(&self) {
		tokio::time::timeout(Duration::from_secs(5), self.0.shutdown())
			.await
			.unwrap()
			.unwrap();
		assert!(self.0.core.children.lock().unwrap().is_empty());
	}
}
impl Drop for Owner {
	fn drop(&mut self) {
		self.0.core.freeze();
		// Panic cleanup also owns and joins this test's original owner thread.
		let thread = { self.0.join.state.lock().unwrap().thread.take() };
		if let Some(thread) = thread {
			let result = thread
				.join()
				.map_err(|_| "test owner thread panicked".to_owned())
				.and_then(|value| value.map_err(|error| format!("{error:#}")));
			let mut state = self.0.join.state.lock().unwrap();
			state.started = true;
			state.finished = Some(result);
			self.0.join.done.notify_waiters();
		}
	}
}

struct Fixture(tempfile::TempDir);
impl Fixture {
	fn new() -> Self {
		let directory = tempfile::tempdir().unwrap();
		std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
		Self(directory)
	}
	fn ready(&self, slot: usize) -> PathBuf {
		self.0.path().join(format!("ready-{slot}"))
	}
	fn release(&self, slot: usize) {
		std::fs::write(self.0.path().join(format!("release-{slot}")), b"release\n").unwrap();
	}
	fn command(&self, slot: usize) -> Command {
		let mut command = Command::new("python3");
		command
			.args([
				"-I",
				"-S",
				"-c",
				r#"
import fcntl, os, pathlib, sys, time
root = pathlib.Path(sys.argv[1]); slot = sys.argv[2]
def event(kind):
    fd = os.open(root / 'events', os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, ('%s %s %d\n' % (kind, slot, os.getpid())).encode())
    finally:
        os.close(fd)
event('start')
fd = os.open(root / ('ready-' + slot), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, str(os.getpid()).encode()); os.close(fd)
until = time.monotonic() + 8
while not (root / ('release-' + slot)).exists():
    if time.monotonic() >= until:
        raise RuntimeError('test release not received')
    time.sleep(.002)
value = sys.stdin.buffer.read()
sys.stdout.buffer.write(value); sys.stdout.buffer.flush()
sys.stderr.write('stderr-' + slot + '\n'); sys.stderr.flush()
event('end')
"#,
			])
			.arg(self.0.path())
			.arg(slot.to_string());
		pipes(&mut command);
		command
	}
	fn event_peak(&self) -> usize {
		let raw = std::fs::read_to_string(self.0.path().join("events")).unwrap();
		let mut active = 0usize;
		let mut peak = 0;
		for line in raw.lines() {
			match line.split_whitespace().next().unwrap() {
				"start" => {
					active += 1;
					peak = peak.max(active);
				}
				"end" => {
					active = active.checked_sub(1).unwrap();
				}
				other => panic!("unexpected event {other}"),
			}
		}
		assert_eq!(active, 0);
		peak
	}
}

fn pipes(command: &mut Command) {
	command
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.kill_on_drop(true);
}

async fn until(mut ready: impl FnMut() -> bool) {
	tokio::time::timeout(Duration::from_secs(5), async {
		while !ready() {
			tokio::time::sleep(Duration::from_millis(1)).await;
		}
	})
	.await
	.unwrap();
}

fn submit(
	owner: &Owner,
	fixture: &Fixture,
	target: &str,
	slot: usize,
) -> JoinHandle<Result<Output>> {
	let owner = owner.0.clone();
	let command = fixture.command(slot);
	let target = target.to_owned();
	tokio::spawn(async move {
		owner
			.capture(
				&target,
				command,
				format!("input-{slot}").as_bytes(),
				Instant::now() + Duration::from_secs(10),
			)
			.await
	})
}

async fn finish_call(task: JoinHandle<Result<Output>>, slot: usize) {
	let output = tokio::time::timeout(Duration::from_secs(5), task)
		.await
		.unwrap()
		.unwrap()
		.unwrap();
	assert!(output.status.success());
	assert_eq!(output.stdout, format!("input-{slot}").as_bytes());
	assert_eq!(output.stderr, format!("stderr-{slot}\n").as_bytes());
}

async fn reply(receive: oneshot::Receiver<Result<Output>>) -> Result<Output> {
	tokio::time::timeout(Duration::from_secs(5), receive)
		.await
		.unwrap()
		.unwrap()
}

async fn idle(owner: &Owner) {
	until(|| owner.0.core.children.lock().unwrap().is_empty()).await;
}

#[tokio::test]
async fn independent_same_target_calls_exceed_all_previous_caps_and_finish_once() {
	let owner = Owner::new();
	let fixture = Fixture::new();
	let count = 32;
	let tasks: Vec<_> = (0..count)
		.map(|slot| submit(&owner, &fixture, "same-target", slot))
		.collect();
	until(|| (0..count).all(|slot| fixture.ready(slot).exists())).await;
	assert_eq!(owner.0.core.children.lock().unwrap().len(), count);
	for slot in 0..count {
		fixture.release(slot);
	}
	for (slot, task) in tasks.into_iter().enumerate() {
		finish_call(task, slot).await;
	}
	assert_eq!(
		owner.0.core.hooks.spawned.load(Ordering::Acquire),
		count as u64
	);
	assert_eq!(fixture.event_peak(), count);
	owner.finish().await;
}

#[tokio::test]
async fn slow_target_does_not_block_other_targets_or_new_same_target_work() {
	let owner = Owner::new();
	let fixture = Fixture::new();
	let tasks: Vec<_> = (0..20)
		.map(|slot| submit(&owner, &fixture, "slow-target", slot))
		.collect();
	until(|| (0..20).all(|slot| fixture.ready(slot).exists())).await;
	for (slot, target) in [(20, "other-target"), (21, "slow-target")] {
		fixture.release(slot);
		finish_call(submit(&owner, &fixture, target, slot), slot).await;
	}
	for slot in 0..20 {
		fixture.release(slot);
	}
	for (slot, task) in tasks.into_iter().enumerate() {
		finish_call(task, slot).await;
	}
	owner.finish().await;
}

async fn queued_request(
	_owner: &Owner,
	fixture: &Fixture,
	slot: usize,
	deadline: Instant,
) -> (
	Request,
	Arc<Cancellation>,
	oneshot::Receiver<Result<Output>>,
) {
	let cancel = Cancellation::new();
	let (reply, receive) = oneshot::channel();
	(
		Request {
			target: "host".into(),
			command: fixture.command(slot),
			input: vec![],
			deadline,
			cancel: cancel.clone(),
			reply,
			entry: None,
		},
		cancel,
		receive,
	)
}

#[tokio::test]
async fn queued_cancel_and_expired_deadline_are_refused_at_the_submission_boundary() {
	let owner = Owner::new();
	let fixture = Fixture::new();
	let (request, cancel, receive) =
		queued_request(&owner, &fixture, 0, Instant::now() + Duration::from_secs(5)).await;
	cancel.cancel();
	assert!(owner.0.sender.send(request).is_ok());
	assert!(reply(receive).await.is_err());
	let (request, _, receive) = queued_request(
		&owner,
		&fixture,
		1,
		Instant::now() - Duration::from_millis(1),
	)
	.await;
	assert!(owner.0.sender.send(request).is_ok());
	assert!(reply(receive).await.is_err());
	assert!(!fixture.ready(0).exists() && !fixture.ready(1).exists());
	assert_eq!(owner.0.core.hooks.spawned.load(Ordering::Acquire), 0);
	idle(&owner).await;
	owner.finish().await;
}

#[tokio::test]
async fn cancellation_that_wins_before_commit_prevents_the_original_spawn() {
	let owner = Owner::new();
	let fixture = Fixture::new();
	let (request, cancel, receive) =
		queued_request(&owner, &fixture, 0, Instant::now() + Duration::from_secs(5)).await;
	{
		let _gate = owner.0.core.accepting.lock().unwrap();
		assert!(owner.0.sender.send(request).is_ok());
		cancel.cancel();
		assert_eq!(cancel.phase.load(Ordering::Acquire), CANCELLED);
	}
	assert!(reply(receive).await.is_err());
	assert!(!fixture.ready(0).exists());
	assert_eq!(owner.0.core.hooks.spawned.load(Ordering::Acquire), 0);
	owner.finish().await;
}

#[tokio::test]
async fn committed_then_cancelled_attempt_keeps_original_attempt_through_actual_reap() {
	let owner = Owner::new();
	let fixture = Fixture::new();
	let gate = Arc::new(Gate::default());
	let _release = ReleaseGate(gate.clone());
	*owner.0.core.hooks.after_commit.lock().unwrap() = Some(gate.clone());
	let (request, cancel, receive) =
		queued_request(&owner, &fixture, 0, Instant::now() + Duration::from_secs(5)).await;
	assert!(owner.0.sender.send(request).is_ok());
	until(|| gate.reached.load(Ordering::Acquire)).await;
	assert_eq!(cancel.phase.load(Ordering::Acquire), COMMITTED);
	cancel.cancel();
	assert_eq!(cancel.phase.load(Ordering::Acquire), COMMITTED);

	gate.release();
	assert!(reply(receive).await.is_err());
	idle(&owner).await;
	assert_eq!(owner.0.core.hooks.spawned.load(Ordering::Acquire), 1);
	owner.finish().await;
}

#[tokio::test]
async fn running_caller_cancellation_retains_original_child_until_reap() {
	let owner = Owner::new();
	let fixture = Fixture::new();
	let gate = Arc::new(Gate::default());
	let _release = ReleaseGate(gate.clone());
	*owner.0.core.hooks.child.lock().unwrap() = Some(ChildHooks {
		before_reap: Mutex::new(Some(gate.clone())),
		unconfirmed_wait: false,
	});
	let call = submit(&owner, &fixture, "host", 0);
	until(|| fixture.ready(0).exists()).await;
	call.abort();
	assert!(call.await.unwrap_err().is_cancelled());
	until(|| gate.reached.load(Ordering::Acquire)).await;
	assert_eq!(owner.0.core.children.lock().unwrap().len(), 1);
	gate.release();
	idle(&owner).await;
	owner.finish().await;
}

#[tokio::test]
async fn running_deadline_keeps_original_child_cleanup_outside_the_expired_caller() {
	let owner = Owner::new();
	let fixture = Fixture::new();
	let command = fixture.command(0);
	let capture = owner.0.capture(
		"host",
		command,
		b"input",
		Instant::now() + Duration::from_millis(250),
	);
	let error = capture.await.unwrap_err();
	assert!(format!("{error:#}").contains("deadline"));
	idle(&owner).await;
	owner.finish().await;
}

#[tokio::test]
async fn spawn_and_pipe_preparation_errors_never_leave_an_unowned_original_child() {
	let owner = Owner::new();
	let mut command = Command::new("/hepta-test-missing-ssh-executable");
	pipes(&mut command);
	assert!(owner
		.0
		.capture(
			"host",
			command,
			b"",
			Instant::now() + Duration::from_secs(5)
		)
		.await
		.is_err());
	let fixture = Fixture::new();
	let mut command = fixture.command(0);
	command.stdout(Stdio::null());
	assert!(owner
		.0
		.capture(
			"host",
			command,
			b"",
			Instant::now() + Duration::from_secs(5)
		)
		.await
		.unwrap_err()
		.to_string()
		.contains("missing SSH stdout"));
	idle(&owner).await;
	owner.finish().await;
}

#[tokio::test]
async fn response_capture_limit_error_reaps_the_original_child_before_reply() {
	let owner = Owner::new();
	let mut command = Command::new("python3");
	command.args(["-I", "-S", "-c", "import sys,time;sys.stdout.buffer.write(b'x'*(8*1024*1024+1));sys.stdout.flush();time.sleep(5)"]);
	pipes(&mut command);
	let error = owner
		.0
		.capture(
			"host",
			command,
			b"",
			Instant::now() + Duration::from_secs(5),
		)
		.await
		.unwrap_err();
	assert!(format!("{error:#}").contains("8 MiB"));

	owner.finish().await;
}

#[tokio::test]
async fn original_nonzero_exit_and_both_streams_are_preserved_without_retry() {
	let owner = Owner::new();
	let mut command = Command::new("python3");
	command.args([
		"-I",
		"-S",
		"-c",
		"import sys;sys.stdout.write('out');sys.stderr.write('err');sys.exit(7)",
	]);
	pipes(&mut command);
	let output = owner
		.0
		.capture(
			"host",
			command,
			b"",
			Instant::now() + Duration::from_secs(5),
		)
		.await
		.unwrap();
	assert_eq!(output.status.code(), Some(7));
	assert_eq!(output.stdout, b"out");
	assert_eq!(output.stderr, b"err");
	assert_eq!(owner.0.core.sequence.load(Ordering::Relaxed), 2);
	owner.finish().await;
}

#[tokio::test]
async fn owner_unwind_reaps_registered_child_and_failed_shutdown_is_persistent() {
	let owner = Owner::new();
	let fixture = Fixture::new();
	owner
		.0
		.core
		.hooks
		.panic_after_registration
		.store(true, Ordering::Release);
	assert!(owner
		.0
		.capture(
			"host",
			fixture.command(0),
			b"",
			Instant::now() + Duration::from_secs(5)
		)
		.await
		.is_err());
	assert!(owner.0.shutdown().await.is_err());
	assert!(owner.0.shutdown().await.is_err());
	assert!(owner.0.core.children.lock().unwrap().is_empty());
}

#[tokio::test]
async fn cancelled_shutdown_waiter_cannot_replace_pending_join_with_success() {
	let owner = Owner::new();
	let fixture = Fixture::new();
	let gate = Arc::new(Gate::default());
	let _release = ReleaseGate(gate.clone());
	*owner.0.core.hooks.child.lock().unwrap() = Some(ChildHooks {
		before_reap: Mutex::new(Some(gate.clone())),
		unconfirmed_wait: false,
	});
	let call = submit(&owner, &fixture, "host", 0);
	until(|| fixture.ready(0).exists()).await;
	let proxy = owner.0.clone();
	let first = tokio::spawn(async move { proxy.shutdown().await });
	until(|| gate.reached.load(Ordering::Acquire) && owner.0.join.state.lock().unwrap().started)
		.await;
	first.abort();
	assert!(first.await.unwrap_err().is_cancelled());
	let second = owner.0.shutdown();
	tokio::pin!(second);
	std::future::poll_fn(|context| {
		assert!(std::future::Future::poll(second.as_mut(), context).is_pending());
		std::task::Poll::Ready(())
	})
	.await;
	assert!(owner.0.join.state.lock().unwrap().finished.is_none());
	gate.release();
	second.await.unwrap();
	assert!(call.await.unwrap().is_err());
	assert!(matches!(
		owner.0.join.state.lock().unwrap().finished.as_ref(),
		Some(Ok(()))
	));
	owner.finish().await;
}

#[tokio::test]
async fn unconfirmed_wait_quarantines_original_child_and_never_reports_shutdown_success() {
	let owner = Owner::new();
	let fixture = Fixture::new();
	fixture.release(0);
	*owner.0.core.hooks.child.lock().unwrap() = Some(ChildHooks {
		before_reap: Mutex::new(None),
		unconfirmed_wait: true,
	});
	assert!(owner
		.0
		.capture(
			"host",
			fixture.command(0),
			b"",
			Instant::now() + Duration::from_secs(5)
		)
		.await
		.is_err());
	assert!(owner.0.shutdown().await.is_err());
	assert!(owner.0.shutdown().await.is_err());
	assert_eq!(owner.0.core.children.lock().unwrap().len(), 1);

	assert!(owner
		.0
		.capture(
			"host",
			fixture.command(1),
			b"",
			Instant::now() + Duration::from_secs(1)
		)
		.await
		.is_err());
	assert!(!fixture.ready(1).exists());
	// The injected fault hid a real successful wait from the owner state. Use
	// that original Child's cached status only to leave the test itself clean;
	// admission remains frozen and the persisted shutdown outcome stays failed.
	let original = owner
		.0
		.core
		.children
		.lock()
		.unwrap()
		.values()
		.next()
		.unwrap()
		.clone();
	original.state.lock().await.wait_failed = false;
	original.stop_and_reap().await.unwrap();
	owner.0.core.release(&original).await.unwrap();
	drop(original);
	assert!(owner.0.shutdown().await.is_err());
}

#[test]
fn caller_runtime_shutdown_does_not_retire_the_original_child_owner() {
	let owner = Owner::new();
	let fixture = Fixture::new();
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap();
	let call = {
		let _entered = runtime.enter();
		submit(&owner, &fixture, "host", 0)
	};
	runtime.block_on(until(|| fixture.ready(0).exists()));
	drop(runtime);
	drop(call);
	let joining = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap();
	joining.block_on(async {
		idle(&owner).await;
		owner.finish().await;
	});
}

#[tokio::test]
async fn freeze_refuses_uncommitted_work_and_joins_all_original_children() {
	let owner = Owner::new();
	let fixture = Fixture::new();
	let first = submit(&owner, &fixture, "host", 0);
	let second = submit(&owner, &fixture, "host", 1);
	until(|| fixture.ready(0).exists() && fixture.ready(1).exists()).await;
	let (request, _, receive) =
		queued_request(&owner, &fixture, 2, Instant::now() + Duration::from_secs(5)).await;
	owner.0.core.freeze();
	let _ = owner.0.sender.send(request);
	assert!(first.await.unwrap().is_err());
	assert!(second.await.unwrap().is_err());
	let refused = tokio::time::timeout(Duration::from_secs(5), receive)
		.await
		.expect("frozen owner retained the queued reply");
	assert!(!matches!(refused, Ok(Ok(_))));
	owner.finish().await;
	assert!(!fixture.ready(2).exists());
	assert_eq!(owner.0.core.hooks.spawned.load(Ordering::Acquire), 2);
}

async fn queued_refusals_outlive_owner_stop(panic_after_registration: bool) {
	let owner = Owner::new();
	let fixture = Fixture::new();
	let gate = Arc::new(Gate::default());
	let _release = ReleaseGate(gate.clone());
	*owner.0.core.hooks.after_commit.lock().unwrap() = Some(gate.clone());
	let first = submit(&owner, &fixture, "host", 0);
	until(|| gate.reached.load(Ordering::Acquire)).await;

	let entered = Arc::new(AtomicU64::new(0));
	let mut queued = Vec::new();
	for slot in 1..=8 {
		let (mut request, cancel, receive) = queued_request(
			&owner,
			&fixture,
			slot,
			Instant::now() + Duration::from_secs(5),
		)
		.await;
		let entry_count = entered.clone();
		request.entry = Some(Box::new(move || {
			entry_count.fetch_add(1, Ordering::AcqRel);
			Ok(Box::new(()))
		}));
		assert!(owner.0.sender.send(request).is_ok());
		queued.push((cancel, receive));
	}
	if panic_after_registration {
		owner
			.0
			.core
			.hooks
			.panic_after_registration
			.store(true, Ordering::Release);
	} else {
		owner.0.core.freeze();
	}
	gate.release();
	assert!(tokio::time::timeout(Duration::from_secs(5), first)
		.await
		.unwrap()
		.unwrap()
		.is_err());
	for (cancel, receive) in queued {
		let result = tokio::time::timeout(Duration::from_secs(5), receive)
			.await
			.expect("owner retired with a pending queued reply")
			.expect("owner discarded a queued reply without a no-child refusal");
		let error = result.expect_err("frozen owner admitted queued work");
		assert!(
			format!("{error:#}").contains("admission frozen; no child submitted"),
			"queued request lost its definitive refusal: {error:#}"
		);
		assert_eq!(cancel.phase.load(Ordering::Acquire), CANCELLED);
	}
	if panic_after_registration {
		let error = tokio::time::timeout(Duration::from_secs(5), owner.0.shutdown())
			.await
			.unwrap()
			.expect_err("owner panic became a successful shutdown");
		assert!(format!("{error:#}").contains("panicked"));
		assert!(owner.0.core.children.lock().unwrap().is_empty());
	} else {
		owner.finish().await;
	}
	assert!(owner.0.sender.is_closed());
	assert_eq!(entered.load(Ordering::Acquire), 0);
	assert_eq!(owner.0.core.hooks.spawned.load(Ordering::Acquire), 1);
	for slot in 1..=8 {
		assert!(!fixture.ready(slot).exists());
	}
}

#[tokio::test]
async fn freeze_returns_definitive_refusals_for_queued_requests() {
	queued_refusals_outlive_owner_stop(false).await;
}

#[tokio::test]
async fn actor_panic_returns_definitive_refusals_for_queued_requests() {
	queued_refusals_outlive_owner_stop(true).await;
}

// The independent driver owns both wait receipts. Its subreaper setting is
// process-local; neither the main test process nor concurrent tests acquire it.
#[cfg(target_os = "linux")]
const PARENT_DEATH_DRIVER: &str = r#"
import ctypes, json, os, pathlib, signal, subprocess, sys, tempfile, time

libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
    raise OSError(ctypes.get_errno(), 'fixture subreaper setup failed')
if not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal'):
    raise RuntimeError('fixture requires atomic original-process signalling')

def birth(pid):
    fields = pathlib.Path('/proc/%d/stat' % pid).read_text().rsplit(') ', 1)[1].split()
    return fields[0], int(fields[1]), int(fields[19])

def wait_owned(pid, seconds):
    until = time.monotonic() + seconds
    while True:
        waited, status = os.waitpid(pid, os.WNOHANG)
        if waited == pid:
            return status
        if waited != 0 or time.monotonic() >= until:
            raise TimeoutError('original child did not exit within fixture deadline')
        time.sleep(.005)

with tempfile.TemporaryDirectory(prefix='hepta-direct-parent-death-') as raw:
    root = pathlib.Path(raw)
    nonce = os.urandom(16).hex()
    env = dict(os.environ, HEPTA_DIRECT_PDEATH_ROOT=raw,
               HEPTA_DIRECT_PDEATH_NONCE=nonce,
               HEPTA_DIRECT_PDEATH_PARENT=str(os.getpid()))
    controller = None
    controller_fd = child_fd = None
    child_pid = None
    controller_reaped = child_reaped = False
    report = None
    try:
        original_started = time.monotonic()
        controller = subprocess.Popen(
            [sys.argv[1], '--exact',
             'mcp::runtime::ssh::direct::tests::linux_parent_death_helper',
             '--nocapture', '--test-threads=1'],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=env, start_new_session=True)
        controller_fd = os.pidfd_open(controller.pid, 0)
        ready = root / 'controller-ready.json'
        until = time.monotonic() + 10
        while not ready.exists():
            if os.waitid(os.P_PID, controller.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                raise RuntimeError('controller exited before original child readiness')
            if time.monotonic() >= until:
                raise TimeoutError('controller did not publish fixture readiness')
            time.sleep(.005)
        value = json.loads(ready.read_text())
        assert value['nonce'] == nonce
        assert value['controller_pid'] == controller.pid
        assert value['driver_pid'] == os.getpid()
        child_pid = value['child_pid']
        assert type(child_pid) is int and child_pid > 1 and child_pid != controller.pid
        child_fd = os.pidfd_open(child_pid, 0)
        state, parent, ticks = birth(child_pid)
        assert state != 'Z' and parent == controller.pid and ticks == value['child_birth']
        assert os.waitid(os.P_PID, controller.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None
        assert time.monotonic() - original_started < 10
        started = time.monotonic()
        # Only the controller is signalled during the proof. The quiet child
        # ignores stdin EOF and has a 30-second backstop, never a 3-second exit.
        signal.pidfd_send_signal(controller_fd, signal.SIGKILL, None, 0)
        controller_status = wait_owned(controller.pid, 3)
        controller_reaped = True
        controller.returncode = os.waitstatus_to_exitcode(controller_status)
        assert os.WIFSIGNALED(controller_status) and os.WTERMSIG(controller_status) == signal.SIGKILL
        child_status = wait_owned(child_pid, max(0, 3 - (time.monotonic() - started)))
        child_reaped = True
        elapsed = time.monotonic() - started
        assert os.WIFSIGNALED(child_status) and os.WTERMSIG(child_status) == signal.SIGKILL
        assert elapsed < 3
        assert time.monotonic() - original_started < 15
        report = {'controller_status': controller_status, 'child_status': child_status,
                  'child_reaped': True, 'elapsed_seconds': elapsed,
                  'proof_child_signal_submitted': False}
    finally:
        if controller is not None and not controller_reaped:
            # The original unreaped group leader pins this PGID. This failure
            # cleanup precedes its wait; it can never count as PDEATH evidence.
            try:
                os.killpg(controller.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            controller_status = wait_owned(controller.pid, 3)
            controller_reaped = True
            controller.returncode = os.waitstatus_to_exitcode(controller_status)
        if child_fd is not None and not child_reaped:
            try:
                signal.pidfd_send_signal(child_fd, signal.SIGKILL, None, 0)
            except ProcessLookupError:
                pass
            wait_owned(child_pid, 3)
            child_reaped = True
        # A pre-readiness failure may leave one adopted fixture child whose
        # group was killed above. Reap only actual children, without PID guesses.
        if controller is not None:
            until = time.monotonic() + 3
            while True:
                try:
                    waited, status = os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    break
                if waited == 0:
                    if time.monotonic() >= until:
                        raise TimeoutError('fixture cleanup did not reap its adopted child')
                    time.sleep(.005)
            out, err = controller.communicate(timeout=3)
            if report is None:
                sys.stderr.buffer.write(out + err)
        for fd in (child_fd, controller_fd):
            if fd is not None:
                os.close(fd)
    print(json.dumps(report, sort_keys=True))
"#;

#[cfg(target_os = "linux")]
#[test]
fn controller_sigkill_terminates_the_original_direct_transport_child() {
	let output = std::process::Command::new("python3")
		.args(["-I", "-S", "-c", PARENT_DEATH_DRIVER])
		.arg(std::env::current_exe().unwrap())
		.output()
		.unwrap();
	assert!(
		output.status.success(),
		"driver stdout: {}\ndriver stderr: {}",
		String::from_utf8_lossy(&output.stdout),
		String::from_utf8_lossy(&output.stderr)
	);
	let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
	assert_eq!(report["child_reaped"], true);
	assert_eq!(report["proof_child_signal_submitted"], false);
	assert_eq!(report["child_status"], libc::SIGKILL);
	assert_eq!(report["controller_status"], libc::SIGKILL);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_parent_death_helper() {
	let Ok(root) = std::env::var("HEPTA_DIRECT_PDEATH_ROOT") else {
		return;
	};
	let root = PathBuf::from(root);
	let nonce = std::env::var("HEPTA_DIRECT_PDEATH_NONCE").unwrap();
	let parent: u32 = std::env::var("HEPTA_DIRECT_PDEATH_PARENT")
		.unwrap()
		.parse()
		.unwrap();
	// A qualification timeout can kill the driver process group. This helper
	// has a private session, so bind it to the driver before spawning its child.
	assert_eq!(
		unsafe {
			libc::prctl(
				libc::PR_SET_PDEATHSIG,
				libc::SIGKILL as libc::c_ulong,
				0 as libc::c_ulong,
				0 as libc::c_ulong,
				0 as libc::c_ulong,
			)
		},
		0
	);
	assert_eq!(unsafe { libc::getppid() } as u32, parent);
	let owner = Owner::new();
	let mut command = Command::new("python3");
	command
		.args([
			"-I",
			"-S",
			"-c",
			r#"
import json, os, pathlib, sys, time
root = pathlib.Path(sys.argv[1])
fields = pathlib.Path('/proc/self/stat').read_text().rsplit(') ', 1)[1].split()
value = {'child_pid': os.getpid(), 'child_birth': int(fields[19])}
temporary = root / 'child-ready.tmp'
temporary.write_text(json.dumps(value))
os.replace(temporary, root / 'child-ready.json')
time.sleep(30)
"#,
		])
		.arg(&root);
	pipes(&mut command);
	let proxy = owner.0.clone();
	let capture = tokio::spawn(async move {
		proxy
			.capture(
				"parent-death-fixture",
				command,
				b"",
				Instant::now() + Duration::from_secs(60),
			)
			.await
	});
	until(|| root.join("child-ready.json").exists()).await;
	let child: serde_json::Value = serde_json::from_slice(
		&tokio::fs::read(root.join("child-ready.json"))
			.await
			.unwrap(),
	)
	.unwrap();
	assert_eq!(owner.0.core.children.lock().unwrap().len(), 1);
	assert_eq!(
		owner.0.core.hooks.last_spawned_pid.load(Ordering::Acquire),
		child["child_pid"].as_u64().unwrap()
	);
	assert_eq!(owner.0.core.hooks.spawned.load(Ordering::Acquire), 1);
	let ready = serde_json::json!({
		"nonce": nonce, "controller_pid": std::process::id(), "driver_pid": parent,
		"child_pid": child["child_pid"], "child_birth": child["child_birth"]
	});
	tokio::fs::write(
		root.join("controller-ready.tmp"),
		serde_json::to_vec(&ready).unwrap(),
	)
	.await
	.unwrap();
	tokio::fs::rename(
		root.join("controller-ready.tmp"),
		root.join("controller-ready.json"),
	)
	.await
	.unwrap();
	let result = capture.await;
	owner.finish().await;
	panic!("controller helper reached its backstop without SIGKILL: {result:?}");
}
