// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::super::Activity;
use super::*;
use std::cell::Cell;
use std::future::Future;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::process::Command;
use tokio::sync::Mutex;

async fn fixture() -> (Arc<OwnedChild>, ProcessIdentity, Arc<Activity>) {
	let activity = Arc::new(Activity::default());
	let permit = Arc::new(activity.lease().unwrap());
	let child = Command::new("/usr/bin/cat")
		.stdin(Stdio::piped())
		.stdout(Stdio::null())
		.stderr(Stdio::null())
		.kill_on_drop(true)
		.spawn()
		.unwrap();
	let pid = child.id().unwrap();
	let descriptor = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
	assert!(descriptor >= 0);
	let owned = Arc::new(OwnedChild {
		id: 701,
		pid,
		pidfd: Some(unsafe { OwnedFd::from_raw_fd(descriptor as i32) }),
		identity: OnceLock::new(),
		approved: AtomicBool::new(false),
		child: Mutex::new(child),
		_leases: vec![permit],
	});
	// Only fixture preparation may wait for a real long-lived test executable.
	// The production helper below has no errno retry or generic readiness rule.
	let deadline = Instant::now() + Duration::from_secs(5);
	let identity = loop {
		if let Ok(identity) = process_identity(pid) {
			if identity.argv == b"/usr/bin/cat\0" {
				break identity;
			}
		}
		assert!(Instant::now() < deadline, "fixture identity unavailable");
		tokio::time::sleep(Duration::from_millis(2)).await;
	};
	assert_eq!(identity.uid, unsafe { libc::geteuid() });
	assert_eq!(activity.active(), 1);
	(owned, identity, activity)
}

async fn dispose(owned: Arc<OwnedChild>, activity: Arc<Activity>) {
	owned.stop(Duration::ZERO).await.unwrap();
	assert!(owned.terminal().await.unwrap());
	assert_eq!(
		activity.active(),
		1,
		"reaping alone must not release ownership"
	);
	drop(owned);
	assert_eq!(activity.active(), 0);
}

fn empty(identity: &ProcessIdentity) -> ProcessIdentity {
	let mut result = identity.clone();
	result.argv.clear();
	result
}

fn await_exited_without_reaping(owned: &OwnedChild) {
	let fd = owned.pidfd.as_ref().unwrap().as_raw_fd();
	let deadline = std::time::Instant::now() + Duration::from_secs(5);
	let mut polling = libc::pollfd {
		fd,
		events: libc::POLLIN,
		revents: 0,
	};
	loop {
		let remaining = deadline.saturating_duration_since(std::time::Instant::now());
		assert!(!remaining.is_zero(), "fixture exit observation deadline");
		let milliseconds = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
		let result = unsafe { libc::poll(&mut polling, 1, milliseconds) };
		if result < 0 {
			assert_eq!(
				std::io::Error::last_os_error().raw_os_error(),
				Some(libc::EINTR)
			);
			continue;
		}
		assert_eq!(result, 1);
		assert_ne!(polling.revents & libc::POLLIN, 0);
		break;
	}
	loop {
		assert!(
			std::time::Instant::now() < deadline,
			"fixture exit observation deadline"
		);
		let mut status = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
		let result = unsafe {
			libc::waitid(
				libc::P_PIDFD,
				fd as libc::id_t,
				status.as_mut_ptr(),
				libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
			)
		};
		if result < 0 {
			assert_eq!(
				std::io::Error::last_os_error().raw_os_error(),
				Some(libc::EINTR)
			);
			continue;
		}
		assert_eq!(result, 0);
		let status = unsafe { status.assume_init() };
		let pid = unsafe { status.si_pid() };
		if pid != 0 {
			assert_eq!(pid as u32, owned.pid);
			assert_eq!(status.si_code, libc::CLD_KILLED);
			assert_eq!(unsafe { status.si_status() }, libc::SIGKILL);
			break;
		}
		std::thread::sleep(
			Duration::from_millis(1)
				.min(deadline.saturating_duration_since(std::time::Instant::now())),
		);
	}
}

fn waiting<'a>(
	owned: &'a OwnedChild,
	anchor: &'a ProcessIdentity,
	expected: &'a ProcessIdentity,
	deadline: Instant,
	cancel: &'a CancellationToken,
	stop: &'a CancellationToken,
) -> Waiting<'a> {
	Waiting {
		owned,
		anchor,
		expected: &expected.argv,
		ssh_inode: (expected.dev, expected.ino),
		deadline,
		cancel,
		stop,
	}
}

#[tokio::test(flavor = "current_thread")]
async fn empty_argv_readiness_requires_exact_match_before_identity_is_stored() {
	let (owned, exact, activity) = fixture().await;
	let anchor = empty(&exact);
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let samples = Cell::new(0);
	let ready = waiting(
		&owned,
		&anchor,
		&exact,
		Instant::now() + Duration::from_secs(5),
		&cancel,
		&stop,
	)
	.run_with(|pid| {
		assert_eq!(pid, owned.pid);
		assert!(
			owned.child.try_lock().is_err(),
			"proc sampling must hold the original Child lock"
		);
		assert!(
			owned.identity.get().is_none(),
			"empty snapshots must not fill OnceLock"
		);
		samples.set(samples.get() + 1);
		Ok(if samples.get() == 1 {
			anchor.clone()
		} else {
			exact.clone()
		})
	})
	.await
	.unwrap();
	assert_eq!(samples.get(), 2);
	assert!(!ready.terminal);
	assert_eq!(ready.identity.as_ref(), Some(&exact));
	assert!(!owned.approved.load(Ordering::Acquire));
	assert!(owned.identity.get().is_none());
	owned.identity.set(ready.identity.unwrap()).unwrap();
	assert_eq!(owned.identity.get(), Some(&exact));
	dispose(owned, activity).await;
}

#[tokio::test(flavor = "current_thread")]
async fn empty_argv_readiness_serializes_reaping_and_never_reads_proc_after_terminal() {
	let (owned, exact, activity) = fixture().await;
	let anchor = empty(&exact);
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let probe = waiting(
		&owned,
		&anchor,
		&exact,
		Instant::now() + Duration::from_secs(5),
		&cancel,
		&stop,
	);
	let samples = Cell::new(0);
	let mut child = owned.child.lock().await;
	let mut future = Box::pin(probe.run_with(|_| {
		samples.set(samples.get() + 1);
		panic!("a reaped Child must not be followed through its numeric PID")
	}));
	std::future::poll_fn(|context| {
		assert!(future.as_mut().poll(context).is_pending());
		std::task::Poll::Ready(())
	})
	.await;
	tokio::time::sleep(Duration::from_millis(3)).await;
	std::future::poll_fn(|context| {
		assert!(future.as_mut().poll(context).is_pending());
		std::task::Poll::Ready(())
	})
	.await;
	assert_eq!(samples.get(), 0);
	drop(child.stdin.take());
	assert!(
		timeout_at(Instant::now() + Duration::from_secs(5), child.wait())
			.await
			.unwrap()
			.unwrap()
			.success()
	);
	drop(child);
	let ready = future.await.unwrap();
	assert!(ready.terminal);
	assert!(ready.identity.is_none());
	assert_eq!(samples.get(), 0);
	assert!(owned.identity.get().is_none());
	assert!(!owned.approved.load(Ordering::Acquire));
	dispose(owned, activity).await;
}

#[tokio::test(flavor = "current_thread")]
async fn empty_argv_readiness_rejects_every_identity_contradiction_without_another_sample() {
	let (owned, exact, activity) = fixture().await;
	let anchor = empty(&exact);
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	for field in ["birth", "uid", "dev", "ino", "argv"] {
		let samples = Cell::new(0);
		let mut wrong = exact.clone();
		match field {
			"birth" => wrong.birth ^= 1,
			"uid" => wrong.uid ^= 1,
			"dev" => wrong.dev ^= 1,
			"ino" => wrong.ino ^= 1,
			_ => wrong.argv = b"unexpected-nonempty-argv\0".to_vec(),
		}
		let result = waiting(
			&owned,
			&anchor,
			&exact,
			Instant::now() + Duration::from_secs(5),
			&cancel,
			&stop,
		)
		.run_with(|_| {
			samples.set(samples.get() + 1);
			Ok(if samples.get() == 1 {
				wrong.clone()
			} else {
				exact.clone()
			})
		})
		.await;
		assert!(result.is_err(), "{field}");
		assert_eq!(
			samples.get(),
			1,
			"{field} must not be washed away by a later match"
		);
		assert!(owned.identity.get().is_none());
	}
	dispose(owned, activity).await;
}

#[tokio::test(flavor = "current_thread")]
async fn empty_argv_readiness_does_not_retry_any_proc_errno() {
	let (owned, exact, activity) = fixture().await;
	let anchor = empty(&exact);
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	for errno in [
		libc::ENOENT,
		libc::ESRCH,
		libc::EACCES,
		libc::EPERM,
		libc::EINTR,
		libc::EIO,
	] {
		let samples = Cell::new(0);
		let result = waiting(
			&owned,
			&anchor,
			&exact,
			Instant::now() + Duration::from_secs(5),
			&cancel,
			&stop,
		)
		.run_with(|_| {
			samples.set(samples.get() + 1);
			Err(std::io::Error::from_raw_os_error(errno).into())
		})
		.await;
		assert_eq!(
			result
				.err()
				.unwrap()
				.downcast_ref::<std::io::Error>()
				.unwrap()
				.raw_os_error(),
			Some(errno)
		);
		assert_eq!(samples.get(), 1);
	}
	dispose(owned, activity).await;
}

#[tokio::test(flavor = "current_thread")]
async fn empty_argv_readiness_checks_cancellation_after_an_otherwise_matching_observation() {
	let (owned, exact, activity) = fixture().await;
	let anchor = empty(&exact);
	for pool_stop in [false, true] {
		let cancel = CancellationToken::new();
		let stop = CancellationToken::new();
		let samples = Cell::new(0);
		let result = waiting(
			&owned,
			&anchor,
			&exact,
			Instant::now() + Duration::from_secs(5),
			&cancel,
			&stop,
		)
		.run_with(|_| {
			samples.set(samples.get() + 1);
			if pool_stop {
				stop.cancel();
			} else {
				cancel.cancel();
			}
			Ok(exact.clone())
		})
		.await;
		assert!(result.is_err());
		assert_eq!(samples.get(), 1);
		assert!(owned.identity.get().is_none());
		assert!(!owned.approved.load(Ordering::Acquire));
	}
	dispose(owned, activity).await;
}

#[tokio::test(flavor = "current_thread")]
async fn empty_argv_readiness_respects_original_deadline_and_retains_activity_until_reap() {
	let (owned, exact, activity) = fixture().await;
	let anchor = empty(&exact);
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let expired = waiting(&owned, &anchor, &exact, Instant::now(), &cancel, &stop)
		.run_with(|_| panic!("expired readiness cannot read a process"))
		.await;
	assert!(expired.is_err());
	let deadline = Instant::now() + Duration::from_millis(30);
	let unresolved = waiting(&owned, &anchor, &exact, deadline, &cancel, &stop)
		.run_with(|_| Ok(anchor.clone()))
		.await;
	assert!(unresolved.is_err());
	assert!(Instant::now() >= deadline);
	assert!(!owned.terminal().await.unwrap());
	assert_eq!(activity.active(), 1);
	assert!(owned.identity.get().is_none());
	dispose(owned, activity).await;
}

#[tokio::test(flavor = "current_thread")]
async fn empty_argv_readiness_requires_original_pidfd_and_exact_entry_identity() {
	let (mut owned, exact, activity) = fixture().await;
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	for field in ["uid", "ino", "argv"] {
		let mut anchor = empty(&exact);
		match field {
			"uid" => anchor.uid ^= 1,
			"ino" => anchor.ino ^= 1,
			_ => anchor.argv = b"not-empty\0".to_vec(),
		}
		let result = waiting(
			&owned,
			&anchor,
			&exact,
			Instant::now() + Duration::from_secs(5),
			&cancel,
			&stop,
		)
		.run_with(|_| panic!("incorrect entry must not start polling"))
		.await;
		assert!(result.is_err());
	}
	let pidfd = Arc::get_mut(&mut owned).unwrap().pidfd.take();
	let anchor = empty(&exact);
	let result = waiting(
		&owned,
		&anchor,
		&exact,
		Instant::now() + Duration::from_secs(5),
		&cancel,
		&stop,
	)
	.run_with(|_| panic!("missing original pidfd must not start polling"))
	.await;
	assert!(result.is_err());
	Arc::get_mut(&mut owned).unwrap().pidfd = pidfd;
	dispose(owned, activity).await;
}

#[tokio::test(flavor = "current_thread")]
async fn empty_argv_readiness_does_not_accept_a_late_matching_observation() {
	let (owned, exact, activity) = fixture().await;
	let anchor = empty(&exact);
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let deadline = Instant::now() + Duration::from_millis(300);
	let observed = Cell::new(false);
	let result = waiting(&owned, &anchor, &exact, deadline, &cancel, &stop)
		.run_with(|_| {
			observed.set(true);
			// Model the owner returning from a synchronous proc read after its
			// original deadline. The post-observation fence must still refuse.
			std::thread::sleep(
				deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(2),
			);
			Ok(exact.clone())
		})
		.await;
	assert!(observed.get());
	assert!(result.is_err());
	assert!(owned.identity.get().is_none());
	assert!(!owned.approved.load(Ordering::Acquire));
	dispose(owned, activity).await;
}

#[tokio::test(flavor = "current_thread")]
async fn empty_argv_readiness_rejects_a_mismatch_even_when_the_same_child_exits() {
	let (owned, exact, activity) = fixture().await;
	let anchor = empty(&exact);
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let mut wrong = exact.clone();
	wrong.argv = b"wrong-nonempty-argv\0".to_vec();
	let result = waiting(
		&owned,
		&anchor,
		&exact,
		Instant::now() + Duration::from_secs(10),
		&cancel,
		&stop,
	)
	.run_with(|_| {
		let fd = owned.pidfd.as_ref().unwrap().as_raw_fd();
		assert_eq!(
			unsafe {
				libc::syscall(
					libc::SYS_pidfd_send_signal,
					fd,
					libc::SIGKILL,
					std::ptr::null::<libc::siginfo_t>(),
					0,
				)
			},
			0
		);
		// Same pidfd, same lock, WNOWAIT: confirm exit without another reaper.
		await_exited_without_reaping(&owned);
		Ok(wrong.clone())
	})
	.await;
	assert!(
		result.is_err(),
		"terminal must not erase an observed identity mismatch"
	);
	assert!(owned.terminal().await.unwrap());
	assert!(owned.identity.get().is_none());
	assert!(!owned.approved.load(Ordering::Acquire));
	dispose(owned, activity).await;
}

fn missing_executable() -> anyhow::Error {
	executable_metadata_error(std::io::Error::from_raw_os_error(libc::ENOENT))
}

async fn empty_argv_exit_case(killed: bool) {
	let (owned, exact, activity) = fixture().await;
	let anchor = empty(&exact);
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let observed = Arc::new(tokio::sync::Notify::new());
	let finish = owned.clone();
	let release = observed.clone();
	let exit = tokio::spawn(async move {
		release.notified().await;
		let mut child = finish.child.lock().await;
		if killed {
			child.start_kill().unwrap();
		} else {
			drop(child.stdin.take());
		}
	});
	let samples = Cell::new(0);
	let result = waiting(
		&owned,
		&anchor,
		&exact,
		Instant::now() + Duration::from_secs(5),
		&cancel,
		&stop,
	)
	.run_with(|pid| {
		assert_eq!(pid, owned.pid);
		assert!(owned.child.try_lock().is_err());
		samples.set(samples.get() + 1);
		observed.notify_one();
		Err(missing_executable())
	})
	.await;
	exit.await.unwrap();
	let status = timeout_at(Instant::now() + Duration::from_secs(5), owned.wait())
		.await
		.unwrap()
		.unwrap();
	assert!(owned.identity.get().is_none());
	assert!(!owned.approved.load(Ordering::Acquire));
	assert_eq!(activity.active(), 1);
	dispose(owned, activity).await;
	assert_eq!(
		samples.get(),
		1,
		"terminal observation must not retry /proc"
	);
	assert_eq!(status.success(), !killed);
	let ready = result.expect("the original child must finish after its executable disappears");
	assert!(ready.terminal);
	assert!(
		ready.identity.is_none(),
		"a terminal receipt grants no live identity"
	);
}

#[tokio::test(flavor = "current_thread")]
async fn empty_argv_executable_enoent_observes_original_successful_terminal() {
	empty_argv_exit_case(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn empty_argv_executable_enoent_observes_original_failed_terminal() {
	empty_argv_exit_case(true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn empty_argv_executable_enoent_accepts_only_actual_owned_proc_exit() {
	let (owned, exact, activity) = fixture().await;
	let anchor = empty(&exact);
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let samples = Cell::new(0);
	let result = waiting(
		&owned,
		&anchor,
		&exact,
		Instant::now() + Duration::from_secs(5),
		&cancel,
		&stop,
	)
	.run_with(|pid| {
		assert_eq!(pid, owned.pid);
		assert!(owned.child.try_lock().is_err());
		samples.set(samples.get() + 1);
		assert_eq!(
			unsafe {
				libc::syscall(
					libc::SYS_pidfd_send_signal,
					owned.pidfd.as_ref().unwrap().as_raw_fd(),
					libc::SIGKILL,
					std::ptr::null::<libc::siginfo_t>(),
					0,
				)
			},
			0
		);
		// The kernel removes exe after the first try_wait saw a live child.
		// WNOWAIT keeps this exact unreaped Child's numeric PID unavailable.
		await_exited_without_reaping(&owned);
		let actual = process_identity(pid);
		assert!(actual
			.as_ref()
			.is_err_and(|error| error.is::<MissingExecutable>()));
		actual
	})
	.await;
	let terminal = owned.terminal().await.unwrap();
	assert!(owned.identity.get().is_none());
	assert!(!owned.approved.load(Ordering::Acquire));
	assert_eq!(activity.active(), 1);
	dispose(owned, activity).await;
	let ready = result.expect("the actual proc exit window must use original-child reaping");
	assert!(ready.terminal && terminal);
	assert!(ready.identity.is_none());
	assert_eq!(samples.get(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn empty_argv_executable_enoent_never_approves_a_live_child_at_deadline() {
	let (owned, exact, activity) = fixture().await;
	let anchor = empty(&exact);
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let deadline = Instant::now() + Duration::from_millis(35);
	let samples = Cell::new(0);
	let result = waiting(&owned, &anchor, &exact, deadline, &cancel, &stop)
		.run_with(|_| {
			samples.set(samples.get() + 1);
			Err(missing_executable())
		})
		.await;
	let observed_at = Instant::now();
	let live = !owned.terminal().await.unwrap();
	assert_eq!(activity.active(), 1);
	assert!(owned.identity.get().is_none());
	assert!(!owned.approved.load(Ordering::Acquire));
	dispose(owned, activity).await;
	assert!(result.is_err());
	assert!(
		live,
		"missing executable metadata is not a terminal receipt"
	);
	assert_eq!(samples.get(), 1);
	assert!(observed_at >= deadline);
	assert!(observed_at < deadline + Duration::from_secs(1));
}

#[tokio::test(flavor = "current_thread")]
async fn empty_argv_executable_enoent_obeys_original_cancellation_and_pool_stop() {
	for pool_stop in [false, true] {
		let (owned, exact, activity) = fixture().await;
		let anchor = empty(&exact);
		let cancel = CancellationToken::new();
		let stop = CancellationToken::new();
		let trigger = if pool_stop {
			stop.clone()
		} else {
			cancel.clone()
		};
		let observed = Arc::new(tokio::sync::Notify::new());
		let release = observed.clone();
		let cancel_task = tokio::spawn(async move {
			release.notified().await;
			trigger.cancel();
		});
		let samples = Cell::new(0);
		let started = Instant::now();
		let result = waiting(
			&owned,
			&anchor,
			&exact,
			started + Duration::from_secs(5),
			&cancel,
			&stop,
		)
		.run_with(|_| {
			samples.set(samples.get() + 1);
			observed.notify_one();
			Err(missing_executable())
		})
		.await;
		let cancelled_at_return = cancel.is_cancelled() || stop.is_cancelled();
		let elapsed = started.elapsed();
		cancel_task.await.unwrap();
		let live = !owned.terminal().await.unwrap();
		assert_eq!(activity.active(), 1);
		assert!(owned.identity.get().is_none());
		assert!(!owned.approved.load(Ordering::Acquire));
		dispose(owned, activity).await;
		assert!(result.is_err());
		assert!(
			cancelled_at_return,
			"the original terminal wait must observe its cancellation"
		);
		assert!(live);
		assert_eq!(samples.get(), 1);
		assert!(elapsed < Duration::from_secs(1));
	}
}

fn report_initial_case(
	name: &str,
	owned: &OwnedChild,
	identity: &Option<ProcessIdentity>,
	terminal: &Result<bool>,
) {
	eprintln!(
		"HIA_EXIT_WINDOW_CASE {}",
		serde_json::json!({
			"case": name, "pid": owned.pid, "pidfd_present": owned.pidfd.is_some(),
			"identity_present": identity.is_some(),
			"terminal": terminal.as_ref().copied().map_err(|e| format!("{e:#}")),
			"stored_identity": owned.identity.get().is_some(),
			"approved": owned.approved.load(Ordering::Acquire)
		})
	);
}

async fn initial_exit_case(killed: bool) {
	let (owned, _, activity) = fixture().await;
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let finish = owned.clone();
	let exit = tokio::spawn(async move {
		tokio::time::sleep(Duration::from_millis(20)).await;
		let mut child = finish.child.lock().await;
		if killed {
			child.start_kill().unwrap();
		} else {
			drop(child.stdin.take());
		}
	});
	let samples = Cell::new(0);
	let (identity, terminal) = initial_identity_with(
		&owned,
		Instant::now() + Duration::from_secs(5),
		&cancel,
		&stop,
		|pid| {
			assert_eq!(pid, owned.pid);
			assert!(owned.child.try_lock().is_err());
			samples.set(samples.get() + 1);
			Err(missing_executable())
		},
	)
	.await;
	report_initial_case(
		if killed {
			"terminal-failure"
		} else {
			"terminal-success"
		},
		&owned,
		&identity,
		&terminal,
	);
	exit.await.unwrap();
	let status = {
		let mut child = owned.child.lock().await;
		timeout_at(Instant::now() + Duration::from_secs(5), child.wait())
			.await
			.unwrap()
			.unwrap()
	};
	let stored = owned.identity.get().is_some();
	let approved = owned.approved.load(Ordering::Acquire);
	let retained_activity = activity.active();
	dispose(owned, activity).await;
	assert_eq!(
		samples.get(),
		1,
		"terminal observation must not retry /proc"
	);
	assert_eq!(status.success(), !killed);
	assert!(identity.is_none());
	assert!(!stored && !approved, "no live-child authority was granted");
	assert_eq!(retained_activity, 1);
	assert!(
		terminal.unwrap(),
		"the same original child must actually reach terminal"
	);
}

#[tokio::test(flavor = "current_thread")]
async fn initial_executable_enoent_observes_original_successful_terminal() {
	initial_exit_case(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn initial_executable_enoent_observes_original_failed_terminal() {
	initial_exit_case(true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn initial_executable_enoent_never_approves_a_live_child_at_deadline() {
	let (owned, _, activity) = fixture().await;
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let deadline = Instant::now() + Duration::from_millis(35);
	let samples = Cell::new(0);
	let (identity, terminal) = initial_identity_with(&owned, deadline, &cancel, &stop, |_| {
		samples.set(samples.get() + 1);
		Err(missing_executable())
	})
	.await;
	let observed_at = Instant::now();
	report_initial_case(
		"persistent-nonterminal-deadline",
		&owned,
		&identity,
		&terminal,
	);
	let child_still_live = !owned.terminal().await.unwrap();
	let retained_activity = activity.active();
	dispose(owned, activity).await;
	assert!(identity.is_none() && terminal.is_err());
	assert!(child_still_live, "missing /proc is not an exit receipt");
	assert!(observed_at >= deadline);
	assert!(
		observed_at < deadline + Duration::from_secs(1),
		"deadline was renewed"
	);
	assert_eq!(samples.get(), 1);
	assert_eq!(retained_activity, 1);
}

async fn initial_cancel_case(pool_stop: bool) {
	let (owned, _, activity) = fixture().await;
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let trigger = if pool_stop {
		stop.clone()
	} else {
		cancel.clone()
	};
	let cancel_task = tokio::spawn(async move {
		tokio::time::sleep(Duration::from_millis(15)).await;
		trigger.cancel();
	});
	let started = Instant::now();
	let (identity, terminal) = initial_identity_with(
		&owned,
		started + Duration::from_secs(5),
		&cancel,
		&stop,
		|_| Err(missing_executable()),
	)
	.await;
	let elapsed = started.elapsed();
	report_initial_case(
		if pool_stop {
			"pool-stop"
		} else {
			"request-cancel"
		},
		&owned,
		&identity,
		&terminal,
	);
	cancel_task.await.unwrap();
	let live = !owned.terminal().await.unwrap();
	dispose(owned, activity).await;
	assert!(identity.is_none() && terminal.is_err());
	assert!(live);
	assert!(
		elapsed < Duration::from_secs(1),
		"cancellation waited for the deadline"
	);
}

#[tokio::test(flavor = "current_thread")]
async fn initial_executable_enoent_responds_to_original_request_cancel() {
	initial_cancel_case(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn initial_executable_enoent_responds_to_original_pool_stop() {
	initial_cancel_case(true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn initial_executable_enoent_respects_an_already_expired_deadline() {
	let (owned, _, activity) = fixture().await;
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let (identity, terminal) =
		initial_identity_with(&owned, Instant::now(), &cancel, &stop, |_| {
			Err(missing_executable())
		})
		.await;
	report_initial_case("already-expired", &owned, &identity, &terminal);
	dispose(owned, activity).await;
	assert!(identity.is_none() && terminal.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn initial_executable_enoent_requires_the_original_pidfd_and_pid() {
	for no_pid in [false, true] {
		let (mut owned, _, activity) = fixture().await;
		let cancel = CancellationToken::new();
		let stop = CancellationToken::new();
		let saved_pid = owned.pid;
		let saved_pidfd = if no_pid {
			Arc::get_mut(&mut owned).unwrap().pid = 0;
			None
		} else {
			Arc::get_mut(&mut owned).unwrap().pidfd.take()
		};
		let (identity, terminal) = initial_identity_with(
			&owned,
			Instant::now() + Duration::from_secs(5),
			&cancel,
			&stop,
			|_| Err(missing_executable()),
		)
		.await;
		report_initial_case(
			if no_pid {
				"missing-pid"
			} else {
				"missing-pidfd"
			},
			&owned,
			&identity,
			&terminal,
		);
		if no_pid {
			Arc::get_mut(&mut owned).unwrap().pid = saved_pid;
		} else {
			Arc::get_mut(&mut owned).unwrap().pidfd = saved_pidfd;
		}
		dispose(owned, activity).await;
		assert!(identity.is_none());
		assert!(
			!terminal.unwrap(),
			"unbound child cannot enter terminal recovery"
		);
	}
}

#[tokio::test(flavor = "current_thread")]
async fn initial_executable_errors_other_than_tagged_enoent_do_not_wait() {
	let (owned, _, activity) = fixture().await;
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	for errno in [
		libc::EACCES,
		libc::EPERM,
		libc::ESRCH,
		libc::EINTR,
		libc::EIO,
	] {
		let (identity, terminal) = initial_identity_with(
			&owned,
			Instant::now() + Duration::from_secs(5),
			&cancel,
			&stop,
			|_| {
				Err(executable_metadata_error(
					std::io::Error::from_raw_os_error(errno),
				))
			},
		)
		.await;
		report_initial_case(
			&format!("other-exe-errno-{errno}"),
			&owned,
			&identity,
			&terminal,
		);
		assert!(identity.is_none());
		assert!(
			!terminal.unwrap(),
			"an unrelated errno entered terminal recovery"
		);
	}
	dispose(owned, activity).await;
}

#[tokio::test(flavor = "current_thread")]
async fn initial_other_proc_enoent_or_matching_error_text_does_not_wait() {
	let (owned, _, activity) = fixture().await;
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	for text_only in [false, true] {
		let (identity, terminal) = initial_identity_with(
			&owned,
			Instant::now() + Duration::from_secs(5),
			&cancel,
			&stop,
			|_| {
				Err(if text_only {
					anyhow::anyhow!("observation child executable disappeared during identity read")
				} else {
					std::io::Error::from_raw_os_error(libc::ENOENT).into()
				})
			},
		)
		.await;
		report_initial_case(
			if text_only {
				"matching-error-text"
			} else {
				"other-proc-enoent"
			},
			&owned,
			&identity,
			&terminal,
		);
		assert!(identity.is_none());
		assert!(
			!terminal.unwrap(),
			"only the typed /proc/exe observation is eligible"
		);
	}
	dispose(owned, activity).await;
}

#[tokio::test(flavor = "current_thread")]
async fn initial_observed_identity_mismatch_is_preserved_without_waiting() {
	let (owned, exact, activity) = fixture().await;
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	for field in ["birth", "uid", "dev", "ino", "argv"] {
		let mut wrong = exact.clone();
		match field {
			"birth" => wrong.birth ^= 1,
			"uid" => wrong.uid ^= 1,
			"dev" => wrong.dev ^= 1,
			"ino" => wrong.ino ^= 1,
			_ => wrong.argv = b"contradictory-original-argv\0".to_vec(),
		}
		let (identity, terminal) = initial_identity_with(
			&owned,
			Instant::now() + Duration::from_secs(5),
			&cancel,
			&stop,
			|_| Ok(wrong.clone()),
		)
		.await;
		report_initial_case(
			&format!("observed-mismatch-{field}"),
			&owned,
			&identity,
			&terminal,
		);
		assert_eq!(identity.as_ref(), Some(&wrong));
		assert_ne!(identity.as_ref(), Some(&exact));
		assert!(
			!terminal.unwrap(),
			"known contradiction must not enter terminal recovery"
		);
		assert!(!owned.approved.load(Ordering::Acquire));
		assert!(owned.identity.get().is_none());
	}
	dispose(owned, activity).await;
}
