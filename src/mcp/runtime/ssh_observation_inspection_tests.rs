// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Deterministic terminal, cancellation and exec-boundary inspection controls.

use super::super::tests::{core as initialized_core, fixture};
use super::*;
use std::cell::RefCell;
use std::sync::atomic::Ordering;
use tokio::sync::oneshot;
use tokio::time::{sleep_until, timeout};

#[derive(Clone, Copy)]
pub(super) enum ExecFault {
	CloseDescriptor,
	ExitBeforeExec,
}

/// Child-side test faults use only syscalls and never return to path exec.
pub(super) unsafe fn before_exec(fault: Option<ExecFault>, fd: i32) {
	match fault {
		Some(ExecFault::CloseDescriptor) => {
			libc::close(fd);
		}
		Some(ExecFault::ExitBeforeExec) => libc::_exit(127),
		None => {}
	}
}

struct Barrier {
	entered: oneshot::Sender<Arc<OwnedChild>>,
	resume: oneshot::Receiver<()>,
}

thread_local! {
	static COMPLETED: RefCell<Option<Barrier>> = const { RefCell::new(None) };
}

fn completion_barrier() -> (oneshot::Receiver<Arc<OwnedChild>>, oneshot::Sender<()>) {
	let (entered, seen) = oneshot::channel();
	let (resume, released) = oneshot::channel();
	COMPLETED.with(|slot| {
		assert!(slot
			.borrow_mut()
			.replace(Barrier {
				entered,
				resume: released
			})
			.is_none());
	});
	(seen, resume)
}

pub(super) async fn pause_after_completion(owned: &Arc<OwnedChild>) -> Result<()> {
	let barrier = COMPLETED.with(|slot| slot.borrow_mut().take());
	if let Some(barrier) = barrier {
		barrier
			.entered
			.send(owned.clone())
			.map_err(|_| anyhow::anyhow!("inspection completion test receiver dropped"))?;
		barrier
			.resume
			.await
			.context("inspection completion test barrier dropped")?;
	}
	Ok(())
}

async fn shutdown(core: &Arc<Core>, agent: tokio::task::JoinHandle<()>) {
	core.stop.cancel();
	core.shutdown().await.unwrap();
	assert!(core.children.lock().await.is_empty());
	agent.abort();
	let _ = agent.await;
}

#[tokio::test(flavor = "current_thread")]
async fn completed_inspection_retains_original_unapproved_custody_until_acceptance() {
	let (_root, path, agent, _control) = fixture().await;
	let core = initialized_core(&path).await;
	let (seen, release) = completion_barrier();
	let run_core = core.clone();
	let request = tokio::spawn(async move {
		run_core
			.effective(
				"fixture",
				Mode::Master,
				&run_core.root.path.join("terminal"),
				Instant::now() + Duration::from_secs(5),
			)
			.await
	});
	let owned = timeout(Duration::from_secs(3), seen)
		.await
		.unwrap()
		.unwrap();
	assert!(owned.terminal().await.unwrap());
	assert!(owned.pidfd.is_some());
	assert!(owned.identity.get().is_none());
	assert!(!owned.approved.load(Ordering::Acquire));
	assert!(Arc::ptr_eq(
		core.children.lock().await.get(&owned.id).unwrap(),
		&owned
	));
	assert!(core.masters.lock().await.is_empty());
	release.send(()).unwrap();
	request.await.unwrap().unwrap();
	assert!(core.children.lock().await.is_empty());
	assert!(!core.stop.is_cancelled());
	shutdown(&core, agent).await;
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_after_terminal_does_not_accept_original_complete_output() {
	let (_root, path, agent, _control) = fixture().await;
	let core = initialized_core(&path).await;
	let (seen, release) = completion_barrier();
	let run_core = core.clone();
	let request = tokio::spawn(async move {
		capture(
			&run_core,
			"fixture",
			Mode::Slave,
			&run_core.root.path.join("cancel"),
			Instant::now() + Duration::from_secs(5),
		)
		.await
	});
	let owned = timeout(Duration::from_secs(3), seen)
		.await
		.unwrap()
		.unwrap();
	assert!(owned.terminal().await.unwrap());
	core.stop.cancel();
	release.send(()).unwrap();
	assert!(request.await.unwrap().is_err());
	assert!(core.children.lock().await.is_empty());
	assert!(!owned.approved.load(Ordering::Acquire));
	shutdown(&core, agent).await;
}

#[tokio::test(flavor = "current_thread")]
async fn changed_profile_after_terminal_is_refused_without_output_adoption() {
	let (_root, path, agent, _control) = fixture().await;
	let core = initialized_core(&path).await;
	let original = tokio::fs::read(&core.profile.config).await.unwrap();
	let (seen, release) = completion_barrier();
	let run_core = core.clone();
	let request = tokio::spawn(async move {
		capture(
			&run_core,
			"fixture",
			Mode::Master,
			&run_core.root.path.join("changed"),
			Instant::now() + Duration::from_secs(5),
		)
		.await
	});
	let owned = timeout(Duration::from_secs(3), seen)
		.await
		.unwrap()
		.unwrap();
	assert!(owned.terminal().await.unwrap());
	let mut changed = original.clone();
	changed.extend_from_slice(b"# changed after original child terminated\n");
	tokio::fs::write(&core.profile.config, changed)
		.await
		.unwrap();
	release.send(()).unwrap();
	assert!(request.await.unwrap().is_err());
	assert!(core.stop.is_cancelled());
	assert!(core.children.lock().await.is_empty());
	tokio::fs::write(&core.profile.config, original)
		.await
		.unwrap();
	shutdown(&core, agent).await;
}

#[tokio::test(flavor = "current_thread")]
async fn completed_output_does_not_reset_the_original_deadline() {
	let (_root, path, agent, _control) = fixture().await;
	let core = initialized_core(&path).await;
	let deadline = Instant::now() + Duration::from_secs(2);
	let (seen, release) = completion_barrier();
	let run_core = core.clone();
	let request = tokio::spawn(async move {
		capture(
			&run_core,
			"fixture",
			Mode::Master,
			&run_core.root.path.join("late"),
			deadline,
		)
		.await
	});
	let owned = timeout(Duration::from_secs(1), seen)
		.await
		.unwrap()
		.unwrap();
	assert!(owned.terminal().await.unwrap());
	sleep_until(deadline).await;
	release.send(()).unwrap();
	assert!(request.await.unwrap().is_err());
	assert!(core.stop.is_cancelled());
	assert!(core.children.lock().await.is_empty());
	shutdown(&core, agent).await;
}

#[tokio::test(flavor = "current_thread")]
async fn exec_error_and_pre_exec_exit_never_reach_the_path_based_program() {
	// Each case owns a distinct Core but shares this test's single immutable
	// runtime/profile fixture. Both original children must be reaped.
	let (_root, path, agent, _control) = fixture().await;
	for fault in [ExecFault::CloseDescriptor, ExecFault::ExitBeforeExec] {
		let core = initialized_core(&path).await;
		let deadline = Instant::now() + Duration::from_secs(5);
		let args = core
			.arguments(
				"fixture",
				Mode::Master,
				&core.root.path.join("exec-error"),
				true,
			)
			.unwrap();
		let mut prepared =
			PreparedInspection::new(&core.profile, &args, &|| current(&core, deadline)).unwrap();
		prepared.fault = Some(fault);
		let result = execute(&core, Arc::new(prepared), deadline).await;
		assert!(result
			.unwrap_err()
			.to_string()
			.contains("did not exit successfully"));
		assert!(core.children.lock().await.is_empty());
		assert!(core.stop.is_cancelled());
		core.shutdown().await.unwrap();
	}
	agent.abort();
	let _ = agent.await;
}

#[tokio::test(flavor = "current_thread")]
async fn expected_and_executed_argv_cannot_be_detached_before_spawn() {
	let (_root, path, agent, _control) = fixture().await;
	let core = initialized_core(&path).await;
	let deadline = Instant::now() + Duration::from_secs(5);
	let args = core
		.arguments("fixture", Mode::Master, &core.root.path.join("argv"), true)
		.unwrap();
	let mut prepared =
		PreparedInspection::new(&core.profile, &args, &|| current(&core, deadline)).unwrap();
	prepared
		.argv
		.push(CString::new("NOT_THE_EXECUTED_ARGV").unwrap());
	let before = core.sequence.load(Ordering::Acquire);
	assert!(execute(&core, Arc::new(prepared), deadline)
		.await
		.unwrap_err()
		.to_string()
		.contains("argv origin"));
	assert_eq!(core.sequence.load(Ordering::Acquire), before);
	assert!(core.children.lock().await.is_empty());
	shutdown(&core, agent).await;
}

#[tokio::test(flavor = "current_thread")]
async fn closed_purpose_and_argument_bounds_refuse_before_child_creation() {
	let (_root, path, agent, _control) = fixture().await;
	let core = initialized_core(&path).await;
	let deadline = Instant::now() + Duration::from_secs(5);
	let args = core
		.arguments(
			"fixture",
			Mode::Master,
			&core.root.path.join("bounds"),
			true,
		)
		.unwrap();
	let valid =
		PreparedInspection::new(&core.profile, &args, &|| current(&core, deadline)).unwrap();
	assert!(valid.executable.descriptor() >= 3);
	let flags = unsafe { libc::fcntl(valid.executable.descriptor(), libc::F_GETFD) };
	assert!(flags >= 0);
	assert_ne!(flags & libc::FD_CLOEXEC, 0);
	let expected_agent = format!("SSH_AUTH_SOCK={}", core.profile.agent.display());
	assert_eq!(
		valid
			.envp
			.iter()
			.map(|value| value.as_bytes())
			.collect::<Vec<_>>(),
		vec![
			b"PATH=/usr/bin:/bin".as_slice(),
			b"LANG=C",
			b"SHELL=/bin/sh",
			expected_agent.as_bytes(),
		]
	);
	let mut no_inspection = args.clone();
	no_inspection[3] = "-V".into();
	let mut too_many = args.clone();
	too_many.resize(MAX_ARGUMENTS + 1, "x".into());
	let mut too_large = args.clone();
	too_large.push("x".repeat(MAX_ARGUMENT_BYTES));
	let mut nul = args;
	nul.push("bad\0argument".into());
	let before = core.sequence.load(Ordering::Acquire);
	for invalid in [no_inspection, too_many, too_large, nul] {
		assert!(
			PreparedInspection::new(&core.profile, &invalid, &|| current(&core, deadline)).is_err()
		);
	}
	assert_eq!(core.sequence.load(Ordering::Acquire), before);
	assert!(core.children.lock().await.is_empty());
	shutdown(&core, agent).await;
}

#[tokio::test(flavor = "current_thread")]
async fn complete_stream_bounds_include_the_first_excess_byte() {
	assert_eq!(bounded(&b"exact"[..], 5).await.unwrap(), b"exact");
	assert!(bounded(&b"excess"[..], 5).await.is_err());
	assert_eq!(bounded(&b""[..], 0).await.unwrap(), b"");
	assert!(bounded(&b"x"[..], 0).await.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn request_cancellation_retains_owned_activity_until_terminal_child_release() {
	let (_root, path, agent, _control) = fixture().await;
	let core = initialized_core(&path).await;
	let host = Arc::new(super::super::Activity::default());
	let lease = Arc::new(host.lease().unwrap());
	let cancel = CancellationToken::new();
	let (seen, release) = completion_barrier();
	let run_core = core.clone();
	let run_cancel = cancel.clone();
	let request = tokio::spawn(async move {
		capture_with_activity(
			&run_core,
			"fixture",
			Mode::Slave,
			&run_core.root.path.join("request-cancel"),
			Instant::now() + Duration::from_secs(5),
			&run_cancel,
			vec![lease],
		)
		.await
	});
	let owned = timeout(Duration::from_secs(3), seen)
		.await
		.unwrap()
		.unwrap();
	assert!(owned.terminal().await.unwrap());
	assert!(owned.pidfd.is_some());
	assert!(owned.identity.get().is_none());
	assert!(!owned.approved.load(Ordering::Acquire));
	assert_eq!(host.active(), 1);
	cancel.cancel();
	release.send(()).unwrap();
	assert!(request.await.unwrap().is_err());
	assert!(core.children.lock().await.is_empty());
	assert!(owned.identity.get().is_none());
	assert!(!owned.approved.load(Ordering::Acquire));
	assert_eq!(host.active(), 1);
	drop(owned);
	assert_eq!(host.active(), 0);
	shutdown(&core, agent).await;
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_request_refuses_before_child_creation_and_releases_activity() {
	let (_root, path, agent, _control) = fixture().await;
	let core = initialized_core(&path).await;
	let host = Arc::new(super::super::Activity::default());
	let lease = Arc::new(host.lease().unwrap());
	let cancel = CancellationToken::new();
	cancel.cancel();
	let before = core.sequence.load(Ordering::Acquire);
	assert!(capture_with_activity(
		&core,
		"fixture",
		Mode::Slave,
		&core.root.path.join("precancel"),
		Instant::now() + Duration::from_secs(5),
		&cancel,
		vec![lease]
	)
	.await
	.is_err());
	assert_eq!(core.sequence.load(Ordering::Acquire), before);
	assert!(core.children.lock().await.is_empty());
	assert_eq!(host.active(), 0);
	assert!(!core.stop.is_cancelled());
	shutdown(&core, agent).await;
}
