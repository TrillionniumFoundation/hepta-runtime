// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Eleven scripted-future controls and two ordinary-child stdin controls.
use super::*;
use std::cell::Cell;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::pin::Pin;
use std::process::Stdio;
use std::rc::Rc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time::timeout;

struct ScriptedWait {
	polls: Rc<Cell<usize>>,
	drops: Rc<Cell<usize>>,
	cancel_on_poll: Option<CancellationToken>,
	result: Option<io::Result<ExitStatus>>,
}
impl Future for ScriptedWait {
	type Output = io::Result<ExitStatus>;
	fn poll(mut self: Pin<&mut Self>, _context: &mut TaskContext<'_>) -> Poll<Self::Output> {
		self.polls.set(self.polls.get() + 1);
		if let Some(token) = self.cancel_on_poll.take() {
			token.cancel();
		}
		match self.result.take() {
			Some(result) => Poll::Ready(result),
			None => Poll::Pending,
		}
	}
}
impl Drop for ScriptedWait {
	fn drop(&mut self) {
		self.drops.set(self.drops.get() + 1);
	}
}
fn scripted(
	result: Option<io::Result<ExitStatus>>,
	cancel_on_poll: Option<CancellationToken>,
) -> (ScriptedWait, Rc<Cell<usize>>, Rc<Cell<usize>>) {
	let polls = Rc::new(Cell::new(0));
	let drops = Rc::new(Cell::new(0));
	(
		ScriptedWait {
			polls: polls.clone(),
			drops: drops.clone(),
			cancel_on_poll,
			result,
		},
		polls,
		drops,
	)
}
fn deadline() -> Instant {
	Instant::now() + Duration::from_secs(1)
}
fn enoent() -> anyhow::Error {
	anyhow::Error::from(io::Error::from_raw_os_error(libc::ENOENT))
		.context("observation child executable identity unavailable")
}

#[test]
fn initial_terminal_wait_requires_original_nonterminal_ownership() {
	let error = enoent();
	assert!(eligible(7, true, true, &Ok(false), Some(&error)));
	assert!(!eligible(0, true, true, &Ok(false), Some(&error)));
	assert!(!eligible(7, false, true, &Ok(false), Some(&error)));
	assert!(!eligible(7, true, false, &Ok(false), Some(&error)));
	assert!(!eligible(7, true, true, &Ok(true), Some(&error)));
	let failed = Err(anyhow::anyhow!("original Child try_wait failed"));
	assert!(!eligible(7, true, true, &failed, Some(&error)));
	assert!(!eligible(7, true, true, &Ok(false), None));
}

#[test]
fn initial_terminal_wait_requires_typed_enoent() {
	for errno in [
		libc::ENOENT,
		libc::ESRCH,
		libc::EACCES,
		libc::EPERM,
		libc::EINTR,
		libc::EIO,
	] {
		let error = anyhow::Error::from(io::Error::from_raw_os_error(errno))
			.context("initial process identity");
		assert_eq!(
			eligible(7, true, true, &Ok(false), Some(&error)),
			errno == libc::ENOENT
		);
	}
	let text_only = anyhow::anyhow!("No such file or directory (os error 2)");
	assert!(!eligible(7, true, true, &Ok(false), Some(&text_only)));
}

#[tokio::test(flavor = "current_thread")]
async fn initial_terminal_wait_accepts_original_completion_once() {
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let (wait, polls, drops) = scripted(Some(Ok(ExitStatus::from_raw(0))), None);
	let status = wait_once(wait, deadline(), &cancel, &stop).await.unwrap();
	assert!(status.success());
	assert_eq!(polls.get(), 1);
	assert_eq!(drops.get(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn initial_terminal_wait_preserves_original_wait_error() {
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let (wait, polls, drops) =
		scripted(Some(Err(io::Error::from_raw_os_error(libc::ECHILD))), None);
	let error = wait_once(wait, deadline(), &cancel, &stop)
		.await
		.unwrap_err();
	assert_eq!(
		error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
		Some(libc::ECHILD)
	);
	assert_eq!(polls.get(), 1);
	assert_eq!(drops.get(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn initial_terminal_wait_precancelled_never_polls() {
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	cancel.cancel();
	let (wait, polls, drops) = scripted(Some(Ok(ExitStatus::from_raw(0))), None);
	assert!(wait_once(wait, deadline(), &cancel, &stop).await.is_err());
	assert_eq!(polls.get(), 0);
	assert_eq!(drops.get(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn initial_terminal_wait_prestopped_never_polls() {
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	stop.cancel();
	let (wait, polls, drops) = scripted(Some(Ok(ExitStatus::from_raw(0))), None);
	assert!(wait_once(wait, deadline(), &cancel, &stop).await.is_err());
	assert_eq!(polls.get(), 0);
	assert_eq!(drops.get(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn initial_terminal_wait_expired_never_polls() {
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let (wait, polls, drops) = scripted(Some(Ok(ExitStatus::from_raw(0))), None);
	let expired = Instant::now() - Duration::from_secs(1);
	assert!(wait_once(wait, expired, &cancel, &stop).await.is_err());
	assert_eq!(polls.get(), 0);
	assert_eq!(drops.get(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn initial_terminal_wait_pending_cancellation_refuses() {
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let (wait, polls, drops) = scripted(None, Some(cancel.clone()));
	assert!(wait_once(wait, deadline(), &cancel, &stop).await.is_err());
	assert_eq!(polls.get(), 1);
	assert_eq!(drops.get(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn initial_terminal_wait_pending_stop_refuses() {
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let (wait, polls, drops) = scripted(None, Some(stop.clone()));
	assert!(wait_once(wait, deadline(), &cancel, &stop).await.is_err());
	assert_eq!(polls.get(), 1);
	assert_eq!(drops.get(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn initial_terminal_wait_ready_cancellation_still_refuses() {
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let (wait, polls, drops) = scripted(Some(Ok(ExitStatus::from_raw(0))), Some(cancel.clone()));
	assert!(wait_once(wait, deadline(), &cancel, &stop).await.is_err());
	assert_eq!(polls.get(), 1);
	assert_eq!(drops.get(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn initial_terminal_wait_ready_stop_still_refuses() {
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let (wait, polls, drops) = scripted(Some(Ok(ExitStatus::from_raw(0))), Some(stop.clone()));
	assert!(wait_once(wait, deadline(), &cancel, &stop).await.is_err());
	assert_eq!(polls.get(), 1);
	assert_eq!(drops.get(), 1);
}

// Reap the exact fixture child before asserting outcomes. start_kill is only
// bounded error cleanup, never how the control manufactures a terminal window.
async fn finish_fixture(child: &mut Child) -> (bool, Option<ExitStatus>) {
	match timeout(Duration::from_secs(3), child.wait()).await {
		Ok(Ok(status)) => (true, Some(status)),
		_ => {
			let _ = child.start_kill();
			let terminal = timeout(Duration::from_secs(3), child.wait())
				.await
				.ok()
				.and_then(std::result::Result::ok);
			(false, terminal)
		}
	}
}

#[tokio::test(flavor = "current_thread")]
async fn initial_terminal_wait_preserves_stdin_after_natural_exit() {
	let mut child = Command::new("/usr/bin/false")
		.stdin(Stdio::piped())
		.stdout(Stdio::null())
		.stderr(Stdio::null())
		.kill_on_drop(true)
		.spawn()
		.unwrap();
	let before = child.stdin.as_ref().map(AsRawFd::as_raw_fd);
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();
	let outcome = wait_original(
		&mut child,
		Instant::now() + Duration::from_secs(3),
		&cancel,
		&stop,
	)
	.await;
	let after = child.stdin.as_ref().map(AsRawFd::as_raw_fd);
	let (ordinary_reap, terminal) = finish_fixture(&mut child).await;
	assert!(terminal.is_some(), "original fixture child was not reaped");
	assert!(outcome.is_ok(), "{outcome:?}");
	assert!(ordinary_reap);
	assert!(before.is_some());
	assert_eq!(before, after);
	// Reaping is distinct from application success; callers retain exit checks.
	assert!(!terminal.unwrap().success());
}

#[tokio::test(flavor = "current_thread")]
async fn initial_terminal_wait_preserves_stdin_on_cancel_and_future_drop() {
	let mut child = Command::new("/usr/bin/cat")
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::null())
		.kill_on_drop(true)
		.spawn()
		.unwrap();
	let before = child.stdin.as_ref().map(AsRawFd::as_raw_fd);
	let cancel = CancellationToken::new();
	let stop = CancellationToken::new();

	// Poll the actual production waiter once, then cancel without sleeping.
	let mut waiting = Box::pin(wait_original(
		&mut child,
		Instant::now() + Duration::from_secs(3),
		&cancel,
		&stop,
	));
	let first = std::future::poll_fn(|cx| Poll::Ready(waiting.as_mut().poll(cx))).await;
	let was_pending = first.is_pending();
	let refused = match first {
		Poll::Pending => {
			cancel.cancel();
			waiting.as_mut().await.is_err()
		}
		Poll::Ready(result) => result.is_err(),
	};
	drop(waiting);
	let after_cancel = child.stdin.as_ref().map(AsRawFd::as_raw_fd);

	// An independently created waiter is then dropped while pending. This
	// exercises RAII restoration, not a production retry or another OS child.
	let uncancelled = CancellationToken::new();
	let mut dropped = Box::pin(wait_original(
		&mut child,
		Instant::now() + Duration::from_secs(3),
		&uncancelled,
		&stop,
	));
	let second = std::future::poll_fn(|cx| Poll::Ready(dropped.as_mut().poll(cx))).await;
	let drop_was_pending = second.is_pending();
	drop(dropped);
	let after_drop = child.stdin.as_ref().map(AsRawFd::as_raw_fd);
	let still_live = matches!(child.try_wait(), Ok(None));

	let mut stdin = child.stdin.take();
	let write_ok = if let Some(pipe) = stdin.as_mut() {
		matches!(
			timeout(Duration::from_secs(3), pipe.write_all(b"owned-stdin\n")).await,
			Ok(Ok(()))
		)
	} else {
		false
	};
	drop(stdin); // The fixture now intentionally sends EOF after its own input.
	let stdout = child.stdout.take();
	let (ordinary_reap, terminal) = finish_fixture(&mut child).await;
	let mut bytes = Vec::new();
	let read_ok = if let Some(pipe) = stdout {
		matches!(
			timeout(
				Duration::from_secs(3),
				pipe.take(128).read_to_end(&mut bytes)
			)
			.await,
			Ok(Ok(_))
		)
	} else {
		false
	};
	assert!(terminal.is_some(), "original fixture child was not reaped");
	assert!(was_pending && refused && drop_was_pending);
	assert!(before.is_some());
	assert_eq!(before, after_cancel);
	assert_eq!(before, after_drop);
	assert!(still_live && write_ok && read_ok && ordinary_reap);
	assert!(terminal.unwrap().success());
	assert_eq!(bytes, b"owned-stdin\n");
}
