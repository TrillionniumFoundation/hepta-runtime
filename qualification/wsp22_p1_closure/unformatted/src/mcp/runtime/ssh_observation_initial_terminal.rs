// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Reconcile only an initial ENOENT with the terminal state of the owned Child.
use anyhow::{bail, Context, Result};
use std::future::Future;
use std::process::ExitStatus;
use tokio::process::{Child, ChildStdin};
use tokio::time::{timeout_at, Instant};
use tokio_util::sync::CancellationToken;

/// This permits waiting, never live-process authority or another proc sample.
pub(super) fn eligible(
	pid: u32,
	has_pidfd: bool,
	identity_missing: bool,
	terminal: &Result<bool>,
	identity_error: Option<&anyhow::Error>,
) -> bool {
	pid != 0
		&& has_pidfd
		&& identity_missing
		&& terminal.as_ref().is_ok_and(|done| !*done)
		&& identity_error
			.and_then(|error| {
				error
					.chain()
					.find_map(|cause| cause.downcast_ref::<std::io::Error>())
			})
			.is_some_and(|error| error.raw_os_error() == Some(libc::ENOENT))
}

/// The caller still holds the original Child's ownership lock. Tokio wait()
/// normally closes stdin; retain and restore that exact pipe, including when
/// this future is dropped. Captured I/O takes the same stdin after spawn.
pub(super) async fn wait_original(
	child: &mut Child,
	deadline: Instant,
	cancel: &CancellationToken,
	stop: &CancellationToken,
) -> Result<()> {
	let stdin = child.stdin.take();
	let preserved = PreserveStdin { child, stdin };
	wait_once(preserved.child.wait(), deadline, cancel, stop).await?;
	Ok(())
}

struct PreserveStdin<'a> {
	child: &'a mut Child,
	stdin: Option<ChildStdin>,
}

impl Drop for PreserveStdin<'_> {
	fn drop(&mut self) {
		self.child.stdin = self.stdin.take();
	}
}

fn active(
	deadline: Instant,
	cancel: &CancellationToken,
	stop: &CancellationToken,
) -> Result<()> {
	if cancel.is_cancelled() || stop.is_cancelled() || Instant::now() >= deadline {
		bail!("observation initial terminal wait cancelled or expired");
	}
	Ok(())
}

async fn wait_once(
	wait: impl Future<Output = std::io::Result<ExitStatus>>,
	deadline: Instant,
	cancel: &CancellationToken,
	stop: &CancellationToken,
) -> Result<ExitStatus> {
	active(deadline, cancel, stop)?;
	let status = tokio::select! {
		biased;
		_ = cancel.cancelled() => bail!("observation initial terminal wait cancelled"),
		_ = stop.cancelled() => bail!("observation initial terminal wait stopped"),
		value = timeout_at(deadline, wait) =>
			value.context("observation initial terminal wait deadline")?
				.context("observation original Child terminal wait unavailable")?,
	};
	active(deadline, cancel, stop)?;
	Ok(status)
}

#[cfg(test)]
#[path = "ssh_observation_initial_terminal_tests.rs"]
mod tests;
