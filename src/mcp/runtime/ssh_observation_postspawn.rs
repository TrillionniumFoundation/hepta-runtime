// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Preserve owned-child identity readiness and bounded terminal observation.
use super::{process_identity, OwnedChild, ProcessIdentity};
use anyhow::{bail, Context, Result};
use std::time::Duration;
use tokio::time::{sleep_until, timeout_at, Instant};
use tokio_util::sync::CancellationToken;

#[derive(Debug)]
struct MissingExecutable;

impl std::fmt::Display for MissingExecutable {
	fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		formatter.write_str("observation child executable disappeared during identity read")
	}
}

impl std::error::Error for MissingExecutable {}

pub(super) fn executable_metadata_error(error: std::io::Error) -> anyhow::Error {
	if error.raw_os_error() == Some(libc::ENOENT) {
		anyhow::Error::new(error).context(MissingExecutable)
	} else {
		error.into()
	}
}

pub(super) async fn initial_identity(
	owned: &OwnedChild,
	deadline: Instant,
	cancel: &CancellationToken,
	stop: &CancellationToken,
) -> (Option<ProcessIdentity>, Result<bool>) {
	initial_identity_with(owned, deadline, cancel, stop, process_identity).await
}

async fn initial_identity_with(
	owned: &OwnedChild,
	deadline: Instant,
	cancel: &CancellationToken,
	stop: &CancellationToken,
	observe: impl FnOnce(u32) -> Result<ProcessIdentity>,
) -> (Option<ProcessIdentity>, Result<bool>) {
	let (identity, mut terminal, missing_executable) = {
		let mut child = owned.child.lock().await;
		let observed = observe(owned.pid);
		let missing_executable = observed
			.as_ref()
			.err()
			.is_some_and(|error| error.is::<MissingExecutable>());
		let terminal = child
			.try_wait()
			.map(|status| status.is_some())
			.map_err(anyhow::Error::from);
		(observed.ok(), terminal, missing_executable)
	};
	// The original Child can lose /proc/exe before waitpid can report its exit.
	// No missing identity grants authority to a live child: resolve only the
	// same owned Child's terminal state, without retrying numeric /proc reads.
	if missing_executable
		&& owned.pid != 0
		&& owned.pidfd.is_some()
		&& terminal.as_ref().is_ok_and(|done| !*done)
	{
		terminal = missing_executable_terminal(owned, deadline, cancel, stop).await;
	}
	(identity, terminal)
}

fn terminal_wait_active(
	deadline: Instant,
	cancel: &CancellationToken,
	stop: &CancellationToken,
) -> Result<()> {
	if cancel.is_cancelled() || stop.is_cancelled() || Instant::now() >= deadline {
		bail!("observation missing executable terminal wait cancelled or expired");
	}
	Ok(())
}

async fn missing_executable_terminal(
	owned: &OwnedChild,
	deadline: Instant,
	cancel: &CancellationToken,
	stop: &CancellationToken,
) -> Result<bool> {
	let mut pause = Duration::from_millis(1);
	loop {
		terminal_wait_active(deadline, cancel, stop)?;
		let mut child = tokio::select! {
			biased;
			_ = cancel.cancelled() =>
				bail!("observation missing executable terminal wait cancelled"),
			_ = stop.cancelled() =>
				bail!("observation missing executable terminal wait stopped"),
			value = timeout_at(deadline, owned.child.lock()) =>
				value.context("observation missing executable child ownership deadline")?,
		};
		terminal_wait_active(deadline, cancel, stop)?;
		let terminal = child.try_wait()?.is_some();
		terminal_wait_active(deadline, cancel, stop)?;
		if terminal {
			return Ok(true);
		}
		drop(child);
		tokio::select! {
			biased;
			_ = cancel.cancelled() =>
				bail!("observation missing executable terminal wait cancelled"),
			_ = stop.cancelled() =>
				bail!("observation missing executable terminal wait stopped"),
			_ = sleep_until(deadline.min(Instant::now() + pause)) => {},
		}
		pause = (pause * 2).min(Duration::from_millis(20));
	}
}

pub(super) struct Ready {
	pub identity: Option<ProcessIdentity>,
	pub terminal: bool,
}

pub(super) async fn wait_empty_argv(
	owned: &OwnedChild,
	anchor: &ProcessIdentity,
	expected: &[u8],
	ssh_inode: (u64, u64),
	deadline: Instant,
	cancel: &CancellationToken,
	stop: &CancellationToken,
) -> Result<Ready> {
	Waiting {
		owned,
		anchor,
		expected,
		ssh_inode,
		deadline,
		cancel,
		stop,
	}
	.run_with(process_identity)
	.await
}

struct Waiting<'a> {
	owned: &'a OwnedChild,
	anchor: &'a ProcessIdentity,
	expected: &'a [u8],
	ssh_inode: (u64, u64),
	deadline: Instant,
	cancel: &'a CancellationToken,
	stop: &'a CancellationToken,
}

impl Waiting<'_> {
	fn active(&self) -> Result<()> {
		if self.cancel.is_cancelled() || self.stop.is_cancelled() || Instant::now() >= self.deadline
		{
			bail!("observation empty argv readiness cancelled or expired");
		}
		Ok(())
	}

	async fn run_with(
		&self,
		mut observe: impl FnMut(u32) -> Result<ProcessIdentity>,
	) -> Result<Ready> {
		self.active()?;
		if self.owned.pid == 0
			|| self.owned.pidfd.is_none()
			|| self.expected.is_empty()
			|| !self.anchor.argv.is_empty()
			|| self.anchor.uid != unsafe { libc::geteuid() }
			|| (self.anchor.dev, self.anchor.ino) != self.ssh_inode
		{
			bail!("observation empty argv readiness precondition refused");
		}
		let mut pause = Duration::from_millis(1);
		loop {
			// Waiting grants no authority and never refreshes the caller's deadline.
			tokio::select! {
				biased;
				_ = self.cancel.cancelled() => bail!("observation empty argv readiness cancelled"),
				_ = self.stop.cancelled() => bail!("observation empty argv readiness stopped"),
				_ = sleep_until(self.deadline.min(Instant::now() + pause)) => {},
			}
			self.active()?;
			let mut child = tokio::select! {
				biased;
				_ = self.cancel.cancelled() => bail!("observation empty argv readiness cancelled"),
				_ = self.stop.cancelled() => bail!("observation empty argv readiness stopped"),
				value = timeout_at(self.deadline, self.owned.child.lock()) =>
					value.context("observation empty argv child ownership deadline")?,
			};
			self.active()?;
			// All owner wait/reap paths share this lock. A pidfd alone does not
			// protect numeric /proc lookups from reuse after another reaper runs.
			if child.try_wait()?.is_some() {
				self.active()?;
				return Ok(Ready {
					identity: None,
					terminal: true,
				});
			}
			let identity = match observe(self.owned.pid) {
				Ok(identity) => identity,
				Err(error) if error.is::<MissingExecutable>() => {
					// The same exit window can follow an empty argv snapshot.
					// Stop proc observations and resolve only the original Child;
					// a missing executable never supplies a live-child identity.
					drop(child);
					let terminal = missing_executable_terminal(
						self.owned,
						self.deadline,
						self.cancel,
						self.stop,
					)
					.await?;
					return Ok(Ready {
						identity: None,
						terminal,
					});
				}
				Err(error) => return Err(error),
			};
			if identity.birth != self.anchor.birth
				|| identity.uid != self.anchor.uid
				|| (identity.dev, identity.ino) != self.ssh_inode
				|| (!identity.argv.is_empty() && identity.argv != self.expected)
			{
				bail!("observation empty argv child identity changed");
			}
			let terminal = child.try_wait()?.is_some();
			self.active()?;
			if identity.argv == self.expected {
				return Ok(Ready {
					identity: Some(identity),
					terminal,
				});
			}
			if terminal {
				return Ok(Ready {
					identity: None,
					terminal: true,
				});
			}
			drop(child);
			pause = (pause * 2).min(Duration::from_millis(20));
		}
	}
}

#[cfg(test)]
#[path = "ssh_observation_postspawn_tests.rs"]
mod tests;
