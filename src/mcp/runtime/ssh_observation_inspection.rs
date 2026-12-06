// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Completed, descriptor-bound local SSH configuration inspection.
//!
//! This path creates no live session approval. The original child stays
//! registered and unapproved until its complete output and terminal status
//! have been checked. Masters, slaves and signalling retain their proc proof.

use super::{profile, CancellationToken, Core, Lease, Mode, OwnedChild};
use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time::{timeout_at, Instant};

const MAX_ARGUMENTS: usize = 256;
const MAX_ARGUMENT_BYTES: usize = 64 * 1024;
const STDOUT_LIMIT: usize = 256 * 1024;
const STDERR_LIMIT: usize = 4096;

struct PreparedInspection {
	executable: profile::InspectionExecutable,
	arguments: Vec<String>,
	argv: Vec<CString>,
	envp: [CString; 4],
	uid: libc::uid_t,
	#[cfg(test)]
	fault: Option<tests::ExecFault>,
}

impl PreparedInspection {
	fn new(
		profile: &profile::Profile,
		args: &[String],
		check_current: &impl Fn() -> Result<()>,
	) -> Result<Self> {
		// Only Core::arguments(..., effective=true) reaches the production
		// caller. These bounds also prevent a future caller from overflowing
		// the fixed child-side pointer arrays or changing the command purpose.
		let bytes = args.iter().try_fold(0usize, |length, arg| {
			length.checked_add(arg.len())?.checked_add(1)
		});
		if args.len() > MAX_ARGUMENTS
			|| args.first().map(String::as_str) != Some("/usr/bin/ssh")
			|| args.get(1).map(String::as_str) != Some("-F")
			|| args.get(3).map(String::as_str) != Some("-G")
			|| bytes.is_none_or(|length| length > MAX_ARGUMENT_BYTES)
		{
			bail!("observation configuration inspection argument contract refused");
		}
		let argv = args
			.iter()
			.map(|arg| CString::new(arg.as_bytes()))
			.collect::<std::result::Result<Vec<_>, _>>()?;
		let agent = profile
			.agent
			.to_str()
			.context("observation inspection agent path is not UTF-8")?;
		let envp = [
			CString::new("PATH=/usr/bin:/bin")?,
			CString::new("LANG=C")?,
			CString::new("SHELL=/bin/sh")?,
			CString::new(format!("SSH_AUTH_SOCK={agent}"))?,
		];
		let executable = profile.inspection_executable(check_current)?;
		Ok(Self {
			executable,
			arguments: args.to_vec(),
			argv,
			envp,
			uid: unsafe { libc::geteuid() },
			#[cfg(test)]
			fault: None,
		})
	}

	fn install(self: &Arc<Self>, command: &mut Command) {
		let prepared = self.clone();
		// Core::command's original PDEATHSIG/parent check runs first. All
		// strings and ownership are prepared in the parent. This closure uses
		// only fixed stack arrays, pointer copies and Linux syscalls after fork.
		// It never returns to std's path-based execvp, including on exec error.
		unsafe {
			command.pre_exec(move || {
				if libc::geteuid() != prepared.uid {
					libc::_exit(127);
				}
				let mut argv = [std::ptr::null(); MAX_ARGUMENTS + 1];
				for (slot, value) in argv.iter_mut().zip(&prepared.argv) {
					*slot = value.as_ptr();
				}
				let mut envp = [std::ptr::null(); 5];
				for (slot, value) in envp.iter_mut().zip(&prepared.envp) {
					*slot = value.as_ptr();
				}
				#[cfg(test)]
				tests::before_exec(prepared.fault, prepared.executable.descriptor());
				libc::syscall(
					libc::SYS_execveat,
					prepared.executable.descriptor(),
					c"".as_ptr(),
					argv.as_ptr(),
					envp.as_ptr(),
					libc::AT_EMPTY_PATH,
				);
				libc::_exit(127)
			});
		}
	}
}

fn current(core: &Core, deadline: Instant) -> Result<()> {
	if core.stop.is_cancelled() || Instant::now() >= deadline {
		bail!("observation configuration inspection cancelled or expired");
	}
	Ok(())
}

fn current_request(core: &Core, deadline: Instant, cancel: &CancellationToken) -> Result<()> {
	current(core, deadline)?;
	if cancel.is_cancelled() {
		bail!("observation configuration request cancelled");
	}
	Ok(())
}

async fn bounded(stream: impl AsyncRead + Unpin, maximum: usize) -> Result<Vec<u8>> {
	let mut bytes = Vec::new();
	stream
		.take(maximum as u64 + 1)
		.read_to_end(&mut bytes)
		.await?;
	if bytes.len() > maximum {
		bail!("observation configuration inspection output exceeds its bound");
	}
	Ok(bytes)
}

async fn complete(
	core: &Core,
	prepared: &PreparedInspection,
	owned: &Arc<OwnedChild>,
	deadline: Instant,
	cancel: &CancellationToken,
) -> Result<Output> {
	let pipes = {
		let mut child = owned.child.lock().await;
		(child.stdin.take(), child.stdout.take(), child.stderr.take())
	};
	let mut stdin = pipes
		.0
		.context("observation inspection stdin unavailable")?;
	let stdout = pipes
		.1
		.context("observation inspection stdout unavailable")?;
	let stderr = pipes
		.2
		.context("observation inspection stderr unavailable")?;
	let io = async {
		let input = async {
			stdin.shutdown().await?;
			drop(stdin);
			Ok::<(), anyhow::Error>(())
		};
		let (_, stdout, stderr, status) = tokio::try_join!(
			input,
			bounded(stdout, STDOUT_LIMIT),
			bounded(stderr, STDERR_LIMIT),
			owned.wait()
		)?;
		Ok::<_, anyhow::Error>(Output {
			status,
			stdout,
			stderr,
		})
	};
	let output = tokio::select! {
		value = timeout_at(deadline, io) => value.context("observation configuration inspection deadline")??,
		_ = core.stop.cancelled() => bail!("observation configuration inspection cancelled"),
		_ = cancel.cancelled() => bail!("observation configuration request cancelled"),
	};
	if !output.status.success() {
		bail!("observation configuration inspection did not exit successfully");
	}
	#[cfg(test)]
	tests::pause_after_completion(owned).await?;
	// The original successful termination excludes Core's pre-exec _exit(127)
	// and this module's exec-error _exit(127). The fixed nonreturning execveat
	// closure excludes path fallback; arbitrary pre-exec hooks are not admitted.
	current_request(core, deadline, cancel)?;
	prepared
		.executable
		.verify_checked(&|| current_request(core, deadline, cancel))?;
	core.profile
		.verify_files_checked(&|| current_request(core, deadline, cancel))?;
	current_request(core, deadline, cancel)?;
	Ok(output)
}

pub(super) async fn capture(
	core: &Core,
	host: &str,
	mode: Mode,
	socket: &Path,
	deadline: Instant,
) -> Result<Output> {
	capture_with_activity(core, host, mode, socket, deadline, &core.stop, vec![]).await
}

/// The command is still constructed here from fixed configuration-inspection
/// arguments. Activity and cancellation do not grant arbitrary argv or live
/// process approval; the original child retains every supplied lease.
pub(super) async fn capture_with_activity(
	core: &Core,
	host: &str,
	mode: Mode,
	socket: &Path,
	deadline: Instant,
	cancel: &CancellationToken,
	leases: Vec<Arc<Lease>>,
) -> Result<Output> {
	current_request(core, deadline, cancel)?;
	let args = core.arguments(host, mode, socket, true)?;
	let prepared = Arc::new(PreparedInspection::new(&core.profile, &args, &|| {
		current_request(core, deadline, cancel)
	})?);
	execute_with_activity(core, prepared, deadline, cancel, leases).await
}

#[cfg(test)]
async fn execute(
	core: &Core,
	prepared: Arc<PreparedInspection>,
	deadline: Instant,
) -> Result<Output> {
	execute_with_activity(core, prepared, deadline, &core.stop, vec![]).await
}

async fn execute_with_activity(
	core: &Core,
	prepared: Arc<PreparedInspection>,
	deadline: Instant,
	cancel: &CancellationToken,
	leases: Vec<Arc<Lease>>,
) -> Result<Output> {
	current_request(core, deadline, cancel)?;
	if prepared.arguments.len() != prepared.argv.len()
		|| prepared
			.arguments
			.iter()
			.zip(&prepared.argv)
			.any(|(argument, executed)| argument.as_bytes() != executed.as_bytes())
	{
		bail!("observation inspection argv origin disagrees with its command");
	}
	let mut command = core.command(&prepared.arguments);
	command
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped());
	prepared.install(&mut command);
	let (owned, _) = core
		.register_child(command, leases, deadline, cancel)
		.await?;
	let outcome = if owned.pidfd.is_none() {
		Err(anyhow::anyhow!(
			"observation inspection original pidfd unavailable"
		))
	} else {
		complete(core, &prepared, &owned, deadline, cancel).await
	};
	if outcome.is_err() {
		core.stop.cancel();
		core.stop_child(&owned, Duration::ZERO).await?;
	}
	core.release(&owned).await?;
	outcome
}

#[cfg(test)]
#[path = "ssh_observation_inspection_tests.rs"]
mod tests;
