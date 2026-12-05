// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
//! One authenticated master per active request, owned by the direct SSH actor.
//! Setup is singleflight per configured endpoint; authenticated work is unbounded.
use super::{Cancellation, Core, OwnedChild, Request, QUEUED, REAP};
use anyhow::{anyhow, bail, Context, Result};
use ring::rand::{SecureRandom, SystemRandom};
use std::future::Future;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Output, Stdio};
use std::sync::atomic::AtomicU8;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::time::{timeout, timeout_at, Instant};
use tokio_util::sync::CancellationToken;

#[cfg(test)]
#[path = "ssh_direct_master_tests.rs"]
mod tests;

pub(super) struct Plan {
	pub host: super::super::super::config::HostConfig,
	pub command: String,
}

type Drain = Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send>>;

struct SocketRoot {
	path: PathBuf,
	socket: PathBuf,
	identity: (u64, u64),
}

impl SocketRoot {
	async fn create() -> Result<Self> {
		let parent = tokio::fs::canonicalize(std::env::temp_dir()).await?;
		let mut nonce = [0u8; 8];
		SystemRandom::new()
			.fill(&mut nonce)
			.map_err(|_| anyhow!("SSH private socket entropy unavailable"))?;
		let name = nonce
			.iter()
			.map(|byte| format!("{byte:02x}"))
			.collect::<String>();
		let path = parent.join(format!("hs-{name}"));
		let socket = path.join("c");
		// OpenSSH publishes a temporary path with '.' and sixteen random bytes.
		let address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
		if socket.as_os_str().as_encoded_bytes().len() + 18 > address.sun_path.len() {
			bail!("owned SSH socket path exceeds platform publication bound; no command submitted");
		}
		let mut builder = tokio::fs::DirBuilder::new();
		builder.mode(0o700).create(&path).await?;
		let metadata = tokio::fs::symlink_metadata(&path).await.with_context(|| {
			format!(
				"created SSH directory {} has unconfirmed identity; cleanup incomplete",
				path.display()
			)
		})?;
		let value = Self {
			path,
			socket,
			identity: (metadata.dev(), metadata.ino()),
		};
		if let Err(error) = value.verify().await {
			let cleanup = value.remove().await;
			return after_cleanup(Err(error), cleanup);
		}
		Ok(value)
	}

	async fn verify(&self) -> Result<()> {
		let metadata = tokio::fs::symlink_metadata(&self.path).await?;
		if !metadata.is_dir()
			|| metadata.uid() != unsafe { libc::geteuid() }
			|| metadata.mode() & 0o777 != 0o700
			|| (metadata.dev(), metadata.ino()) != self.identity
		{
			bail!("owned SSH private directory identity changed");
		}
		Ok(())
	}

	async fn control(&self, pid: u32) -> Result<Option<UnixStream>> {
		self.verify().await?;
		let metadata = match tokio::fs::symlink_metadata(&self.socket).await {
			Ok(value) => value,
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
			Err(error) => return Err(error.into()),
		};
		if !metadata.file_type().is_socket() || metadata.uid() != unsafe { libc::geteuid() } {
			bail!("owned SSH control path is not a private socket");
		}
		if metadata.nlink() == 2 {
			return Ok(None);
		}
		if metadata.nlink() != 1 {
			bail!("owned SSH socket link identity differs");
		}
		let peer = UnixStream::connect(&self.socket).await?;
		let credentials = peer.peer_cred()?;
		#[cfg(not(target_os = "macos"))]
		let observed_pid = credentials
			.pid()
			.and_then(|value| u32::try_from(value).ok());
		#[cfg(target_os = "macos")]
		let observed_pid = {
			use std::os::fd::AsRawFd;
			let mut value: libc::pid_t = 0;
			let mut length = std::mem::size_of_val(&value) as libc::socklen_t;
			let result = unsafe {
				libc::getsockopt(
					peer.as_raw_fd(),
					0,
					libc::LOCAL_PEERPID,
					(&mut value as *mut libc::pid_t).cast(),
					&mut length,
				)
			};
			if result != 0 {
				return Err(std::io::Error::last_os_error().into());
			}
			if length as usize != std::mem::size_of_val(&value) {
				bail!("owned SSH socket peer PID length differs");
			}
			u32::try_from(value).ok()
		};
		if credentials.uid() != unsafe { libc::geteuid() } || observed_pid != Some(pid) {
			bail!("control socket peer is not this original master");
		}
		let after = tokio::fs::symlink_metadata(&self.socket).await?;
		if (metadata.dev(), metadata.ino()) != (after.dev(), after.ino()) {
			bail!("owned SSH control socket changed during readiness");
		}
		Ok(Some(peer))
	}

	async fn remove(self) -> Result<()> {
		let path = self.path.clone();
		self.remove_verified()
			.await
			.with_context(|| format!("owned SSH directory {} cleanup incomplete", path.display()))
	}

	async fn remove_verified(self) -> Result<()> {
		self.verify().await?;
		match tokio::fs::symlink_metadata(&self.socket).await {
			Ok(metadata)
				if metadata.file_type().is_socket()
					&& metadata.uid() == unsafe { libc::geteuid() } =>
			{
				tokio::fs::remove_file(&self.socket).await?
			}
			Ok(_) => bail!("refusing removal of an unexpected SSH control entry"),
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
			Err(error) => return Err(error.into()),
		}
		// Never recursively remove an unrecognized entry after an interrupted publish.
		tokio::fs::remove_dir(self.path)
			.await
			.context("owned SSH directory cleanup incomplete")
	}
}

fn helper(request: &Request, command: Command) -> Request {
	let (reply, _) = oneshot::channel();
	Request {
		target: request.target.clone(),
		command,
		input: vec![],
		deadline: request.deadline,
		cancel: Arc::new(Cancellation {
			token: request.cancel.token.clone(),
			phase: AtomicU8::new(QUEUED),
		}),
		reply,
		entry: None,
		master_plan: None,
		isolated_group: true,
		#[cfg(target_os = "macos")]
		guarded_master: true,
	}
}

fn command(socket: &Path, master: bool) -> Command {
	super::super::multiplex_command(socket, master)
}

async fn packet(stream: &mut UnixStream) -> Result<Vec<u8>> {
	let length = stream.read_u32().await? as usize;
	if !(4..=65_536).contains(&length) {
		bail!("invalid owned SSH control packet length");
	}
	let mut bytes = vec![0u8; length];
	stream.read_exact(&mut bytes).await?;
	Ok(bytes)
}

async fn confirm(
	core: &Core,
	deadline: Instant,
	cancel: &CancellationToken,
	root: &SocketRoot,
	pid: u32,
) -> Result<()> {
	let mut stream = loop {
		core.active(deadline, cancel)?;
		if let Some(value) = root.control(pid).await? {
			break value;
		}
		tokio::time::sleep(Duration::from_millis(10)).await;
	};
	// Only the non-effectful HELLO and ALIVE_CHECK protocol are implemented.
	// No command or descriptor is sent on this connection, including on timeout.
	let hello = packet(&mut stream).await?;
	if hello.len() < 8 || hello[..4] != 1u32.to_be_bytes() || hello[4..8] != 4u32.to_be_bytes() {
		bail!("owned SSH control protocol differs; no command submitted");
	}
	let mut request_bytes = Vec::with_capacity(24);
	for value in [8u32, 1, 4, 8, 0x1000_0004, 1] {
		request_bytes.extend_from_slice(&value.to_be_bytes());
	}
	stream.write_all(&request_bytes).await?;
	let alive = packet(&mut stream).await?;
	if alive.len() != 12
		|| alive[..4] != 0x8000_0005u32.to_be_bytes()
		|| alive[4..8] != 1u32.to_be_bytes()
		|| alive[8..] != pid.to_be_bytes()
	{
		bail!("owned SSH master readiness identity differs; no command submitted");
	}
	root.verify().await?;
	Ok(())
}

async fn actual_pid(master: &OwnedChild) -> Result<u32> {
	#[cfg(not(target_os = "macos"))]
	{
		master
			.state
			.lock()
			.await
			.child
			.id()
			.context("original SSH master PID unavailable")
	}
	#[cfg(target_os = "macos")]
	loop {
		{
			let mut state = master.state.lock().await;
			let original = state
				.child
				.id()
				.context("original SSH guardian PID unavailable")?;
			if let Some(lease) = &mut state.guardian {
				if lease.guardian_pid() != original {
					bail!("original SSH guardian PID differs");
				}
				lease
					.try_progress()
					.context("original SSH guardian identity receipt")?;
				if lease.terminal().is_some() {
					bail!("original SSH master ended before readiness");
				}
				if let Some(pid) = lease.actual_pid()? {
					return Ok(pid);
				}
			} else {
				return state
					.child
					.id()
					.context("original SSH master PID unavailable");
			}
		}
		tokio::time::sleep(Duration::from_millis(10)).await;
	}
}

fn after_cleanup<T>(outcome: Result<T>, cleanup: Result<()>) -> Result<T> {
	match (outcome, cleanup) {
		(Ok(value), Ok(())) => Ok(value),
		(Err(error), Ok(())) => Err(error),
		(Ok(_), Err(cleanup)) => Err(cleanup),
		(Err(error), Err(cleanup)) => {
			Err(error.context(format!("SSH cleanup also failed: {cleanup:#}")))
		}
	}
}

async fn retire(
	core: &Core,
	master: &Arc<OwnedChild>,
	root: SocketRoot,
	drain: &mut Drain,
	drained: bool,
) -> Result<()> {
	if let Err(error) = master.stop_and_reap().await {
		core.stop.cancel();
		return Err(error.context(format!(
			"SSH master custody and directory {} retained; cleanup incomplete",
			root.path.display()
		)));
	}
	let released = core.release(master).await;
	let diagnostic = if drained {
		Ok(())
	} else {
		timeout(REAP, drain)
			.await
			.context("original master diagnostic drain deadline")
			.and_then(|value| value.map(|_| ()))
	};
	// Reaping, diagnostics, and directory cleanup retain each failure. A pipe
	// error must not skip removal of a confirmed, now inactive private root.
	let removed = root.remove().await;
	after_cleanup(after_cleanup(released, diagnostic), removed)
}

pub(super) async fn capture(core: &Core, request: &mut Request) -> Result<Output> {
	let plan = request
		.master_plan
		.take()
		.context("configured SSH master plan missing")?;
	let setup = super::super::handshake::acquire(
		&request.target,
		request.deadline,
		&request.cancel.token,
		&core.stop,
	)
	.await?;
	let root = SocketRoot::create().await?;
	let mut start = command(&root.socket, true);
	start
		.arg(&plan.host.ssh_target)
		.stdin(Stdio::null())
		.stdout(Stdio::null())
		.stderr(Stdio::piped())
		.kill_on_drop(true);
	let master = match core.spawn(&mut helper(request, start)) {
		Ok(value) => value,
		Err(error) => {
			return after_cleanup(Err(error), root.remove().await);
		}
	};
	#[cfg(all(test, unix))]
	core.hooks.master_roots.lock().unwrap().push(master.clone());
	let pipes = {
		let mut state = master.state.lock().await;
		match (state.child.id(), state.child.stderr.take()) {
			(Some(pid), Some(stderr)) => Ok((pid, stderr)),
			_ => Err(anyhow!(
				"original master identity or diagnostics unavailable"
			)),
		}
	};
	let (_original_pid, stderr) = match pipes {
		Ok(value) => value,
		Err(error) => {
			core.stop.cancel();
			master.stop_and_reap().await?;
			core.release(&master).await?;
			root.remove().await?;
			return Err(error);
		}
	};
	let mut drain: Drain = Box::pin(super::super::read_bounded(stderr));
	let mut drained = false;
	let deadline = request.deadline;
	let cancel = request.cancel.token.clone();
	let ready = tokio::select! {
		biased;
		_ = request.cancel.token.cancelled() => Err(anyhow!("cancelled during SSH setup; no command submitted")),
		_ = core.stop.cancelled() => Err(anyhow!("stopped during SSH setup; no command submitted")),
		value = &mut drain => { drained = true; value.and_then(|_| Err(anyhow!("original SSH master ended before readiness; no command submitted"))) },
		value = timeout_at(deadline, async {
			let actual = actual_pid(&master).await?;
			confirm(core, deadline, &cancel, &root, actual).await
		}) =>
			value.context("original deadline during SSH setup; no command submitted").and_then(|value| value),
	};
	if let Err(error) = ready {
		let cleanup = retire(core, &master, root, &mut drain, drained).await;
		if cleanup.is_err() {
			core.stop.cancel();
		}
		return after_cleanup(Err(error), cleanup);
	}
	// Authenticated requests no longer hold an endpoint setup permit. Each owns
	// a different master, so neither execution nor MaxSessions imposes a count gate.
	drop(setup);
	let mut slave = command(&root.socket, false);
	slave
		.arg(&plan.host.ssh_target)
		.arg(&plan.command)
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.kill_on_drop(true);
	request.command = slave;
	let original_cancel = request.cancel.clone();
	let outcome = {
		let capture = core.capture(request);
		tokio::pin!(capture);
		loop {
			tokio::select! {
				value = &mut capture => break value,
				value = &mut drain, if !drained => {
					drained = true;
					if value.is_err() {
						// Keep polling the original slave owner through its cleanup;
						// never drop a spawned capture future to return this error.
						original_cancel.cancel();
					}
				},
			}
		}
	};
	let cleanup = retire(core, &master, root, &mut drain, drained).await;
	if cleanup.is_err() {
		core.stop.cancel();
	}
	after_cleanup(outcome, cleanup)
}
