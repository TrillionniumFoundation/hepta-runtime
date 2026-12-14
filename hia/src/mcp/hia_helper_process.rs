// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded HIA helper execution with an owner independent of the caller's future.
//!
//! One OS thread owns spawn, both pipes, group cancellation and original-child
//! wait. Dropping an async caller only requests cancellation. Neither Tokio
//! runtime shutdown nor a dropped JoinHandle can abandon this Child ownership.

use std::{
	collections::BTreeMap,
	fs::{File, Permissions},
	future::Future,
	io::{self, Read, Seek, Write},
	os::{
		fd::{AsRawFd, FromRawFd},
		unix::{fs::PermissionsExt, process::CommandExt},
	},
	pin::Pin,
	process::{Child, Command, ExitStatus, Output, Stdio},
	sync::{
		atomic::{AtomicBool, Ordering},
		Arc, Mutex, OnceLock,
	},
	task::{Context, Poll},
	time::{Duration, Instant},
};
use tokio::sync::oneshot;

const TICK: Duration = Duration::from_millis(20);
const CLEANUP: Duration = Duration::from_secs(3);
const FRAME_MAX: usize = 8 << 20;
const SEALS: libc::c_int =
	libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;

pub(super) fn sealed(name: &std::ffi::CStr, bytes: &[u8], executable: bool) -> io::Result<File> {
	let fd =
		unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
	if fd < 0 {
		return Err(io::Error::last_os_error());
	}
	let mut file = unsafe { File::from_raw_fd(fd) };
	file.write_all(bytes)?;
	file.set_permissions(Permissions::from_mode(if executable {
		0o500
	} else {
		0o400
	}))?;
	if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } != 0 {
		return Err(io::Error::last_os_error());
	}
	// dup2/stdin inheritance shares the open-file description's current offset.
	// Sealing immutable bytes does not rewind the write cursor.
	file.rewind()?;
	Ok(file)
}

#[derive(Clone, Copy)]
pub(super) struct Limits {
	pub(super) stdout: usize,
	/// None preserves the identity filter's discarded-stderr contract.
	pub(super) stderr: Option<usize>,
	pub(super) timeout: Duration,
}

struct RegistryState {
	accepting: bool,
	next: u64,
	owners: BTreeMap<u64, Arc<AtomicBool>>,
	uncertain_cleanup: bool,
}

struct Registry(Mutex<RegistryState>);

impl Registry {
	fn new() -> Arc<Self> {
		Arc::new(Self(Mutex::new(RegistryState {
			accepting: true,
			next: 0,
			owners: BTreeMap::new(),
			uncertain_cleanup: false,
		})))
	}

	fn finish(&self, id: u64, uncertain: bool) {
		let mut state = self
			.0
			.lock()
			.unwrap_or_else(|poisoned| poisoned.into_inner());
		state.uncertain_cleanup |= uncertain;
		state.owners.remove(&id);
	}

	fn freeze(&self) {
		let mut state = self
			.0
			.lock()
			.unwrap_or_else(|poisoned| poisoned.into_inner());
		state.accepting = false;
		for cancellation in state.owners.values() {
			cancellation.store(true, Ordering::Release);
		}
	}
}

fn registry() -> &'static Arc<Registry> {
	static REGISTRY: OnceLock<Arc<Registry>> = OnceLock::new();
	REGISTRY.get_or_init(Registry::new)
}

pub(super) fn freeze() {
	registry().freeze();
}

async fn shutdown_registry(registry: &Registry) -> io::Result<()> {
	registry.freeze();
	let deadline = Instant::now() + CLEANUP;
	loop {
		{
			let state = registry
				.0
				.lock()
				.unwrap_or_else(|poisoned| poisoned.into_inner());
			if state.owners.is_empty() {
				return if state.uncertain_cleanup {
					Err(io::Error::other(
						"HIA helper original-child custody was lost",
					))
				} else {
					Ok(())
				};
			}
		}
		if Instant::now() >= deadline {
			return Err(io::Error::other(
				"HIA helper cleanup is incomplete; original owners remain retained",
			));
		}
		tokio::time::sleep(TICK).await;
	}
}

pub(super) async fn shutdown() -> io::Result<()> {
	shutdown_registry(registry()).await
}

pub(super) struct Helper {
	reply: oneshot::Receiver<io::Result<Output>>,
	cancellation: Arc<AtomicBool>,
}

impl Future for Helper {
	type Output = io::Result<Output>;
	fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
		match Pin::new(&mut self.reply).poll(cx) {
			Poll::Pending => Poll::Pending,
			Poll::Ready(Ok(result)) => Poll::Ready(result),
			Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::other(
				"HIA helper owner ended without a confirmed result",
			))),
		}
	}
}

impl Drop for Helper {
	fn drop(&mut self) {
		self.cancellation.store(true, Ordering::Release);
	}
}

struct Registration {
	registry: Arc<Registry>,
	id: u64,
	confirmed: bool,
}

impl Drop for Registration {
	fn drop(&mut self) {
		self.registry.finish(self.id, !self.confirmed);
	}
}

pub(super) fn start(image: &File, frame: Vec<u8>, limits: Limits) -> io::Result<Helper> {
	start_in(registry().clone(), image, frame, limits)
}

fn start_in(
	registry: Arc<Registry>,
	image: &File,
	frame: Vec<u8>,
	limits: Limits,
) -> io::Result<Helper> {
	if frame.len() > FRAME_MAX
		|| limits.stdout > FRAME_MAX + 8
		|| limits.stderr.is_some_and(|limit| limit > 65536)
		|| limits.timeout.is_zero()
	{
		return Err(io::Error::other(
			"HIA helper limits exceed their private protocol bounds",
		));
	}
	let deadline = Instant::now()
		.checked_add(limits.timeout)
		.ok_or_else(|| io::Error::other("HIA helper deadline overflow"))?;
	let image = image.try_clone()?;
	let cancellation = Arc::new(AtomicBool::new(false));
	let id = {
		let mut state = registry
			.0
			.lock()
			.unwrap_or_else(|poisoned| poisoned.into_inner());
		if !state.accepting {
			return Err(io::Error::other("HIA helper admission is closed"));
		}
		state.next = state
			.next
			.checked_add(1)
			.ok_or_else(|| io::Error::other("HIA helper identity exhausted"))?;
		let id = state.next;
		state.owners.insert(id, cancellation.clone());
		id
	};
	let (sender, reply) = oneshot::channel();
	let cancel = cancellation.clone();
	let registered = registry.clone();
	let spawned = std::thread::Builder::new()
		.name("hia-native-helper".into())
		.spawn(move || {
			let mut registration = Registration {
				registry: registered,
				id,
				confirmed: false,
			};
			let mut sender = Some(sender);
			let result = run_owner(image, frame, limits, deadline, &cancel, &mut sender);
			registration.confirmed = result.as_ref().is_ok_and(|(_, confirmed)| *confirmed);
			let result = match result {
				Ok((result, _)) => result,
				Err(error) => Err(error),
			};
			if let Some(sender) = sender {
				let _ = sender.send(result);
			}
		});
	if let Err(error) = spawned {
		registry.finish(id, false);
		return Err(error);
	}
	Ok(Helper {
		reply,
		cancellation,
	})
}

struct OriginalChild {
	child: Child,
	reaped: bool,
	lost: bool,
}

impl OriginalChild {
	fn exited(&mut self) -> io::Result<bool> {
		if self.reaped {
			return Ok(true);
		}
		if self.lost {
			return Err(io::Error::other("HIA helper child custody lost"));
		}
		let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
		loop {
			let result = unsafe {
				libc::waitid(
					libc::P_PID,
					self.child.id(),
					&mut info,
					libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
				)
			};
			if result == 0 {
				return Ok(unsafe { info.si_pid() } != 0);
			}
			let error = io::Error::last_os_error();
			if error.kind() == io::ErrorKind::Interrupted {
				continue;
			}
			self.lost = error.raw_os_error() == Some(libc::ECHILD);
			return Err(error);
		}
	}

	fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
		loop {
			match self.child.try_wait() {
				Ok(status) => {
					self.reaped |= status.is_some();
					return Ok(status);
				}
				Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
				Err(error) => {
					self.lost = error.raw_os_error() == Some(libc::ECHILD);
					return Err(error);
				}
			}
		}
	}

	fn stop(&mut self) -> io::Result<()> {
		if self.reaped {
			return Ok(());
		}
		if self.lost {
			return Err(io::Error::other(
				"HIA helper child custody lost; refusing numeric signal",
			));
		}
		// WNOWAIT proves this unreaped child still belongs to this owner before
		// signalling its private group. A foreign reap must not target a reused PID.
		self.exited()?;
		let result = unsafe { libc::kill(-(self.child.id() as libc::pid_t), libc::SIGKILL) };
		if result != 0 {
			let error = io::Error::last_os_error();
			if error.raw_os_error() != Some(libc::ESRCH) {
				return Err(error);
			}
		}
		Ok(())
	}
}

impl Drop for OriginalChild {
	fn drop(&mut self) {
		if self.reaped || self.lost {
			return;
		}
		while !self.reaped && !self.lost {
			let _ = self.stop();
			// This is the independent owner thread, never an async executor poll.
			// An exceptional unwind still retains the original Child through wait.
			let _ = self.try_wait();
			if !self.reaped && !self.lost {
				std::thread::sleep(TICK);
			}
		}
	}
}

fn stopped(cancellation: &AtomicBool, deadline: Instant) -> io::Result<()> {
	if cancellation.load(Ordering::Acquire) {
		Err(io::Error::new(
			io::ErrorKind::Interrupted,
			"HIA helper cancelled",
		))
	} else if Instant::now() >= deadline {
		Err(io::Error::new(
			io::ErrorKind::TimedOut,
			"HIA helper deadline expired",
		))
	} else {
		Ok(())
	}
}

fn run_owner(
	image: File,
	frame: Vec<u8>,
	limits: Limits,
	deadline: Instant,
	cancellation: &AtomicBool,
	sender: &mut Option<oneshot::Sender<io::Result<Output>>>,
) -> io::Result<(io::Result<Output>, bool)> {
	// No child exists on these failures; they are confirmed non-execution.
	let prepare = || -> io::Result<Child> {
		stopped(cancellation, deadline)?;
		let seals = unsafe { libc::fcntl(image.as_raw_fd(), libc::F_GET_SEALS) };
		if seals < 0 || seals & SEALS != SEALS {
			return Err(io::Error::other(
				"HIA helper executable is not fully sealed",
			));
		}
		let input = sealed(c"hia-helper-frame", &frame, false)?;
		let parent = std::process::id() as libc::pid_t;
		let mut command = Command::new(format!("/proc/self/fd/{}", image.as_raw_fd()));
		command
			.env_clear()
			.stdin(Stdio::from(input))
			.stdout(Stdio::piped())
			.stderr(if limits.stderr.is_some() {
				Stdio::piped()
			} else {
				Stdio::null()
			})
			.process_group(0);
		// Only async-signal-safe Linux syscalls run between fork and exec.
		unsafe {
			command.pre_exec(move || {
				if libc::getppid() != parent {
					return Err(io::Error::from_raw_os_error(libc::ECHILD));
				}
				if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
					return Err(io::Error::last_os_error());
				}
				if libc::getppid() != parent {
					return Err(io::Error::from_raw_os_error(libc::ECHILD));
				}
				Ok(())
			});
		}
		stopped(cancellation, deadline)?;
		command.spawn()
	};
	let child = match prepare() {
		Ok(child) => child,
		Err(error) => return Ok((Err(error), true)),
	};
	let mut child = OriginalChild {
		child,
		reaped: false,
		lost: false,
	};
	match collect(&mut child, limits, deadline, cancellation) {
		Ok(output) => Ok((Ok(output), true)),
		Err(error) => {
			let mut signal = child.stop();
			if child.lost {
				return Err(signal
					.err()
					.unwrap_or_else(|| io::Error::other("HIA helper child custody lost")));
			}
			let cleanup = Instant::now() + CLEANUP;
			loop {
				if signal.is_err() {
					signal = child.stop();
					if child.lost {
						return Err(io::Error::other("HIA helper child custody lost"));
					}
				}
				match child.try_wait() {
					Ok(Some(_)) => return Ok((Err(error), signal.is_ok())),
					Err(wait_error) if child.lost => return Err(wait_error),
					// An observation error is not ECHILD and cannot justify dropping
					// the original owner. Retain it even beyond the caller's deadline.
					Ok(None) | Err(_) => {}
				}
				if Instant::now() >= cleanup {
					if let Some(sender) = sender.take() {
						let _ = sender.send(Err(io::Error::other(format!(
							"{error}; cleanup incomplete, original HIA helper owner retained"
						))));
					}
				}
				std::thread::sleep(TICK);
			}
		}
	}
}

fn nonblocking(fd: libc::c_int) -> io::Result<()> {
	let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
	if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
		return Err(io::Error::last_os_error());
	}
	Ok(())
}

fn read_turn(reader: &mut impl Read, bytes: &mut Vec<u8>, limit: usize) -> io::Result<bool> {
	let mut buffer = [0_u8; 8192];
	let remaining = limit - bytes.len();
	let allowed = buffer.len().min(remaining.saturating_add(1));
	match reader.read(&mut buffer[..allowed]) {
		Ok(0) => Ok(true),
		Ok(count) if count > remaining => {
			Err(io::Error::other("HIA helper stream exceeds its byte bound"))
		}
		Ok(count) => {
			let capacity = bytes
				.capacity()
				.saturating_mul(2)
				.max(bytes.len() + count)
				.min(limit);
			bytes
				.try_reserve_exact(capacity - bytes.len())
				.map_err(io::Error::other)?;
			bytes.extend_from_slice(&buffer[..count]);
			Ok(false)
		}
		Err(error)
			if matches!(
				error.kind(),
				io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
			) =>
		{
			Ok(false)
		}
		Err(error) => Err(error),
	}
}

fn collect(
	child: &mut OriginalChild,
	limits: Limits,
	deadline: Instant,
	cancellation: &AtomicBool,
) -> io::Result<Output> {
	let mut stdout = child
		.child
		.stdout
		.take()
		.ok_or_else(|| io::Error::other("HIA helper stdout absent"))?;
	let mut stderr = child.child.stderr.take();
	nonblocking(stdout.as_raw_fd())?;
	if let Some(stderr) = &stderr {
		nonblocking(stderr.as_raw_fd())?;
	}
	let (mut out, mut err) = (Vec::new(), Vec::new());
	let (mut out_eof, mut err_eof) = (false, stderr.is_none());
	loop {
		stopped(cancellation, deadline)?;
		if out_eof && err_eof && child.exited()? {
			// Reap only after the owned group has been retired. A helper that
			// forked and closed both pipes cannot leave a running descendant
			// in this same private process group. This is not a syscall sandbox.
			child.stop()?;
			if let Some(status) = child.try_wait()? {
				return Ok(Output {
					status,
					stdout: out,
					stderr: err,
				});
			}
		}
		let mut fds = [
			libc::pollfd {
				fd: if out_eof { -1 } else { stdout.as_raw_fd() },
				events: libc::POLLIN,
				revents: 0,
			},
			libc::pollfd {
				fd: if err_eof {
					-1
				} else {
					stderr.as_ref().map_or(-1, AsRawFd::as_raw_fd)
				},
				events: libc::POLLIN,
				revents: 0,
			},
		];
		let millis = (deadline
			.saturating_duration_since(Instant::now())
			.min(TICK)
			.as_millis() as i32)
			.max(1);
		if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) } < 0 {
			let error = io::Error::last_os_error();
			if error.kind() == io::ErrorKind::Interrupted {
				continue;
			}
			return Err(error);
		}
		if !out_eof && fds[0].revents != 0 {
			out_eof = read_turn(&mut stdout, &mut out, limits.stdout)?;
		}
		if !err_eof && fds[1].revents != 0 {
			if let (Some(stderr), Some(limit)) = (&mut stderr, limits.stderr) {
				err_eof = read_turn(stderr, &mut err, limit)?;
			}
		}
	}
}

#[cfg(all(test, target_arch = "x86_64"))]
#[path = "hia_helper_process_tests.rs"]
pub(super) mod tests;
