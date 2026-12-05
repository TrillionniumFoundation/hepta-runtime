// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Native original-child custody for Darwin, including controller SIGKILL.
//!
//! The Tokio Child is a guardian; its one original child executes the unchanged
//! Command. The guardian owns that child's independent process group until an
//! original wait. It never execs a helper or resolves a helper path. Production
//! integration uses this on Darwin; Linux is supported here for primitive tests
//! and must not also install the controller's existing PDEATHSIG pre_exec hook.
//!
//! All preparation, allocation and Rust ownership changes happen before fork.
//! The guardian branch calls native syscalls and _exit only. Darwin's audited
//! proc_pidinfo wrapper is a single __proc_info syscall plus errno translation:
//! libsyscall/wrappers/libproc/libproc.c. PROC_PIDLISTFDS returns the first records
//! fitting the supplied buffer (bsd/kern/proc_info.c), so repeated close batches
//! cover arbitrarily high descriptors, including std's private exec-error pipe.
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use tokio::process::{Child, Command};

const MAGIC: i32 = 0x4849_4147;
const VERSION: i32 = 1;
const WORDS: usize = 12;
const BYTES: usize = WORDS * std::mem::size_of::<i32>();
const HELLO: i32 = 1;
const TERMINAL: i32 = 2;
pub(super) const NATURAL_EXIT: i32 = 0;
pub(super) const LEASE_ENDED: i32 = 1;
pub(super) const CONTROLLER_ENDED: i32 = 2;
pub(super) const RECEIPT_FAILED: i32 = 3;
pub(super) const GUARDIAN_FAILED: i32 = 4;

struct ChildEnds {
	lease: AtomicI32,
	receipt: AtomicI32,
}

impl ChildEnds {
	fn close(&self) {
		for slot in [&self.lease, &self.receipt] {
			let fd = slot.swap(-1, Ordering::AcqRel);
			if fd >= 0 {
				unsafe {
					libc::close(fd);
				}
			}
		}
	}
}

impl Drop for ChildEnds {
	fn drop(&mut self) {
		self.close();
	}
}

/// A single-use prepared spawn. It owns every descriptor until spawn returns.
pub(super) struct Prepared {
	controller: libc::pid_t,
	lease_parent: OwnedFd,
	receipt_parent: OwnedFd,
	child: Arc<ChildEnds>,
}

impl Prepared {
	pub(super) fn new() -> io::Result<Self> {
		let (lease_child, lease_parent) = socket_pair()?;
		let (receipt_parent, receipt_child) = receipt_pipe()?;
		// Validate and bind the native Darwin entry point before the first fork;
		// no dyld lazy binding or user-space allocation is needed in guardian.
		#[cfg(target_os = "macos")]
		unsafe {
			let mut entries: [libc::proc_fdinfo; 128] = std::mem::zeroed();
			if libc::proc_pidinfo(
				libc::getpid(),
				libc::PROC_PIDLISTFDS,
				0,
				entries.as_mut_ptr().cast(),
				std::mem::size_of_val(&entries) as i32,
			) <= 0
			{
				return Err(io::Error::last_os_error());
			}
		}
		Ok(Self {
			controller: unsafe { libc::getpid() },
			lease_parent,
			receipt_parent,
			child: Arc::new(ChildEnds {
				lease: AtomicI32::new(lease_child.into_raw_fd()),
				receipt: AtomicI32::new(receipt_child.into_raw_fd()),
			}),
		})
	}

	/// Attach exactly one guardian and spawn the original Command once.
	/// Reusing this Command after this call fails closed before touching old FDs.
	pub(super) fn spawn(self, command: &mut Command) -> io::Result<(Child, Lease)> {
		if unsafe { libc::getpid() } != self.controller {
			return Err(io::Error::from_raw_os_error(libc::ECHILD));
		}
		let ends = Arc::clone(&self.child);
		let controller = self.controller;
		let parent_lease = self.lease_parent.as_raw_fd();
		let parent_receipt = self.receipt_parent.as_raw_fd();
		// Killing this guardian on Child drop would discard actual SSH custody.
		// Lease drop requests cleanup; the independent owner still waits Child.
		command.kill_on_drop(false).process_group(0);
		unsafe {
			command.pre_exec(move || {
				let lease = ends.lease.load(Ordering::Acquire);
				let receipt = ends.receipt.load(Ordering::Acquire);
				if lease < 0 || receipt < 0 {
					return Err(io::Error::from_raw_os_error(libc::EBADF));
				}
				native_pre_exec(controller, lease, receipt, parent_lease, parent_receipt)
					.map_err(io::Error::from_raw_os_error)
			});
		}
		let spawned = command.spawn();
		// Close even on exec failure. std already waited the original guardian
		// on its original exec-error path; no failed operation is respawned.
		self.child.close();
		let child = spawned?;
		let lease = Lease {
			guardian: child.id().unwrap_or(0),
			parent: Some(self.lease_parent),
			receipt: self.receipt_parent,
			frame: [0; BYTES],
			used: 0,
			identity: None,
			startup_error: 0,
			terminal: None,
			eof: false,
		};
		Ok((child, lease))
	}
}

/// The receipt proves an original wait of actual_pid, not a wait of the guardian.
#[derive(Clone, Copy, Debug)]
pub(super) struct Terminal {
	pub guardian_pid: u32,
	pub actual_pid: u32,
	pub actual_pgid: u32,
	pub status: ExitStatus,
	pub reason: i32,
	pub signal_errno: i32,
	pub wait_errno: i32,
	pub setup_errno: i32,
	pub exited_before_signal: bool,
}

pub(super) struct Lease {
	guardian: u32,
	parent: Option<OwnedFd>,
	receipt: OwnedFd,
	frame: [u8; BYTES],
	used: usize,
	identity: Option<(u32, u32)>,
	startup_error: i32,
	terminal: Option<Terminal>,
	eof: bool,
}

impl Lease {
	pub(super) fn guardian_pid(&self) -> u32 {
		self.guardian
	}

	pub(super) fn request_stop(&mut self) {
		if let Some(fd) = self.parent.take() {
			// shutdown affects this endpoint even if an unrelated concurrent
			// fork temporarily inherited a duplicate before CLOEXEC was set.
			// No write and therefore no SIGPIPE in the embedding controller.
			unsafe {
				libc::shutdown(fd.as_raw_fd(), libc::SHUT_WR);
			}
		}
	}

	pub(super) fn actual_pid(&self) -> io::Result<Option<u32>> {
		if self.startup_error != 0 {
			return Err(io::Error::from_raw_os_error(self.startup_error));
		}
		Ok(self.identity.map(|pair| pair.0))
	}

	pub(super) fn terminal(&self) -> Option<Terminal> {
		self.terminal
	}

	/// Nonblocking; the owner applies its existing operation/reap deadline.
	/// Cancellation never moves or discards the accumulated receipt bytes.
	pub(super) fn try_progress(&mut self) -> io::Result<()> {
		if self.eof {
			return if self.terminal.is_some() {
				Ok(())
			} else {
				Err(invalid_receipt())
			};
		}
		loop {
			let n = unsafe {
				libc::read(
					self.receipt.as_raw_fd(),
					self.frame.as_mut_ptr().add(self.used).cast(),
					BYTES - self.used,
				)
			};
			if n > 0 {
				self.used += n as usize;
				if self.used == BYTES {
					self.accept_frame()?;
					self.used = 0;
				}
			} else if n == 0 {
				self.eof = true;
				return if self.used == 0 && self.terminal.is_some() {
					Ok(())
				} else {
					Err(invalid_receipt())
				};
			} else {
				let error = io::Error::last_os_error();
				if error.kind() == io::ErrorKind::Interrupted {
					continue;
				}
				if error.kind() == io::ErrorKind::WouldBlock {
					return Ok(());
				}
				return Err(error);
			}
		}
	}

	fn accept_frame(&mut self) -> io::Result<()> {
		let mut words = [0i32; WORDS];
		for (index, value) in words.iter_mut().enumerate() {
			let start = index * 4;
			*value = i32::from_ne_bytes([
				self.frame[start],
				self.frame[start + 1],
				self.frame[start + 2],
				self.frame[start + 3],
			]);
		}
		if words[0] != MAGIC
			|| words[1] != VERSION
			|| words[3] <= 0
			|| words[3] as u32 != self.guardian
			|| words[4] <= 0
			|| (words[5] != words[4] && !(words[5] == 0 && words[10] != 0))
			|| words[8] < 0
			|| words[9] < 0
			|| words[10] < 0
		{
			return Err(invalid_receipt());
		}
		let identity = (words[4] as u32, words[5] as u32);
		match words[2] {
			HELLO
				if self.identity.is_none()
					&& self.terminal.is_none()
					&& words[6..10] == [0; 4]
					&& words[11] == 0 =>
			{
				self.identity = Some(identity);
				self.startup_error = words[10];
			}
			TERMINAL
				if self.identity == Some(identity)
					&& self.terminal.is_none()
					&& (NATURAL_EXIT..=GUARDIAN_FAILED).contains(&words[7])
					&& (0..=1).contains(&words[11])
					&& words[10] == self.startup_error =>
			{
				self.terminal = Some(Terminal {
					guardian_pid: self.guardian,
					actual_pid: identity.0,
					actual_pgid: identity.1,
					status: ExitStatus::from_raw(words[6]),
					reason: words[7],
					signal_errno: words[8],
					wait_errno: words[9],
					setup_errno: words[10],
					exited_before_signal: words[11] == 1,
				});
			}
			_ => return Err(invalid_receipt()),
		}
		Ok(())
	}
}

impl Drop for Lease {
	fn drop(&mut self) {
		self.request_stop();
	}
}

fn invalid_receipt() -> io::Error {
	io::Error::new(
		io::ErrorKind::InvalidData,
		"original SSH guardian receipt is incomplete or differs",
	)
}

fn cloexec(fd: RawFd) -> io::Result<()> {
	if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
		return Err(io::Error::last_os_error());
	}
	Ok(())
}

fn outside_stdio(fd: OwnedFd) -> io::Result<OwnedFd> {
	if fd.as_raw_fd() >= 3 {
		return Ok(fd);
	}
	let moved = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
	if moved < 0 {
		return Err(io::Error::last_os_error());
	}
	Ok(unsafe { OwnedFd::from_raw_fd(moved) })
}

fn socket_pair() -> io::Result<(OwnedFd, OwnedFd)> {
	let mut fds = [-1; 2];
	if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) } != 0 {
		return Err(io::Error::last_os_error());
	}
	let pair = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
	cloexec(fds[0])?;
	cloexec(fds[1])?;
	Ok((outside_stdio(pair.0)?, outside_stdio(pair.1)?))
}

fn receipt_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
	let mut fds = [-1; 2];
	if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
		return Err(io::Error::last_os_error());
	}
	let pair = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
	for fd in fds {
		cloexec(fd)?;
		if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
			return Err(io::Error::last_os_error());
		}
	}
	Ok((outside_stdio(pair.0)?, outside_stdio(pair.1)?))
}

// No Rust allocation, locks, destructors, logging or environment access below.
unsafe fn native_pre_exec(
	controller: libc::pid_t,
	lease: RawFd,
	receipt: RawFd,
	parent_lease: RawFd,
	parent_receipt: RawFd,
) -> Result<(), i32> {
	if libc::getppid() != controller {
		return Err(libc::ECHILD);
	}
	let mut mask: libc::sigset_t = std::mem::zeroed();
	let mut old_mask: libc::sigset_t = std::mem::zeroed();
	let mut old_chld: libc::sigaction = std::mem::zeroed();
	let mut old_pipe: libc::sigaction = std::mem::zeroed();
	let mut action: libc::sigaction = std::mem::zeroed();
	libc::sigfillset(&mut mask);
	if libc::sigprocmask(libc::SIG_SETMASK, &mask, &mut old_mask) != 0 {
		return Err(errno());
	}
	action.sa_sigaction = libc::SIG_DFL;
	if libc::sigaction(libc::SIGCHLD, &action, &mut old_chld) != 0 {
		return Err(errno());
	}
	action.sa_sigaction = libc::SIG_IGN;
	if libc::sigaction(libc::SIGPIPE, &action, &mut old_pipe) != 0 {
		return Err(errno());
	}
	if libc::setpgid(0, 0) != 0 {
		return Err(errno());
	}
	let guardian = libc::getpid();
	let child = libc::fork();
	if child < 0 {
		return Err(errno());
	}
	if child == 0 {
		libc::close(lease);
		libc::close(receipt);
		libc::close(parent_lease);
		libc::close(parent_receipt);
		if libc::setpgid(0, 0) != 0 {
			return Err(errno());
		}
		if libc::sigaction(libc::SIGCHLD, &old_chld, std::ptr::null_mut()) != 0
			|| libc::sigaction(libc::SIGPIPE, &old_pipe, std::ptr::null_mut()) != 0
			|| libc::sigprocmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut()) != 0
		{
			return Err(errno());
		}
		if libc::getppid() != guardian {
			return Err(libc::ECHILD);
		}
		return Ok(());
	}
	guardian_main(controller, guardian, child, lease, receipt)
}

unsafe fn guardian_main(
	controller: libc::pid_t,
	guardian: libc::pid_t,
	child: libc::pid_t,
	lease: RawFd,
	receipt: RawFd,
) -> ! {
	let mut setup_errno = close_except(lease, receipt);
	let mut pgid = child;
	// Both branches establish the actual child's independent group. EACCES is
	// possible after its exec; only its exact observed PG identity accepts it.
	if libc::setpgid(child, child) != 0 && libc::getpgid(child) != child {
		if setup_errno == 0 {
			setup_errno = errno();
		}
		pgid = 0;
	}
	let mut record = [
		MAGIC,
		VERSION,
		HELLO,
		guardian,
		child,
		pgid,
		0,
		0,
		0,
		0,
		setup_errno,
		0,
	];
	let sent = write_record(receipt, &record);
	let mut reason = if !sent {
		RECEIPT_FAILED
	} else if setup_errno != 0 {
		GUARDIAN_FAILED
	} else {
		NATURAL_EXIT
	};
	let mut exited = false;
	if reason == NATURAL_EXIT {
		loop {
			let observed = observe_exit(child);
			if observed != 0 {
				exited = observed == 1;
				if observed < 0 {
					reason = GUARDIAN_FAILED;
				}
				break;
			}
			// This direct ancestry check also closes the CLOEXEC-creation
			// window in an embedding process with unrelated concurrent forks.
			if libc::getppid() != controller {
				reason = CONTROLLER_ENDED;
				break;
			}
			let mut event = libc::pollfd {
				fd: lease,
				events: libc::POLLIN,
				revents: 0,
			};
			let polled = libc::poll(&mut event, 1, 20);
			if polled > 0 {
				reason = LEASE_ENDED;
				break;
			}
			if polled < 0 && errno() != libc::EINTR {
				reason = GUARDIAN_FAILED;
				break;
			}
		}
	} else {
		exited = observe_exit(child) == 1;
	}
	// The original child is still unreaped: its PID reserves the group identity.
	// Signal errors never skip its original wait (notably Darwin zombie EPERM).
	let target = if pgid == child { -child } else { child };
	let signal_errno = if libc::kill(target, libc::SIGKILL) == 0 {
		0
	} else {
		errno()
	};
	let mut status = 0;
	let wait_errno = loop {
		let waited = libc::waitpid(child, &mut status, 0);
		if waited == child {
			break 0;
		}
		let error = errno();
		if waited < 0 && error == libc::EINTR {
			continue;
		}
		break if error != 0 { error } else { libc::ECHILD };
	};
	record[2] = TERMINAL;
	record[6] = status;
	record[7] = reason;
	record[8] = signal_errno;
	record[9] = wait_errno;
	record[11] = if exited { 1 } else { 0 };
	let _ = write_record(receipt, &record);
	libc::_exit(if wait_errno == 0 { 0 } else { 125 });
}

unsafe fn observe_exit(child: libc::pid_t) -> i32 {
	let mut info: libc::siginfo_t = std::mem::zeroed();
	let result = libc::waitid(
		libc::P_PID,
		child as libc::id_t,
		&mut info,
		libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
	);
	if result == 0 {
		return if info.si_pid() == child { 1 } else { 0 };
	}
	if errno() == libc::EINTR {
		0
	} else {
		-1
	}
}

unsafe fn write_record(fd: RawFd, record: &[i32; WORDS]) -> bool {
	loop {
		let written = libc::write(fd, record.as_ptr().cast(), BYTES);
		if written == BYTES as isize {
			return true;
		}
		if written < 0 && errno() == libc::EINTR {
			continue;
		}
		// A closed reader or short/EAGAIN write must trigger child cleanup;
		// SIGPIPE is ignored in this branch, so the guardian keeps custody.
		return false;
	}
}

#[cfg(target_os = "macos")]
unsafe fn close_except(lease: RawFd, receipt: RawFd) -> i32 {
	let mut entries: [libc::proc_fdinfo; 128] = std::mem::zeroed();
	loop {
		let size = libc::proc_pidinfo(
			libc::getpid(),
			libc::PROC_PIDLISTFDS,
			0,
			entries.as_mut_ptr().cast(),
			std::mem::size_of_val(&entries) as i32,
		);
		if size <= 0 {
			let error = errno();
			return if error != 0 { error } else { libc::EIO };
		}
		let stride = std::mem::size_of::<libc::proc_fdinfo>();
		if !(size as usize).is_multiple_of(stride)
			|| size as usize > std::mem::size_of_val(&entries)
		{
			return libc::EIO;
		}
		let count = size as usize / stride;
		let mut closed = 0;
		let mut kept = 0;
		for item in &entries[..count] {
			if item.proc_fd == lease || item.proc_fd == receipt {
				kept += 1;
			} else {
				let result = libc::close(item.proc_fd);
				if result != 0 && errno() != libc::EBADF {
					return errno();
				}
				closed += 1;
			}
		}
		if closed == 0 {
			return if kept == 2 { 0 } else { libc::EBADF };
		}
	}
}

#[cfg(target_os = "linux")]
unsafe fn close_except(lease: RawFd, receipt: RawFd) -> i32 {
	let low = lease.min(receipt) as u32;
	let high = lease.max(receipt) as u32;
	for (first, last) in [
		(0, low.saturating_sub(1)),
		(low + 1, high - 1),
		(high + 1, u32::MAX),
	] {
		if first <= last && !(first == 0 && low == 0) {
			if libc::syscall(libc::SYS_close_range, first, last, 0u32) != 0 {
				return errno();
			}
		}
	}
	0
}

#[cfg(target_os = "macos")]
unsafe fn errno() -> i32 {
	*libc::__error()
}

#[cfg(target_os = "linux")]
unsafe fn errno() -> i32 {
	*libc::__errno_location()
}

#[cfg(test)]
#[path = "ssh_guardian_tests.rs"]
mod tests;
