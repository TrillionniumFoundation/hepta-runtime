// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed-FD Mac helper spawning and nonblocking, identity-bound physical reaping.
use super::owner::{identity, ProcessIdentity};
use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

fn checked(code: i32) -> Result<()> {
	if code == 0 {
		Ok(())
	} else {
		Err(std::io::Error::from_raw_os_error(code)).context("readonly helper spawn setup failed")
	}
}

struct Attributes(libc::posix_spawnattr_t);
impl Drop for Attributes {
	fn drop(&mut self) {
		unsafe {
			libc::posix_spawnattr_destroy(&mut self.0);
		}
	}
}
struct Actions(libc::posix_spawn_file_actions_t);
impl Drop for Actions {
	fn drop(&mut self) {
		unsafe {
			libc::posix_spawn_file_actions_destroy(&mut self.0);
		}
	}
}

pub(super) struct Child {
	pub pid: u32,
	pub identity: Option<ProcessIdentity>,
	reaped: bool,
	#[cfg(test)]
	pub fault: Fault,
}

#[cfg(test)]
#[derive(Clone, Copy, Default)]
pub(super) enum Fault {
	#[default]
	None,
	NoReap,
	KillDenied,
}

pub(super) fn spawn(binary: &Path) -> Result<(Child, tokio::net::UnixStream)> {
	let (parent, worker) = UnixStream::pair()?;
	// Keep the source above all file-action destinations when inherited
	// standard descriptors were closed before this controller started.
	let fd = unsafe { libc::fcntl(worker.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 4) };
	if fd < 0 {
		return Err(std::io::Error::last_os_error()).context("cannot pin readonly helper socket");
	}
	let child_socket = unsafe { std::fs::File::from_raw_fd(fd) };
	drop(worker);
	parent.set_nonblocking(true)?;
	let stream = tokio::net::UnixStream::from_std(parent)?;
	let binary = CString::new(binary.as_os_str().as_bytes())?;
	let mut attributes = std::mem::MaybeUninit::uninit();
	checked(unsafe { libc::posix_spawnattr_init(attributes.as_mut_ptr()) })?;
	let mut attributes = Attributes(unsafe { attributes.assume_init() });
	checked(unsafe {
		libc::posix_spawnattr_setflags(
			&mut attributes.0,
			(libc::POSIX_SPAWN_CLOEXEC_DEFAULT
				| libc::POSIX_SPAWN_SETPGROUP
				| libc::POSIX_SPAWN_SETSIGDEF
				| libc::POSIX_SPAWN_SETSIGMASK) as i16,
		)
	})?;
	checked(unsafe { libc::posix_spawnattr_setpgroup(&mut attributes.0, 0) })?;
	let mut signals = unsafe { std::mem::zeroed() };
	unsafe {
		libc::sigemptyset(&mut signals);
	}
	checked(unsafe { libc::posix_spawnattr_setsigmask(&mut attributes.0, &signals) })?;
	unsafe {
		libc::sigfillset(&mut signals);
	}
	checked(unsafe { libc::posix_spawnattr_setsigdefault(&mut attributes.0, &signals) })?;
	let mut actions = std::mem::MaybeUninit::uninit();
	checked(unsafe { libc::posix_spawn_file_actions_init(actions.as_mut_ptr()) })?;
	let mut actions = Actions(unsafe { actions.assume_init() });
	let null = c"/dev/null";
	for fd in 0..3 {
		checked(unsafe {
			libc::posix_spawn_file_actions_addopen(
				&mut actions.0,
				fd,
				null.as_ptr(),
				libc::O_RDWR,
				0,
			)
		})?;
	}
	checked(unsafe {
		libc::posix_spawn_file_actions_adddup2(&mut actions.0, child_socket.as_raw_fd(), 3)
	})?;
	#[cfg(not(test))]
	let args = [binary.clone(), CString::new("local-read-worker")?];
	#[cfg(test)]
	let args = [
		binary.clone(),
		CString::new("--exact")?,
		CString::new("mcp::fs::local_read::tests::worker_process_entry")?,
		CString::new("--ignored")?,
		CString::new("--nocapture")?,
	];
	let mut argv: Vec<_> = args
		.iter()
		.map(|arg| arg.as_ptr() as *mut libc::c_char)
		.collect();
	argv.push(std::ptr::null_mut());
	// Preserve the original git/global-ignore environment. CLOEXEC_DEFAULT and
	// explicit file actions retain only null stdio and the fixed private socket.
	let environment: Vec<_> = std::env::vars_os()
		.map(|(key, value)| {
			let mut bytes = key.as_bytes().to_vec();
			bytes.push(b'=');
			bytes.extend_from_slice(value.as_bytes());
			CString::new(bytes)
		})
		.collect::<std::result::Result<_, _>>()?;
	let mut envp: Vec<_> = environment
		.iter()
		.map(|value| value.as_ptr() as *mut libc::c_char)
		.collect();
	envp.push(std::ptr::null_mut());
	let mut pid = 0;
	checked(unsafe {
		libc::posix_spawn(
			&mut pid,
			binary.as_ptr(),
			&actions.0,
			&attributes.0,
			argv.as_ptr(),
			envp.as_ptr(),
		)
	})?;
	drop(child_socket);
	// Once posix_spawn succeeds, custody is returned without another fallible
	// operation. Identity and handshake failures are retired by the same owner.
	Ok((
		Child {
			pid: pid as u32,
			identity: None,
			reaped: false,
			#[cfg(test)]
			fault: Fault::None,
		},
		stream,
	))
}

impl Child {
	pub fn is_reaped(&self) -> bool {
		self.reaped
	}
	pub fn bind(&mut self) -> Result<ProcessIdentity> {
		let child =
			identity(self.pid)?.context("readonly helper disappeared before identity binding")?;
		if child.pid != self.pid
			|| child.parent_pid != std::process::id()
			|| child.pgid != child.pid
			|| child.uid != unsafe { libc::geteuid() }
		{
			bail!("readonly helper did not enter its owned process group");
		}
		self.identity = Some(child.clone());
		Ok(child)
	}

	pub fn try_wait(&mut self) -> Result<Option<i32>> {
		#[cfg(test)]
		if matches!(self.fault, Fault::NoReap | Fault::KillDenied) {
			return Ok(None);
		}
		if self.reaped {
			bail!("readonly helper was already reaped");
		}
		let mut status = 0;
		let got = unsafe { libc::waitpid(self.pid as i32, &mut status, libc::WNOHANG) };
		if got == 0 {
			return Ok(None);
		}
		if got != self.pid as i32 {
			return Err(std::io::Error::last_os_error())
				.context("cannot reap the owned readonly helper");
		}
		self.reaped = true;
		Ok(Some(status))
	}

	pub async fn wait(&mut self) -> Result<i32> {
		loop {
			if let Some(status) = self.try_wait()? {
				return Ok(status);
			}
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
	}

	pub fn signal_kill(&self) -> Result<()> {
		#[cfg(test)]
		if matches!(self.fault, Fault::KillDenied) {
			return Err(std::io::Error::from_raw_os_error(libc::EPERM).into());
		}
		if self.reaped {
			return Ok(());
		}
		if let Some(expected) = &self.identity {
			let current =
				identity(self.pid)?.context("readonly helper identity unavailable before kill")?;
			if !super::owner::same_process(&current, expected) {
				bail!("readonly helper birth identity changed before kill");
			}
		}
		// Before binding this still owns the unreaped PID returned by its own
		// successful posix_spawn. A historical receipt never reaches this branch.
		if unsafe { libc::kill(-(self.pid as i32), libc::SIGKILL) } != 0 {
			return Err(std::io::Error::last_os_error())
				.context("cannot kill the owned readonly helper group");
		}
		Ok(())
	}
}
