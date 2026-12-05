// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real process controls. current_exe below is only the libtest controller
//! fixture; no production guardian uses a helper executable or test routing.
use super::*;
#[cfg(target_os = "macos")]
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const REAP: Duration = Duration::from_secs(3);
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn command(path: &str) -> Command {
	let mut value = Command::new(path);
	value
		.stdin(Stdio::null())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped());
	value
}

fn no_original_child(pid: u32) {
	let mut status = 0;
	assert_eq!(
		unsafe { libc::waitpid(pid as i32, &mut status, libc::WNOHANG) },
		-1
	);
	assert_eq!(
		io::Error::last_os_error().raw_os_error(),
		Some(libc::ECHILD)
	);
}

async fn identity(lease: &mut Lease) -> u32 {
	let deadline = Instant::now() + REAP;
	loop {
		lease.try_progress().unwrap();
		if let Some(pid) = lease.actual_pid().unwrap() {
			return pid;
		}
		assert!(Instant::now() < deadline, "original identity deadline");
		tokio::time::sleep(Duration::from_millis(2)).await;
	}
}

async fn finish(child: &mut Child, lease: &mut Lease) -> Terminal {
	let deadline = Instant::now() + REAP;
	let mut guardian = None;
	loop {
		lease.try_progress().unwrap();
		if guardian.is_none() {
			guardian = child.try_wait().unwrap();
		}
		if let (Some(status), Some(terminal)) = (guardian, lease.terminal()) {
			assert!(
				status.success(),
				"guardian failed: {status:?}, {terminal:?}"
			);
			assert_eq!(terminal.guardian_pid, lease.guardian_pid());
			assert_eq!(
				terminal.wait_errno, 0,
				"actual child original wait uncertain"
			);
			assert_eq!(terminal.setup_errno, 0);
			assert_eq!(terminal.actual_pid, terminal.actual_pgid);
			assert_ne!(terminal.actual_pid, terminal.guardian_pid);
			assert_ne!(terminal.reason, GUARDIAN_FAILED);
			assert!(terminal.status.code().is_some() || terminal.status.signal().is_some());
			no_original_child(lease.guardian_pid());
			return terminal;
		}
		assert!(
			Instant::now() < deadline,
			"original guardian and actual child reap deadline"
		);
		tokio::time::sleep(Duration::from_millis(2)).await;
	}
}

#[tokio::test]
async fn actual_status_and_stdout_are_separate_from_guardian() {
	let mut cmd = command("/bin/sh");
	cmd.args(["-c", "printf exact-original-output; exit 37"]);
	let (mut child, mut lease) = Prepared::new().unwrap().spawn(&mut cmd).unwrap();
	let mut bytes = Vec::new();
	child
		.stdout
		.take()
		.unwrap()
		.read_to_end(&mut bytes)
		.await
		.unwrap();
	assert_eq!(bytes, b"exact-original-output");
	let terminal = finish(&mut child, &mut lease).await;
	assert_eq!(terminal.status.code(), Some(37));
	assert_eq!(terminal.reason, NATURAL_EXIT);
	assert!(terminal.exited_before_signal);
}

#[tokio::test]
async fn actual_signal_status_is_preserved() {
	let mut cmd = command("/bin/sh");
	cmd.args(["-c", "kill -TERM $$"]);
	let (mut child, mut lease) = Prepared::new().unwrap().spawn(&mut cmd).unwrap();
	let terminal = finish(&mut child, &mut lease).await;
	assert_eq!(terminal.status.signal(), Some(libc::SIGTERM));
}

#[tokio::test]
async fn original_exec_error_waits_the_guardian_and_never_hangs() {
	let prepared = Prepared::new().unwrap();
	// Keep an independent read-only audit copy across spawn's error return.
	let audit_fd = unsafe {
		libc::fcntl(
			prepared.receipt_parent.as_raw_fd(),
			libc::F_DUPFD_CLOEXEC,
			3,
		)
	};
	assert!(audit_fd >= 0);
	let audit = unsafe { OwnedFd::from_raw_fd(audit_fd) };
	let start = Instant::now();
	let mut cmd = command("/definitely-absent-hepta-guardian-original-command");
	let error = match prepared.spawn(&mut cmd) {
		Ok(_) => panic!("missing original executable was accepted"),
		Err(value) => value,
	};
	assert_eq!(error.raw_os_error(), Some(libc::ENOENT));
	assert!(start.elapsed() < REAP);
	let mut frames = [0u8; BYTES * 2];
	let mut used = 0;
	loop {
		let count = unsafe {
			libc::read(
				audit.as_raw_fd(),
				frames.as_mut_ptr().add(used).cast(),
				frames.len() - used,
			)
		};
		if count == 0 {
			break;
		}
		assert!(count > 0, "original exec-error audit receipt missing");
		used += count as usize;
		if used == frames.len() {
			break;
		}
	}
	assert_eq!(used, frames.len());
	let word = |frame: usize, index: usize| {
		i32::from_ne_bytes(
			frames[frame * BYTES + index * 4..frame * BYTES + index * 4 + 4]
				.try_into()
				.unwrap(),
		)
	};
	assert_eq!(
		(word(0, 0), word(0, 2), word(1, 2)),
		(MAGIC, HELLO, TERMINAL)
	);
	assert_eq!(word(1, 9), 0);
	assert_eq!(word(0, 3), word(1, 3));
	assert_eq!(word(0, 4), word(1, 4));
	no_original_child(word(0, 3) as u32);
}

#[tokio::test]
async fn eof_requests_actual_group_kill_then_original_wait() {
	let mut cmd = command("/bin/sleep");
	cmd.arg("60");
	let (mut child, mut lease) = Prepared::new().unwrap().spawn(&mut cmd).unwrap();
	let actual = identity(&mut lease).await;
	assert_eq!(unsafe { libc::getpgid(actual as i32) }, actual as i32);
	lease.request_stop();
	let terminal = finish(&mut child, &mut lease).await;
	assert_eq!(terminal.status.signal(), Some(libc::SIGKILL));
	assert_eq!(terminal.reason, LEASE_ENDED);
	assert_eq!(terminal.signal_errno, 0);
}

#[tokio::test]
async fn broken_hello_reader_cannot_sigpipe_the_guardian_before_wait() {
	let mut prepared = Prepared::new().unwrap();
	// A lost controller receipt reader before fork is the earliest EPIPE case.
	prepared.receipt_parent = File::open("/dev/null").unwrap().into();
	let mut cmd = command("/bin/sleep");
	cmd.arg("60");
	let (mut child, _lease) = prepared.spawn(&mut cmd).unwrap();
	let pid = child.id().unwrap();
	let status = tokio::time::timeout(REAP, child.wait())
		.await
		.unwrap()
		.unwrap();
	// The guardian only exits zero after waiting its actual child; SIGPIPE
	// would report a signal and fail this real original-child wait control.
	assert_eq!(status.code(), Some(0));
	assert_eq!(status.signal(), None);
	no_original_child(pid);
}

#[tokio::test]
async fn high_fds_and_more_than_one_batch_do_not_hold_inherited_writers() {
	let (read_end, write_end) = receipt_pipe().unwrap();
	let original_writer = write_end.as_raw_fd();
	let mut cmd = command("/bin/sleep");
	cmd.arg("60");
	unsafe {
		cmd.pre_exec(move || {
			let mut limits: libc::rlimit = std::mem::zeroed();
			if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) != 0 {
				return Err(io::Error::last_os_error());
			}
			let upper = limits.rlim_max.min(65537);
			if upper < 1025 {
				return Err(io::Error::from_raw_os_error(libc::EMFILE));
			}
			limits.rlim_cur = upper;
			if libc::setrlimit(libc::RLIMIT_NOFILE, &limits) != 0 {
				return Err(io::Error::last_os_error());
			}
			if libc::fcntl(original_writer, libc::F_DUPFD_CLOEXEC, (upper - 1) as i32) < 0 {
				return Err(io::Error::last_os_error());
			}
			for _ in 0..300 {
				if libc::fcntl(original_writer, libc::F_DUPFD_CLOEXEC, 64) < 0 {
					return Err(io::Error::last_os_error());
				}
			}
			// Existing descriptors above the new soft limit remain open.
			limits.rlim_cur = 64;
			if libc::setrlimit(libc::RLIMIT_NOFILE, &limits) != 0 {
				return Err(io::Error::last_os_error());
			}
			Ok(())
		});
	}
	let (mut child, mut lease) = Prepared::new().unwrap().spawn(&mut cmd).unwrap();
	drop(write_end);
	identity(&mut lease).await;
	let deadline = Instant::now() + REAP;
	let mut byte = 0u8;
	loop {
		let count = unsafe { libc::read(read_end.as_raw_fd(), (&mut byte as *mut u8).cast(), 1) };
		if count == 0 {
			break;
		}
		assert_eq!(count, -1);
		assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
		assert!(
			Instant::now() < deadline,
			"guardian retained an unrelated inherited writer"
		);
		tokio::time::sleep(Duration::from_millis(2)).await;
	}
	assert!(
		child.try_wait().unwrap().is_none(),
		"custody ended before FD closure was observed"
	);
	lease.request_stop();
	finish(&mut child, &mut lease).await;
}

#[tokio::test]
async fn original_pipes_transfer_one_mebibyte_under_guardian() {
	let mut cmd = command("/bin/cat");
	cmd.stdin(Stdio::piped());
	let (mut child, mut lease) = Prepared::new().unwrap().spawn(&mut cmd).unwrap();
	let mut stdin = child.stdin.take().unwrap();
	let mut stdout = child.stdout.take().unwrap();
	let input = vec![0x5au8; 1024 * 1024];
	let mut output = Vec::new();
	let (written, read) = tokio::join!(
		async {
			stdin.write_all(&input).await?;
			stdin.shutdown().await?;
			drop(stdin);
			Ok::<_, io::Error>(())
		},
		stdout.read_to_end(&mut output)
	);
	written.unwrap();
	read.unwrap();
	assert_eq!(input, output);
	assert!(finish(&mut child, &mut lease).await.status.success());
}

#[tokio::test]
async fn reused_prepared_command_refuses_stale_descriptor_numbers() {
	let mut cmd = command("/usr/bin/true");
	let (mut child, mut lease) = Prepared::new().unwrap().spawn(&mut cmd).unwrap();
	finish(&mut child, &mut lease).await;
	let error = cmd
		.spawn()
		.expect_err("a consumed guarded command must refuse reuse");
	assert_eq!(error.raw_os_error(), Some(libc::EBADF));
}

// This test is also the separately exec'd controller for the hard-exit case.
// When run normally it executes a real short child, so no test is skipped.
#[tokio::test]
async fn controller_killed_fixture() {
	let Some(path) = std::env::var_os("HEPTA_GUARDIAN_CONTROL_FIXTURE") else {
		let mut cmd = command("/usr/bin/true");
		let (mut child, mut lease) = Prepared::new().unwrap().spawn(&mut cmd).unwrap();
		assert!(finish(&mut child, &mut lease).await.status.success());
		return;
	};
	let mut cmd = command("/bin/sleep");
	cmd.arg("60");
	let (_child, mut lease) = Prepared::new().unwrap().spawn(&mut cmd).unwrap();
	let actual = identity(&mut lease).await;
	fs::write(
		path,
		format!(
			"{} {} {}\n",
			std::process::id(),
			lease.guardian_pid(),
			actual
		),
	)
	.unwrap();
	loop {
		tokio::time::sleep(Duration::from_secs(1)).await;
	}
}

#[tokio::test]
async fn sigstop_then_sigkill_controller_exits_original_guardian_and_actual_child() {
	let root: PathBuf = std::env::temp_dir().join(format!(
		"hepta-guardian-test-{}-{}",
		std::process::id(),
		SEQUENCE.fetch_add(1, AtomicOrdering::Relaxed)
	));
	fs::create_dir(&root).unwrap();
	let record = root.join("identity");
	let module = module_path!().split_once("::").unwrap().1;
	let fixture = format!("{module}::controller_killed_fixture");
	let mut controller = Command::new(std::env::current_exe().unwrap())
		.args(["--exact", &fixture, "--test-threads=1"])
		.env("HEPTA_GUARDIAN_CONTROL_FIXTURE", &record)
		.stdin(Stdio::null())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.kill_on_drop(true)
		.spawn()
		.unwrap();
	let controller_pid = controller.id().unwrap();
	let startup_deadline = Instant::now() + REAP;
	let text = loop {
		match fs::read_to_string(&record) {
			Ok(value) if value.ends_with('\n') => break value,
			Ok(_) => {}
			Err(error) if error.kind() == io::ErrorKind::NotFound => {}
			Err(error) => panic!("fixture identity: {error}"),
		}
		if let Some(status) = controller.try_wait().unwrap() {
			let mut stdout = String::new();
			let mut stderr = String::new();
			controller
				.stdout
				.take()
				.unwrap()
				.read_to_string(&mut stdout)
				.await
				.unwrap();
			controller
				.stderr
				.take()
				.unwrap()
				.read_to_string(&mut stderr)
				.await
				.unwrap();
			panic!("controller fixture ended before identity: filter={fixture:?} status={status:?} stdout={stdout:?} stderr={stderr:?}");
		}
		assert!(
			Instant::now() < startup_deadline,
			"controller fixture startup deadline"
		);
		tokio::time::sleep(Duration::from_millis(2)).await;
	};
	let ids: Vec<u32> = text
		.split_whitespace()
		.map(|x| x.parse().unwrap())
		.collect();
	assert_eq!(ids.len(), 3);
	assert_eq!(ids[0], controller_pid);
	let mut observed = ExitObservation::register(&ids[1..]);
	assert_eq!(
		unsafe { libc::kill(controller_pid as i32, libc::SIGSTOP) },
		0
	);
	assert_eq!(
		unsafe { libc::kill(controller_pid as i32, libc::SIGKILL) },
		0
	);
	let deadline = Instant::now() + REAP;
	assert_eq!(
		tokio::time::timeout(REAP, controller.wait())
			.await
			.unwrap()
			.unwrap()
			.signal(),
		Some(libc::SIGKILL)
	);
	while !observed.complete() {
		assert!(
			Instant::now() < deadline,
			"original identity watcher saw a survivor after controller SIGKILL"
		);
		tokio::time::sleep(Duration::from_millis(2)).await;
	}
	no_original_child(controller_pid);
	fs::remove_file(record).unwrap();
	fs::remove_dir(root).unwrap();
}

#[cfg(target_os = "linux")]
struct ExitObservation {
	fds: Vec<OwnedFd>,
}

#[cfg(target_os = "linux")]
impl ExitObservation {
	fn register(pids: &[u32]) -> Self {
		Self {
			fds: pids
				.iter()
				.map(|pid| {
					let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, *pid, 0u32) };
					assert!(fd >= 0, "original PID registration");
					unsafe { OwnedFd::from_raw_fd(fd as i32) }
				})
				.collect(),
		}
	}
	fn complete(&mut self) -> bool {
		self.fds.iter().all(|fd| {
			let mut item = libc::pollfd {
				fd: fd.as_raw_fd(),
				events: libc::POLLIN,
				revents: 0,
			};
			let result = unsafe { libc::poll(&mut item, 1, 0) };
			assert!(result >= 0);
			result == 1 && item.revents & libc::POLLIN != 0
		})
	}
}

#[cfg(target_os = "macos")]
struct ExitObservation {
	fd: OwnedFd,
	expected: BTreeSet<u32>,
	exited: BTreeSet<u32>,
}

#[cfg(target_os = "macos")]
impl ExitObservation {
	fn register(pids: &[u32]) -> Self {
		let fd = unsafe { libc::kqueue() };
		assert!(fd >= 0);
		let fd = unsafe { OwnedFd::from_raw_fd(fd) };
		let changes: Vec<libc::kevent> = pids
			.iter()
			.map(|pid| libc::kevent {
				ident: *pid as usize,
				filter: libc::EVFILT_PROC,
				flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT,
				fflags: libc::NOTE_EXIT,
				data: 0,
				udata: std::ptr::null_mut(),
			})
			.collect();
		assert_eq!(
			unsafe {
				libc::kevent(
					fd.as_raw_fd(),
					changes.as_ptr(),
					changes.len() as i32,
					std::ptr::null_mut(),
					0,
					std::ptr::null(),
				)
			},
			0
		);
		Self {
			fd,
			expected: pids.iter().copied().collect(),
			exited: BTreeSet::new(),
		}
	}
	fn complete(&mut self) -> bool {
		let mut events: [libc::kevent; 2] = unsafe { std::mem::zeroed() };
		let timeout = libc::timespec {
			tv_sec: 0,
			tv_nsec: 0,
		};
		let count = unsafe {
			libc::kevent(
				self.fd.as_raw_fd(),
				std::ptr::null(),
				0,
				events.as_mut_ptr(),
				events.len() as i32,
				&timeout,
			)
		};
		assert!(count >= 0);
		for event in &events[..count as usize] {
			assert_eq!(event.flags & libc::EV_ERROR, 0);
			assert_ne!(event.fflags & libc::NOTE_EXIT, 0);
			let pid = event.ident as u32;
			assert!(self.expected.contains(&pid));
			self.exited.insert(pid);
		}
		self.exited == self.expected
	}
}
