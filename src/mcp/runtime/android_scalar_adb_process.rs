// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! A fixed existing-server ADB client owner. It never starts or stops the server.
//! A failed custody interval poisons the session. Incomplete cleanup is retained
//! separately; it cannot become a successful command or permit another dispatch.
use super::*;
use std::io::{Seek, SeekFrom};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, ChildStderr, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

thread_local! {
	// Only the synchronous resident dispatch installs this dynamic scope. The
	// original permit stays in its Work owner; each keeper duplicates the same OFD.
	static EFFECT_LOCK: std::cell::RefCell<Option<Option<File>>> = const { std::cell::RefCell::new(None) };
}
struct EffectScope;
impl Drop for EffectScope {
	fn drop(&mut self) {
		EFFECT_LOCK.with(|held| {
			held.replace(None);
		});
	}
}
pub(super) fn with_effect_lock<T>(
	lock: Option<File>,
	run: impl FnOnce() -> Result<T>,
) -> Result<T> {
	EFFECT_LOCK.with(|held| -> Result<()> {
		let mut held = held
			.try_borrow_mut()
			.context("effect-owner scope is borrowed")?;
		ensure!(held.is_none(), "nested effect-owner dispatch scope");
		*held = Some(lock);
		Ok(())
	})?;
	let _scope = EffectScope;
	run()
}
fn inherited_effect_lock() -> Result<Option<File>> {
	EFFECT_LOCK.with(|held| -> Result<Option<File>> {
		held.try_borrow()
			.context("effect-owner scope is borrowed")?
			.as_ref()
			.and_then(Option::as_ref)
			.map(File::try_clone)
			.transpose()
			.context("duplicate original effect-owner shared lock")
	})
}

const PROC_BOUND: u64 = 1_048_576;
const PIPE_CHUNK: usize = 8192;
#[path = "android_scalar_adb_keeper.rs"]
mod keeper;
pub(super) fn command_keeper_entry(args: &[std::ffi::OsString]) -> Option<Result<()>> {
	keeper::entry(args)
}

fn bounded_file(path: &Path, bound: u64) -> Result<Vec<u8>> {
	let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
	let mut raw = Vec::new();
	Read::by_ref(&mut file)
		.take(bound + 1)
		.read_to_end(&mut raw)?;
	ensure!(
		raw.len() as u64 <= bound,
		"process observation exceeds its bound"
	);
	Ok(raw)
}
fn proc_stat(pid: u32) -> Result<(char, u32, u32, u64)> {
	let raw = bounded_file(&PathBuf::from(format!("/proc/{pid}/stat")), 16384)?;
	let text = std::str::from_utf8(&raw)?;
	let end = text.rfind(')').context("process stat delimiter")?;
	let fields: Vec<_> = text[end + 1..].split_whitespace().collect();
	ensure!(fields.len() >= 20, "truncated process stat");
	let state = fields[0].chars().next().context("process state")?;
	Ok((
		state,
		fields[2].parse()?,
		fields[3].parse()?,
		fields[19].parse()?,
	))
}
fn pidfd(pid: u32) -> Result<File> {
	// SAFETY: the syscall takes only a positive process identifier and zero flags.
	let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
	if fd < 0 {
		return Err(std::io::Error::last_os_error()).context("open original pidfd");
	}
	// SAFETY: this syscall returned a new descriptor owned by this function.
	Ok(unsafe { File::from_raw_fd(fd) })
}
fn pidfd_exited(file: &File) -> Result<bool> {
	let mut p = libc::pollfd {
		fd: file.as_raw_fd(),
		events: libc::POLLIN,
		revents: 0,
	};
	// SAFETY: p is one initialized pollfd and the call does not block.
	let rc = unsafe { libc::poll(&mut p, 1, 0) };
	if rc < 0 {
		return Err(std::io::Error::last_os_error()).context("poll original pidfd");
	}
	ensure!(
		p.revents & libc::POLLNVAL == 0,
		"original pidfd became invalid"
	);
	Ok(p.revents & (libc::POLLIN | libc::POLLHUP) != 0)
}
fn hash_file(file: &File, bound: u64) -> Result<String> {
	let before = Physical::of(file)?;
	ensure!(before.size <= bound, "fixed tool exceeds its bound");
	let mut clone = file.try_clone()?;
	clone.seek(SeekFrom::Start(0))?;
	let mut hash = Sha256::new();
	let mut count = 0_u64;
	let mut buffer = [0_u8; 65536];
	loop {
		let n = clone.read(&mut buffer)?;
		if n == 0 {
			break;
		}
		count += n as u64;
		ensure!(count <= bound, "fixed tool grew beyond its bound");
		hash.update(&buffer[..n]);
	}
	ensure!(
		count == before.size && Physical::of(file)? == before,
		"fixed tool changed while hashing"
	);
	Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}
fn open_regular(path: &Path) -> Result<File> {
	ensure!(
		path.is_absolute() && path.canonicalize()? == path,
		"noncanonical fixed file"
	);
	let file = OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
		.open(path)?;
	ensure!(
		file.metadata()?.is_file(),
		"fixed input is not a regular file"
	);
	Ok(file)
}
fn ensure_named(path: &Path, expected: &Physical) -> Result<()> {
	ensure!(
		Physical::of(&open_regular(path)?)? == *expected,
		"fixed file was rebound"
	);
	Ok(())
}
struct Custody {
	selection: Selection,
	root: File,
	root_identity: (u64, u64, u32, u32, u32),
	lease: File,
	lease_identity: Physical,
	tool: File,
	tool_identity: Physical,
	server_pidfd: File,
}
impl Custody {
	fn open(selection: &Selection, limits: &Limits<'_>) -> Result<Self> {
		limits.check()?;
		ensure!(cfg!(target_os = "linux"), "ADB process owner is Linux-only");
		// SAFETY: geteuid only reads the calling process's effective identity.
		let uid = unsafe { libc::geteuid() };
		ensure!(
			uid != 0 && selection.server.uid == uid,
			"ADB server must be the current non-root owner"
		);
		let root_path = &selection.host_private_root;
		ensure!(
			root_path.canonicalize()? == *root_path,
			"noncanonical ADB private root"
		);
		let root = OpenOptions::new()
			.read(true)
			.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
			.open(root_path)?;
		let md = root.metadata()?;
		ensure!(
			md.is_dir() && md.uid() == uid && md.mode() & 0o7777 == 0o700,
			"ADB private root ownership or mode differs"
		);
		let root_identity = (md.dev(), md.ino(), md.mode(), md.uid(), md.gid());
		ensure!(
			selection.device_lock.canonicalize()? == selection.device_lock,
			"noncanonical existing device lock"
		);
		let lease = OpenOptions::new()
			.read(true)
			.write(true)
			.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
			.open(&selection.device_lock)?;
		let lm = lease.metadata()?;
		ensure!(
			lm.is_file()
				&& lm.uid() == uid
				&& lm.mode() & 0o7777 == 0o600
				&& lm.nlink() == 1
				&& lm.len() == 0,
			"existing device lock identity differs"
		);
		lease
			.try_lock()
			.context("device is already owned; no waiting or lock replacement")?;
		let lease_identity = Physical::of(&lease)?;
		let tool = open_regular(&selection.adb.path)?;
		let tm = tool.metadata()?;
		ensure!(
			tm.nlink() == 1
				&& (tm.uid() == 0 || tm.uid() == uid)
				&& tm.mode() & 0o022 == 0
				&& tm.mode() & 0o111 != 0,
			"fixed ADB executable owner, permissions, or links differ"
		);
		let tool_identity = Physical::of(&tool)?;
		ensure!(
			tool_identity.size == selection.adb.bytes
				&& hash_file(&tool, 16 * 1024 * 1024)? == selection.adb.sha256,
			"fixed ADB executable bytes differ"
		);
		let server_pidfd = pidfd(selection.server.pid)?;
		let custody = Self {
			selection: selection.clone(),
			root,
			root_identity,
			lease,
			lease_identity,
			tool,
			tool_identity,
			server_pidfd,
		};
		custody.check(limits)?;
		Ok(custody)
	}
	fn check(&self, limits: &Limits<'_>) -> Result<()> {
		limits.check()?;
		let md = std::fs::symlink_metadata(&self.selection.host_private_root)?;
		let held = self.root.metadata()?;
		ensure!(
			(md.dev(), md.ino(), md.mode(), md.uid(), md.gid()) == self.root_identity
				&& (held.dev(), held.ino(), held.mode(), held.uid(), held.gid())
					== self.root_identity,
			"ADB private root changed"
		);
		ensure!(
			Physical::of(&self.lease)? == self.lease_identity,
			"device lock changed"
		);
		ensure_named(&self.selection.device_lock, &self.lease_identity)?;
		ensure!(
			Physical::of(&self.tool)? == self.tool_identity,
			"held ADB tool changed"
		);
		ensure_named(&self.selection.adb.path, &self.tool_identity)?;
		ensure!(
			hash_file(&self.tool, 16 * 1024 * 1024)? == self.selection.adb.sha256,
			"held ADB tool bytes changed"
		);
		self.check_server()?;
		limits.check()
	}
	fn validate_request(&self, request: &CommandRequest) -> Result<()> {
		let prefix = ["-H", "127.0.0.1", "-P", "5037", "-t"];
		ensure!(
			request.args.len() >= 7
				&& request.args[..5].iter().map(String::as_str).eq(prefix)
				&& request.args[5] == self.selection.transport_id.to_string(),
			"ADB command changed the fixed server or device selection"
		);
		let tail = &request.args[6..];
		match request.role {
			Role::Prerequisite => {
				ensure!(
					request.input.is_empty(),
					"prerequisite command has unexpected stdin"
				);
				let allowed = [
					"exec /system/bin/cat /proc/sys/kernel/random/boot_id",
					"exec /system/bin/getprop ro.build.fingerprint",
					"exec /system/bin/toybox id -u",
					"exec /system/bin/toybox sha256sum /system/bin/toybox",
				];
				ensure!(
					tail == ["get-serialno"]
						|| (tail.len() == 3
							&& tail[0] == "shell" && tail[1] == "-T"
							&& allowed.contains(&tail[2].as_str())),
					"command is outside the fixed read-only prerequisite set"
				);
			}
			Role::Business | Role::Observation => {
				ensure!(
					request.input.len() == FRAME_BYTES && &request.input[..8] == b"HIASOP01",
					"original command lacks the fixed input frame"
				);
				let action = if request.role == Role::Business {
					"call"
				} else {
					"observe"
				};
				let actual = format!(
					"exec {} {} {}",
					self.selection.owner_path(),
					action,
					self.selection.state_root()
				);
				ensure!(
					tail.len() == 3 && tail[0] == "shell" && tail[1] == "-T" && tail[2] == actual,
					"original command changed its action or installed task path"
				);
			}
		}
		Ok(())
	}

	fn check_server(&self) -> Result<()> {
		let s = &self.selection.server;
		ensure!(
			!pidfd_exited(&self.server_pidfd)?,
			"existing ADB server exited"
		);
		let first = proc_stat(s.pid)?;
		ensure!(
			!matches!(first.0, 'Z' | 'X') && first.3 == s.start_ticks,
			"ADB server process identity differs"
		);
		let base = PathBuf::from(format!("/proc/{}", s.pid));
		let executable = File::open(base.join("exe"))?.metadata()?;
		ensure!(
			executable.dev() == s.executable_device
				&& executable.ino() == s.executable_inode
				&& executable.dev() == self.tool_identity.dev
				&& executable.ino() == self.tool_identity.ino,
			"ADB server is not using the exact admitted client executable"
		);
		let status = bounded_file(&base.join("status"), 65536)?;
		let status = std::str::from_utf8(&status)?;
		let ids: Vec<u32> = status
			.lines()
			.find_map(|line| line.strip_prefix("Uid:"))
			.context("ADB server UIDs missing")?
			.split_whitespace()
			.map(str::parse)
			.collect::<std::result::Result<_, _>>()?;
		ensure!(ids == vec![s.uid; 4], "ADB server UID changed");
		let argv = bounded_file(&base.join("cmdline"), 8192)?;
		ensure!(
			!argv.is_empty() && digest(&argv) == s.argv_sha256,
			"ADB server argv changed"
		);
		let socket = format!("socket:[{}]", s.listener_inode);
		let mut found = 0_usize;
		for (count, entry) in std::fs::read_dir(base.join("fd"))?.enumerate() {
			ensure!(
				count < 4096,
				"ADB server descriptor inventory exceeds bound"
			);
			let entry = entry?;
			match std::fs::read_link(entry.path()) {
				Ok(target) if target.as_os_str() == socket.as_str() => found += 1,
				Ok(_) => {}
				Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
				Err(error) => return Err(error).context("observe ADB server descriptors"),
			}
		}
		ensure!(
			found > 0,
			"ADB server no longer holds the admitted listener"
		);
		let tcp = bounded_file(Path::new("/proc/net/tcp"), PROC_BOUND)?;
		let mut listeners = 0_usize;
		for line in std::str::from_utf8(&tcp)?.lines().skip(1) {
			let fields: Vec<_> = line.split_whitespace().collect();
			ensure!(fields.len() >= 10, "malformed TCP observation");
			if fields[9].parse::<u64>()? == s.listener_inode {
				ensure!(
					fields[1] == "0100007F:13AD"
						&& fields[2] == "00000000:0000"
						&& fields[3] == "0A"
						&& fields[7].parse::<u32>()? == s.uid,
					"ADB listener is not the admitted same-user loopback socket"
				);
				listeners += 1;
			}
		}
		let last = proc_stat(s.pid)?;
		ensure!(
			listeners == 1
				&& !matches!(last.0, 'Z' | 'X')
				&& (last.1, last.2, last.3) == (first.1, first.2, first.3)
				&& !pidfd_exited(&self.server_pidfd)?,
			"ADB server observation was unstable"
		);
		Ok(())
	}
}

fn sealed_input(raw: &[u8]) -> Result<File> {
	ensure!(
		raw.len() <= FRAME_BYTES,
		"fixed ADB input exceeds its bound"
	);
	let name = CString::new("hia-android-adb-input")?;
	// SAFETY: name is NUL-terminated and the memfd flags are fixed.
	let fd =
		unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
	if fd < 0 {
		return Err(std::io::Error::last_os_error()).context("create bounded ADB input");
	}
	// SAFETY: memfd_create returned a new owned descriptor.
	let mut input = unsafe { File::from_raw_fd(fd) };
	input.write_all(raw)?;
	input.seek(SeekFrom::Start(0))?;
	let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
	// SAFETY: the descriptor is a live sealable memfd and the fixed seal bits are valid.
	if unsafe { libc::fcntl(input.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
		return Err(std::io::Error::last_os_error()).context("seal bounded ADB input");
	}
	Ok(input)
}
fn nonblocking(fd: i32) -> Result<()> {
	// SAFETY: fd is owned by a live pipe and F_GETFL takes no third argument.
	let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
	if flags < 0 {
		return Err(std::io::Error::last_os_error()).context("read pipe flags");
	}
	// SAFETY: only the nonblocking bit of that owned pipe is changed.
	if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
		return Err(std::io::Error::last_os_error()).context("set bounded pipe reads");
	}
	Ok(())
}
fn exited_without_reap(pid: u32) -> Result<bool> {
	// SAFETY: zeroed siginfo_t is valid writable storage for waitid.
	let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
	// SAFETY: pid identifies the original unreaped Child; WNOWAIT preserves that identity.
	let rc = unsafe {
		libc::waitid(
			libc::P_PID,
			pid,
			&mut info,
			libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
		)
	};
	if rc != 0 {
		return Err(std::io::Error::last_os_error()).context("observe original child without reap");
	}
	// SAFETY: waitid initialized the corresponding child-status layout.
	Ok(unsafe { info.si_pid() } == pid as i32
		&& matches!(
			info.si_code,
			libc::CLD_EXITED | libc::CLD_KILLED | libc::CLD_DUMPED
		))
}
fn group_has_live_member(pgid: u32) -> Result<bool> {
	let mut live = false;
	for (count, entry) in std::fs::read_dir("/proc")?.enumerate() {
		ensure!(
			count < 100_000,
			"process group observation exceeds its bound"
		);
		let entry = entry?;
		let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
			continue;
		};
		let Ok(pid) = name.parse::<u32>() else {
			continue;
		};
		match proc_stat(pid) {
			Ok((state, group, _, _)) if group == pgid && !matches!(state, 'Z' | 'X') => live = true,
			Ok(_) => {}
			Err(error) => {
				let missing = error.chain().any(|cause| {
					cause
						.downcast_ref::<std::io::Error>()
						.is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
				});
				if !missing {
					return Err(error)
						.context("cannot establish original process-group visibility");
				}
			}
		}
	}
	Ok(live)
}
fn ensure_visible_proc() -> Result<()> {
	let mounts = bounded_file(Path::new("/proc/mounts"), PROC_BOUND)?;
	let mut found = false;
	for line in std::str::from_utf8(&mounts)?.lines() {
		let fields: Vec<_> = line.split_whitespace().collect();
		if fields.len() >= 4 && fields[1] == "/proc" && fields[2] == "proc" {
			ensure!(
				!fields[3]
					.split(',')
					.any(|option| option.starts_with("hidepid=") && option != "hidepid=0"),
				"process-group visibility is restricted"
			);
			found = true;
		}
	}
	ensure!(found, "cannot bind process-group observation mount");
	Ok(())
}
fn drain<R: Read>(
	pipe: &mut Option<R>,
	target: &mut Vec<u8>,
	cap: usize,
	error: &mut Option<String>,
) -> Result<bool> {
	let Some(reader) = pipe.as_mut() else {
		return Ok(true);
	};
	let mut buffer = [0_u8; PIPE_CHUNK];
	// A continuously writing child cannot consume the owner's whole deadline in one drain.
	for _ in 0..16 {
		match reader.read(&mut buffer) {
			Ok(0) => {
				*pipe = None;
				return Ok(true);
			}
			Ok(count) => {
				let room = cap.saturating_sub(target.len());
				target.extend_from_slice(&buffer[..count.min(room)]);
				if count > room && error.is_none() {
					*error = Some("ADB stream bound exceeded".to_owned());
				}
			}
			Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
			Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
			Err(e) => return Err(e).context("read original ADB pipe"),
		}
	}
	Ok(false)
}
struct Flight {
	child: Child,
	pid: u32,
	start_ticks: u64,
	child_pidfd: Option<File>,
	stdout: Option<ChildStdout>,
	stderr: Option<ChildStderr>,
	out: Vec<u8>,
	err: Vec<u8>,
	capture_error: Option<String>,
	reaped: bool,
	pipes_nonblocking: bool,
	killed: bool,
	timed_out: bool,
	cancelled: bool,
}
impl Flight {
	fn spawn(
		tool: &File,
		arg0: &Path,
		root: &File,
		root_path: &Path,
		request: &CommandRequest,
	) -> Result<Self> {
		ensure_visible_proc()?;
		let input = sealed_input(&request.input)?;
		let mut command = Command::new(format!("/proc/self/fd/{}", tool.as_raw_fd()));
		command
			.arg0(arg0)
			.args(&request.args)
			.current_dir(format!("/proc/self/fd/{}", root.as_raw_fd()))
			.env_clear()
			.env("PATH", "/usr/bin:/bin")
			.env("LANG", "C")
			.env("LC_ALL", "C")
			.env("HOME", root_path)
			.env("ADB_SERVER_SOCKET", "tcp:127.0.0.1:5037")
			.stdin(Stdio::from(input))
			.stdout(Stdio::piped())
			.stderr(Stdio::piped());
		// SAFETY: setsid is async-signal-safe; this closure reads no shared Rust state.
		unsafe {
			command.pre_exec(|| {
				if libc::setsid() < 0 {
					return Err(std::io::Error::last_os_error());
				}
				Ok(())
			});
		}
		let mut child = command.spawn().context("spawn fixed ADB client")?;
		let pid = child.id();
		let stdout = child.stdout.take();
		let stderr = child.stderr.take();
		let mut flight = Self {
			child,
			pid,
			start_ticks: 0,
			child_pidfd: None,
			stdout,
			stderr,
			out: Vec::new(),
			err: Vec::new(),
			capture_error: None,
			reaped: false,
			pipes_nonblocking: false,
			killed: false,
			timed_out: false,
			cancelled: false,
		};
		let admitted = (|| -> Result<()> {
			flight.ensure_nonblocking()?;
			let (_, group, session, start) = proc_stat(pid)?;
			ensure!(
				group == pid && session == pid && start > 0,
				"new ADB client session differs"
			);
			flight.start_ticks = start;
			flight.child_pidfd = Some(pidfd(pid)?);
			Ok(())
		})();
		if let Err(error) = admitted {
			flight.capture_error = Some(format!("{error:#}"));
		}
		Ok(flight)
	}
	fn ensure_nonblocking(&mut self) -> Result<()> {
		if self.pipes_nonblocking {
			return Ok(());
		}
		nonblocking(
			self.stdout
				.as_ref()
				.context("ADB stdout missing")?
				.as_raw_fd(),
		)?;
		nonblocking(
			self.stderr
				.as_ref()
				.context("ADB stderr missing")?
				.as_raw_fd(),
		)?;
		self.pipes_nonblocking = true;
		Ok(())
	}
	fn signal_original_group(&mut self) -> Result<()> {
		ensure!(
			!self.reaped,
			"cannot signal after releasing original child identity"
		);
		let _ = exited_without_reap(self.pid)?;
		// The positive Child identity is still unreaped, so the group identifier cannot
		// be recycled. A PID reported by the remote native process is never used here.
		// SAFETY: the group was created by setsid for this exact unreaped Child.
		let rc = unsafe { libc::kill(-(self.pid as i32), libc::SIGKILL) };
		if rc != 0 {
			let error = std::io::Error::last_os_error();
			ensure!(
				error.raw_os_error() == Some(libc::ESRCH),
				"kill original ADB group: {error}"
			);
		}
		self.killed = true;
		Ok(())
	}
	fn cleanup_tick(&mut self) -> Result<Option<i32>> {
		if self.reaped {
			anyhow::bail!("original child has already been reaped");
		}
		self.signal_original_group()?;
		self.ensure_nonblocking()?;
		let stdout_eof = drain(
			&mut self.stdout,
			&mut self.out,
			MAX_RECORD,
			&mut self.capture_error,
		)?;
		let stderr_eof = drain(
			&mut self.stderr,
			&mut self.err,
			MAX_STREAM,
			&mut self.capture_error,
		)?;
		if exited_without_reap(self.pid)?
			&& !group_has_live_member(self.pid)?
			&& stdout_eof
			&& stderr_eof
		{
			let status = self.child.wait().context("reap original ADB child")?;
			self.reaped = true;
			if let Some(fd) = &self.child_pidfd {
				ensure!(
					pidfd_exited(fd)?,
					"original child pidfd did not report exit"
				);
			}
			// No group query or signal occurs after this wait releases its identity.
			Ok(Some(
				status
					.code()
					.unwrap_or_else(|| -status.signal().unwrap_or(0)),
			))
		} else {
			Ok(None)
		}
	}
	fn collect(&mut self, request: &CommandRequest, limits: &Limits<'_>) -> Result<OwnedOutput> {
		self.ensure_nonblocking()?;
		loop {
			let now = Instant::now();
			self.cancelled |= limits.cancelled.load(Ordering::Acquire);
			self.timed_out |= now >= request.work_deadline || now >= limits.deadline;
			if now >= request.hard_deadline {
				anyhow::bail!("ADB original cleanup incomplete at its absolute hard deadline");
			}
			let stdout_eof = drain(
				&mut self.stdout,
				&mut self.out,
				MAX_RECORD,
				&mut self.capture_error,
			)?;
			let stderr_eof = drain(
				&mut self.stderr,
				&mut self.err,
				MAX_STREAM,
				&mut self.capture_error,
			)?;
			let exited = exited_without_reap(self.pid)?;
			if exited
				|| self.timed_out
				|| self.cancelled
				|| self.capture_error.is_some()
				|| self.killed
			{
				if let Some(returncode) = self.cleanup_tick()? {
					ensure!(
						Instant::now() < request.hard_deadline && Instant::now() < limits.deadline,
						"ADB final capture crossed its original absolute deadline"
					);
					return Ok(OwnedOutput {
						returncode,
						stdout: std::mem::take(&mut self.out),
						stderr: std::mem::take(&mut self.err),
						timed_out: self.timed_out,
						cancelled: self.cancelled,
						leader_reaped: true,
						original_group_empty: true,
						stdout_eof: self.stdout.is_none(),
						stderr_eof: self.stderr.is_none(),
						capture_error: self.capture_error.take(),
					});
				}
			} else {
				let _ = (stdout_eof, stderr_eof);
			}
			let remaining = request
				.hard_deadline
				.saturating_duration_since(Instant::now());
			thread::sleep(remaining.min(Duration::from_millis(2)));
		}
	}
}

struct Retained {
	flight: Flight,
	_custody: Option<Arc<Custody>>,
}
struct CleanupSlot {
	id: String,
	retained: Option<Retained>,
	done: bool,
	last_error: Option<String>,
}
type Slot = Arc<Mutex<CleanupSlot>>;
static CLEANUP: OnceLock<Mutex<Vec<Slot>>> = OnceLock::new();
fn transfer_cleanup(flight: Flight, custody: Option<Arc<Custody>>, reason: String) {
	let id = format!("{}-{}", flight.pid, flight.start_ticks);
	let slot = Arc::new(Mutex::new(CleanupSlot {
		id,
		retained: Some(Retained {
			flight,
			_custody: custody,
		}),
		done: false,
		last_error: Some(reason),
	}));
	let registry = CLEANUP.get_or_init(|| Mutex::new(Vec::new()));
	match registry.lock() {
		Ok(mut all) => all.push(Arc::clone(&slot)),
		Err(poisoned) => poisoned.into_inner().push(Arc::clone(&slot)),
	}
	let worker = Arc::clone(&slot);
	// This is cleanup of an already FAILED/HOLD command, not an extension of its
	// qualification budget. The registry retains custody even if thread creation fails.
	let spawn = thread::Builder::new()
		.name("hia-adb-cleanup".to_owned())
		.spawn(move || loop {
			let mut state = match worker.lock() {
				Ok(v) => v,
				Err(p) => p.into_inner(),
			};
			let Some(retained) = state.retained.as_mut() else {
				return;
			};
			match retained.flight.cleanup_tick() {
				Ok(Some(_)) => {
					state.retained = None;
					state.done = true;
					return;
				}
				Ok(None) => {}
				Err(error) => {
					state.last_error = Some(format!("{error:#}"));
				}
			}
			drop(state);
			thread::sleep(Duration::from_millis(20));
		});
	if let Err(error) = spawn {
		let mut state = match slot.lock() {
			Ok(v) => v,
			Err(p) => p.into_inner(),
		};
		state.last_error = Some(format!(
			"cleanup worker unavailable; custody retained: {error}"
		));
	}
}
#[derive(Debug, Clone, Serialize)]
pub struct CleanupObservation {
	pub id: String,
	pub original_command_passed: bool,
	pub collection_complete: bool,
	pub last_error: Option<String>,
}
fn raw_cleanup_observations() -> Vec<CleanupObservation> {
	let Some(registry) = CLEANUP.get() else {
		return Vec::new();
	};
	let all = match registry.lock() {
		Ok(v) => v,
		Err(p) => p.into_inner(),
	};
	all.iter()
		.map(|slot| {
			let state = match slot.lock() {
				Ok(v) => v,
				Err(p) => p.into_inner(),
			};
			CleanupObservation {
				id: state.id.clone(),
				original_command_passed: false,
				collection_complete: state.done,
				last_error: state.last_error.clone(),
			}
		})
		.collect()
}
pub(super) fn cleanup_observations() -> Vec<CleanupObservation> {
	let mut observations = raw_cleanup_observations();
	observations.extend(keeper::observations());
	observations
}
pub(super) struct AdbProcess {
	custody: Arc<Custody>,
	pending: Option<Flight>,
	keeper: Option<keeper::KeeperFlight>,
	faulted: bool,
}
impl AdbProcess {
	pub(super) fn begin_close(&mut self) {
		self.faulted = true;
		if let Some(keeper) = self.keeper.take().filter(|f| !f.collection_complete()) {
			keeper::retain(
				keeper,
				Arc::clone(&self.custody),
				"controller close; original keeper cannot become command success".to_owned(),
			);
		}
		if let Some(flight) = self.pending.take().filter(|flight| !flight.reaped) {
			transfer_cleanup(
				flight,
				Some(Arc::clone(&self.custody)),
				"explicit controller close; original command cannot pass".to_owned(),
			);
		}
	}
	pub(super) fn pending_cleanup(&self) -> Result<bool> {
		if self
			.keeper
			.as_ref()
			.is_some_and(|f| !f.collection_complete())
			|| keeper::pending(&self.custody)?
		{
			return Ok(true);
		}
		if self.pending.as_ref().is_some_and(|flight| !flight.reaped) {
			return Ok(true);
		}
		let Some(registry) = CLEANUP.get() else {
			return Ok(false);
		};
		let all = registry
			.try_lock()
			.map_err(|_| anyhow::anyhow!("original cleanup registry is busy"))?;
		for slot in all.iter() {
			let slot = slot
				.try_lock()
				.map_err(|_| anyhow::anyhow!("original cleanup slot is busy"))?;
			if slot
				.retained
				.as_ref()
				.and_then(|retained| retained._custody.as_ref())
				.is_some_and(|held| Arc::ptr_eq(held, &self.custody))
			{
				return Ok(true);
			}
		}
		Ok(false)
	}
	pub(super) fn open(selection: &Selection, limits: &Limits<'_>) -> Result<Self> {
		Ok(Self {
			custody: Arc::new(Custody::open(selection, limits)?),
			pending: None,
			keeper: None,
			faulted: false,
		})
	}
}
impl CommandOwner for AdbProcess {
	fn run(&mut self, request: &CommandRequest, limits: &Limits<'_>) -> Result<OwnedOutput> {
		ensure!(
			!self.faulted
				&& self.pending.is_none()
				&& self.keeper.is_none()
				&& !keeper::pending(&self.custody)?,
			"ADB session is faulted; no further dispatch"
		);
		limits.check()?;
		ensure!(
			request.work_deadline < request.hard_deadline
				&& request.hard_deadline <= limits.deadline
				&& Instant::now() < request.work_deadline,
			"original ADB deadlines differ"
		);
		self.custody.validate_request(request)?;
		self.custody.check(limits)?;
		limits.check()?;
		ensure!(
			Instant::now() < request.work_deadline,
			"ADB admission exhausted work deadline"
		);
		self.keeper = Some(keeper::KeeperFlight::spawn(&self.custody, request, limits)?);
		let collected = self
			.keeper
			.as_mut()
			.context("original keeper absent")?
			.collect(request, limits);
		let complete = self
			.keeper
			.as_ref()
			.is_some_and(|f| f.collection_complete());
		if complete {
			self.keeper = None;
		} else if let Some(flight) = self.keeper.take() {
			keeper::retain(
				flight,
				Arc::clone(&self.custody),
				"original keeper failed or collection is pending".to_owned(),
			);
		}
		let result = collected.and_then(|output| {
			self.custody.check(limits)?;
			ensure!(
				Instant::now() < request.hard_deadline,
				"ADB final custody crossed hard deadline"
			);
			limits.check()?;
			Ok(output)
		});
		if result.is_err() {
			self.faulted = true;
		}
		result
	}
}
impl Drop for AdbProcess {
	fn drop(&mut self) {
		self.begin_close();
	}
}

#[cfg(test)]
#[path = "android_scalar_adb_process_tests.rs"]
mod tests;
