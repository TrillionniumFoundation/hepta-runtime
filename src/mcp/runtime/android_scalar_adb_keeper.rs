// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! A one-command OS keeper owns the exact lease and the original ADB Child.
//! Controller EOF only requests collection. No keeper path retries a command.
//! If the keeper fails without a collection receipt, the surviving controller
//! retains custody and UNKNOWN; simultaneous destruction of both owners is not
//! claimed to be recoverable process custody.
use super::*;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;

pub(super) const ENTRY: &str = "--hia-android-command-keeper-v1";
const INIT_BOUND: usize = 65_536;
const REPLY_BOUND: usize = 6 * (MAX_RECORD + MAX_STREAM) + 65_536;
const KEEP_SCHEMA: &str = "hepta.android-adb-command-keeper.v1";
fn monotonic_ns() -> Result<u64> {
	let mut t = libc::timespec {
		tv_sec: 0,
		tv_nsec: 0,
	};
	// SAFETY: t is initialized writable storage; this only reads CLOCK_MONOTONIC.
	ensure!(
		unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) } == 0,
		"keeper clock"
	);
	ensure!(
		t.tv_sec >= 0 && (0..1_000_000_000).contains(&t.tv_nsec),
		"keeper clock shape"
	);
	(t.tv_sec as u64)
		.checked_mul(1_000_000_000)
		.and_then(|v| v.checked_add(t.tv_nsec as u64))
		.context("keeper clock overflow")
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
	schema: String,
	selection: Selection,
	lease: Physical,
	effect_fence: Option<Physical>,
	tool: Physical,
	root: (u64, u64, u32, u32, u32),
	args: Vec<String>,
	input: Vec<u8>,
	role: Role,
	work_ns: u64,
	hard_ns: u64,
	limit_ns: u64,
	#[cfg(test)]
	host_fixture: bool,
	#[cfg(test)]
	pause_before_collection: bool,
}
impl Packet {
	fn new(c: &Custody, r: &CommandRequest, limits: &Limits<'_>) -> Result<Self> {
		limits.check()?;
		let ns = monotonic_ns()?;
		let now = Instant::now();
		let to_ns = |deadline: Instant| -> Result<u64> {
			let remaining = deadline
				.checked_duration_since(now)
				.context("keeper request already expired")?;
			ns.checked_add(u64::try_from(remaining.as_nanos())?)
				.context("keeper deadline overflow")
		};
		Ok(Self {
			schema: KEEP_SCHEMA.into(),
			selection: c.selection.clone(),
			lease: c.lease_identity.clone(),
			effect_fence: inherited_effect_lock()?
				.as_ref()
				.map(Physical::of)
				.transpose()?,
			tool: c.tool_identity.clone(),
			root: c.root_identity,
			args: r.args.clone(),
			input: r.input.clone(),
			role: r.role,
			work_ns: to_ns(r.work_deadline)?,
			hard_ns: to_ns(r.hard_deadline)?,
			limit_ns: to_ns(limits.deadline)?,
			#[cfg(test)]
			host_fixture: false,
			#[cfg(test)]
			pause_before_collection: false,
		})
	}
	fn deadlines(&self) -> Result<(Instant, Instant, Instant)> {
		ensure!(
			self.schema == KEEP_SCHEMA
				&& self.work_ns < self.hard_ns
				&& self.hard_ns <= self.limit_ns,
			"keeper schema/deadlines differ"
		);
		ensure!(
			self.hard_ns - self.work_ns == 3_000_000_000,
			"keeper cleanup bound changed"
		);
		let now = Instant::now();
		let ns = monotonic_ns()?;
		ensure!(
			ns < self.work_ns && self.limit_ns - ns <= 240_000_000_000,
			"keeper request expired or exceeds its finite bound"
		);
		let cvt = |v| {
			now.checked_add(Duration::from_nanos(v - ns))
				.context("keeper deadline overflow")
		};
		Ok((cvt(self.work_ns)?, cvt(self.hard_ns)?, cvt(self.limit_ns)?))
	}
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
	schema: String,
	request_sha256: String,
	collection_complete: bool,
	output: Option<OwnedOutput>,
	error: Option<String>,
}
fn write_bounded(
	s: &mut UnixStream,
	raw: &[u8],
	deadline: Instant,
	cancel: &AtomicBool,
) -> Result<()> {
	let mut at = 0;
	while at < raw.len() {
		ensure!(
			!cancel.load(Ordering::Acquire) && Instant::now() < deadline,
			"keeper channel write expired"
		);
		match s.write(&raw[at..]) {
			Ok(0) => anyhow::bail!("keeper channel closed during write"),
			Ok(n) => at += n,
			Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
				thread::sleep(Duration::from_millis(1))
			}
			Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
			Err(e) => return Err(e).context("write original keeper channel"),
		}
	}
	ensure!(
		!cancel.load(Ordering::Acquire) && Instant::now() < deadline,
		"keeper final channel write expired"
	);
	Ok(())
}
fn read_exact_bounded(s: &mut UnixStream, raw: &mut [u8], deadline: Instant) -> Result<()> {
	let mut at = 0;
	while at < raw.len() {
		ensure!(Instant::now() < deadline, "keeper initialization expired");
		match s.read(&mut raw[at..]) {
			Ok(0) => anyhow::bail!("controller closed before keeper admission"),
			Ok(n) => at += n,
			Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
				thread::sleep(Duration::from_millis(1))
			}
			Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
			Err(e) => return Err(e).context("read original keeper initialization"),
		}
	}
	Ok(())
}
fn parent_pid(pid: u32) -> Result<u32> {
	let raw = bounded_file(&PathBuf::from(format!("/proc/{pid}/stat")), 16384)?;
	let text = std::str::from_utf8(&raw)?;
	let end = text.rfind(')').context("child stat delimiter")?;
	text[end + 1..]
		.split_whitespace()
		.nth(1)
		.context("child parent absent")?
		.parse()
		.context("child parent")
}
fn reap_adopted() -> Result<bool> {
	loop {
		let mut status = 0;
		// SAFETY: this isolated subreaper spawns only its one fixed Child.
		let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
		if pid > 0 {
			continue;
		}
		if pid < 0 {
			let error = std::io::Error::last_os_error();
			if error.raw_os_error() == Some(libc::EINTR) {
				continue;
			}
			if error.raw_os_error() == Some(libc::ECHILD) {
				return Ok(true);
			}
			return Err(error).context("collect keeper descendants");
		}
		let path = PathBuf::from(format!("/proc/self/task/{}/children", std::process::id()));
		let raw = bounded_file(&path, 65536)?;
		for token in std::str::from_utf8(&raw)?.split_whitespace() {
			let pid: u32 = token.parse()?;
			let original = match pidfd(pid) {
				Ok(fd) => fd,
				Err(e)
					if e.chain().any(|e| {
						e.downcast_ref::<std::io::Error>()
							.is_some_and(|e| e.raw_os_error() == Some(libc::ESRCH))
					}) =>
				{
					continue
				}
				Err(e) => return Err(e),
			};
			ensure!(
				parent_pid(pid)? == std::process::id(),
				"keeper descendant changed parent"
			);
			// SAFETY: the pidfd and kernel parent relation bind this exact adopted child.
			let rc = unsafe {
				libc::syscall(
					libc::SYS_pidfd_send_signal,
					original.as_raw_fd(),
					libc::SIGKILL,
					std::ptr::null::<libc::siginfo_t>(),
					0,
				)
			};
			ensure!(
				rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH),
				"terminate exact keeper descendant"
			);
		}
		return Ok(false);
	}
}
struct KeeperWork {
	flight: Option<Flight>,
}
impl KeeperWork {
	fn close(&mut self) {
		loop {
			let complete = match self.flight.as_mut() {
				Some(f) if !f.reaped => matches!(f.cleanup_tick(), Ok(Some(_))),
				_ => true,
			};
			if complete && matches!(reap_adopted(), Ok(true)) {
				self.flight = None;
				return;
			}
			// Cleanup-only HOLD retains the original lease. It cannot renew work.
			thread::sleep(Duration::from_millis(2));
		}
	}
}
impl Drop for KeeperWork {
	fn drop(&mut self) {
		self.close();
	}
}

fn serve(mut socket: UnixStream, files: Vec<File>) -> Result<()> {
	let mut cred = libc::ucred {
		pid: 0,
		uid: 0,
		gid: 0,
	};
	let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
	// SAFETY: the ucred buffer and its length are valid for SO_PEERCRED.
	ensure!(
		unsafe {
			libc::getsockopt(
				socket.as_raw_fd(),
				libc::SOL_SOCKET,
				libc::SO_PEERCRED,
				&mut cred as *mut _ as *mut libc::c_void,
				&mut size,
			)
		} == 0,
		"keeper needs its private Unix socket"
	);
	// SAFETY: these calls read the current process identity.
	let (uid, parent) = unsafe { (libc::geteuid(), libc::getppid()) };
	ensure!(
		uid != 0 && cred.uid == uid && cred.pid == parent && parent > 1,
		"keeper peer is not its original same-user controller"
	);
	let parent_fd = pidfd(parent as u32)?;
	let parent_image = File::open(format!("/proc/{parent}/exe"))?.metadata()?;
	let image = File::open("/proc/self/exe")?.metadata()?;
	ensure!(
		(parent_image.dev(), parent_image.ino()) == (image.dev(), image.ino()),
		"keeper controller is not the same executable"
	);
	// SAFETY: only this isolated helper's adoption role is changed.
	ensure!(
		unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } == 0,
		"keeper subreaper admission"
	);
	ensure!(
		!pidfd_exited(&parent_fd)? && unsafe { libc::getppid() } == parent,
		"controller died before keeper admission"
	);
	socket.set_nonblocking(true)?;
	let initialization = Instant::now() + Duration::from_secs(30);
	let mut length = [0_u8; 4];
	read_exact_bounded(&mut socket, &mut length, initialization)?;
	let length = u32::from_be_bytes(length) as usize;
	ensure!(
		length > 0 && length <= INIT_BOUND,
		"keeper initialization bound"
	);
	let mut raw = vec![0_u8; length];
	read_exact_bounded(&mut socket, &mut raw, initialization)?;
	let request_sha256 = digest(&raw);
	let mut response_deadline = initialization;
	let result = (|| -> Result<OwnedOutput> {
		let packet: Packet = serde_json::from_slice(&raw)?;
		let (work_deadline, hard_deadline, limit_deadline) = packet.deadlines()?;
		response_deadline = hard_deadline;
		let request = CommandRequest {
			args: packet.args,
			input: packet.input,
			role: packet.role,
			work_deadline,
			hard_deadline,
		};
		let mut fds = files.into_iter();
		let lease = fds.next().context("keeper lease absent")?;
		let tool = fds.next().context("keeper tool absent")?;
		let root = fds.next().context("keeper root absent")?;
		let server_pidfd = fds.next().context("keeper original server pidfd absent")?;
		let effect_fence = match packet.effect_fence {
			Some(expected) => {
				let held = fds.next().context("original effect-owner lock absent")?;
				ensure!(
					Physical::of(&held)? == expected,
					"inherited effect-owner lock differs"
				);
				Some(held)
			}
			None => None,
		};
		ensure!(fds.next().is_none(), "unexpected keeper descriptors");
		ensure!(
			Physical::of(&lease)? == packet.lease && Physical::of(&tool)? == packet.tool,
			"keeper inherited files differ"
		);
		let md = root.metadata()?;
		ensure!(
			(md.dev(), md.ino(), md.mode(), md.uid(), md.gid()) == packet.root,
			"keeper inherited root differs"
		);
		let custody = Custody {
			selection: packet.selection,
			root,
			root_identity: packet.root,
			lease,
			lease_identity: packet.lease,
			tool,
			tool_identity: packet.tool,
			server_pidfd,
		};
		let cancelled = Arc::new(AtomicBool::new(false));
		let limits = Limits {
			deadline: limit_deadline,
			cancelled: &cancelled,
		};
		#[cfg(not(test))]
		let host_fixture = false;
		#[cfg(test)]
		let host_fixture = packet.host_fixture;
		if !host_fixture {
			custody.selection.validate()?;
			custody.validate_request(&request)?;
			custody.check(&limits)?;
		} else {
			ensure!(
				Physical::of(&custody.lease)? == custody.lease_identity
					&& Physical::of(&custody.tool)? == custody.tool_identity,
				"host control inherited custody differs"
			);
		}
		limits.check()?;
		ensure!(
			Instant::now() < request.work_deadline && !pidfd_exited(&parent_fd)?,
			"controller or work deadline lost before original spawn"
		);
		let mut peer = socket.try_clone()?;
		let stop = Arc::new(AtomicBool::new(false));
		let watch_stop = Arc::clone(&stop);
		let watch_cancel = Arc::clone(&cancelled);
		let monitor = thread::Builder::new()
			.name("hia-adb-parent-watch".into())
			.spawn(move || {
				let mut byte = [0_u8; 1];
				while !watch_stop.load(Ordering::Acquire) {
					match peer.read(&mut byte) {
						Ok(_) => {
							if !watch_stop.load(Ordering::Acquire) {
								watch_cancel.store(true, Ordering::Release);
							}
							break;
						}
						Err(e)
							if e.kind() == std::io::ErrorKind::WouldBlock
								|| e.kind() == std::io::ErrorKind::Interrupted =>
						{
							thread::sleep(Duration::from_millis(1))
						}
						Err(_) => {
							watch_cancel.store(true, Ordering::Release);
							break;
						}
					}
				}
			})?;
		let mut owned = KeeperWork { flight: None };
		let result = (|| -> Result<OwnedOutput> {
			limits.check()?;
			owned.flight = Some(Flight::spawn(
				&custody.tool,
				&custody.selection.adb.path,
				&custody.root,
				&custody.selection.host_private_root,
				&request,
			)?);
			#[cfg(test)]
			if host_fixture {
				tests::observe_fixture_start(
					&custody,
					owned.flight.as_mut().context("host keeper flight")?,
					packet.pause_before_collection,
					&cancelled,
				)?;
			}
			owned
				.flight
				.as_mut()
				.context("original keeper flight absent")?
				.collect(&request, &limits)
		})();
		owned.close();
		// The inherited admission cannot end before original Child/descendant collection.
		drop(effect_fence);
		stop.store(true, Ordering::Release);
		let shutdown = socket.shutdown(Shutdown::Read);
		let joined = monitor.join();
		shutdown?;
		ensure!(joined.is_ok(), "keeper parent monitor failed");
		let output = result?;
		ensure!(
			!cancelled.load(Ordering::Acquire) && Instant::now() < hard_deadline,
			"keeper result crossed original cancellation or deadline"
		);
		Ok(output)
	})();
	let (output, error) = match result {
		Ok(v) => (Some(v), None),
		Err(e) => (None, Some(format!("{e:#}"))),
	};
	let response = serde_json::to_vec(&Reply {
		schema: KEEP_SCHEMA.into(),
		request_sha256,
		collection_complete: true,
		output,
		error,
	})?;
	ensure!(response.len() <= REPLY_BOUND, "keeper response bound");
	// No response or final lease release precedes original child collection.
	write_bounded(
		&mut socket,
		&response,
		response_deadline,
		&AtomicBool::new(false),
	)?;
	socket.shutdown(Shutdown::Write)?;
	Ok(())
}
pub(super) fn entry(args: &[std::ffi::OsString]) -> Option<Result<()>> {
	if args.first().is_none_or(|a| a != ENTRY) {
		return None;
	}
	Some((|| -> Result<()> {
		ensure!(
			matches!(args.len(), 5 | 6),
			"keeper descriptor argument count"
		);
		let mut numbers = Vec::new();
		for arg in &args[1..] {
			let fd: i32 = arg
				.to_str()
				.context("keeper descriptor encoding")?
				.parse()?;
			ensure!(
				fd > 2 && !numbers.contains(&fd),
				"invalid or repeated keeper descriptor"
			);
			numbers.push(fd);
		}
		let mut files = Vec::new();
		for fd in numbers {
			// SAFETY: each unique inherited descriptor is adopted once. The parent
			// passed it through exec; the client cannot choose an opened path.
			let file = unsafe { File::from_raw_fd(fd) };
			ensure!(
				unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
				"seal keeper descriptor inheritance"
			);
			files.push(file);
		}
		// SAFETY: duplicate stdin before adoption; serve authenticates its socket role.
		let fd = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3) };
		ensure!(fd >= 0, "keeper private socket absent");
		let socket = unsafe { UnixStream::from_raw_fd(fd) };
		serve(socket, files)
	})())
}

pub(super) struct KeeperFlight {
	child: Child,
	pid: u32,
	start_ticks: u64,
	child_pidfd: Option<File>,
	socket: Option<UnixStream>,
	stderr: Option<ChildStderr>,
	raw: Vec<u8>,
	err: Vec<u8>,
	error: Option<String>,
	frame_complete: bool,
	cancel_requested: bool,
	timed_out: bool,
	reaped: bool,
	collection_complete: bool,
	status: Option<i32>,
	request_sha256: String,
	reply: Option<Reply>,
}
impl KeeperFlight {
	pub(super) fn collection_complete(&self) -> bool {
		self.collection_complete
	}

	pub(super) fn spawn(
		custody: &Custody,
		request: &CommandRequest,
		limits: &Limits<'_>,
	) -> Result<Self> {
		let packet = Packet::new(custody, request, limits)?;
		Self::spawn_packet(custody, packet, request, limits)
	}
	fn spawn_packet(
		custody: &Custody,
		packet: Packet,
		request: &CommandRequest,
		limits: &Limits<'_>,
	) -> Result<Self> {
		let raw = serde_json::to_vec(&packet)?;
		ensure!(
			!raw.is_empty() && raw.len() <= INIT_BOUND,
			"keeper request exceeds its bound"
		);
		let mut frame = (raw.len() as u32).to_be_bytes().to_vec();
		frame.extend_from_slice(&raw);
		let (parent, child_socket) = UnixStream::pair()?;
		parent.set_nonblocking(true)?;
		child_socket.set_nonblocking(true)?;
		let mut inherited = vec![
			custody.lease.try_clone()?,
			custody.tool.try_clone()?,
			custody.root.try_clone()?,
			custody.server_pidfd.try_clone()?,
		];
		if let Some(lock) = inherited_effect_lock()? {
			ensure!(
				Some(Physical::of(&lock)?) == packet.effect_fence,
				"original effect-owner FD differs"
			);
			inherited.push(lock);
		} else {
			ensure!(
				packet.effect_fence.is_none(),
				"original effect-owner FD missing"
			);
		}
		let numbers: Vec<_> = inherited.iter().map(AsRawFd::as_raw_fd).collect();
		ensure!(
			numbers.iter().all(|fd| *fd > 2),
			"keeper inherited descriptor overlaps stdio"
		);
		let executable = std::env::current_exe()?;
		let held_image = File::open("/proc/self/exe")?.metadata()?;
		let named_image = File::open(&executable)?.metadata()?;
		ensure!(
			(held_image.dev(), held_image.ino()) == (named_image.dev(), named_image.ino()),
			"running keeper executable was rebound"
		);
		let mut command = Command::new("/proc/self/exe");
		command
			.env_clear()
			.env("PATH", "/usr/bin:/bin")
			.env("LANG", "C")
			.env("LC_ALL", "C");
		#[cfg(not(test))]
		command.arg(ENTRY).args(numbers.iter().map(i32::to_string));
		#[cfg(test)]
		tests::select_entry(&mut command, &numbers);
		command
			.current_dir(format!("/proc/self/fd/{}", custody.root.as_raw_fd()))
			.stdin(Stdio::from(std::os::fd::OwnedFd::from(child_socket)))
			.stdout(Stdio::null())
			.stderr(Stdio::piped());
		// SAFETY: setsid/fcntl are async-signal-safe; only our explicitly duplicated
		// descriptors lose CLOEXEC. All private socket write endpoints keep it.
		unsafe {
			command.pre_exec(move || {
				if libc::setsid() < 0 {
					return Err(std::io::Error::last_os_error());
				}
				for &fd in &numbers {
					if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
						return Err(std::io::Error::last_os_error());
					}
				}
				Ok(())
			});
		}
		limits.check()?;
		ensure!(
			Instant::now() < request.work_deadline,
			"keeper admission exhausted original work bound"
		);
		let mut child = command
			.spawn()
			.context("spawn original Android command keeper")?;
		let pid = child.id();
		let stderr = child.stderr.take();
		let mut flight = Self {
			child,
			pid,
			start_ticks: 0,
			child_pidfd: None,
			socket: Some(parent),
			stderr,
			raw: Vec::new(),
			err: Vec::new(),
			error: None,
			frame_complete: false,
			cancel_requested: false,
			timed_out: false,
			reaped: false,
			collection_complete: false,
			status: None,
			request_sha256: digest(&raw),
			reply: None,
		};
		// From this point every error returns the still-owned Child to the caller.
		// In particular, pidfd/proc admission errors never drop a live Child.
		let admission = (|| -> Result<()> {
			nonblocking(
				flight
					.stderr
					.as_ref()
					.context("keeper stderr missing")?
					.as_raw_fd(),
			)?;
			flight.child_pidfd = Some(pidfd(pid)?);
			let (_, group, session, start) = proc_stat(pid)?;
			ensure!(
				group == pid
					&& session == pid
					&& start > 0 && parent_pid(pid)? == std::process::id(),
				"original keeper process identity differs"
			);
			flight.start_ticks = start;
			let mut at = 0;
			while at < frame.len() {
				limits.check()?;
				ensure!(
					Instant::now() < request.work_deadline,
					"keeper dispatch crossed original work deadline"
				);
				match flight
					.socket
					.as_mut()
					.context("keeper socket missing")?
					.write(&frame[at..])
				{
					Ok(0) => anyhow::bail!("keeper closed during original initialization"),
					Ok(n) => {
						at += n;
						flight.frame_complete = at == frame.len();
					}
					Err(e)
						if matches!(
							e.kind(),
							std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
						) =>
					{
						thread::sleep(Duration::from_millis(1))
					}
					Err(e) => return Err(e).context("send original keeper request"),
				}
			}
			limits.check()?;
			ensure!(
				Instant::now() < request.work_deadline,
				"keeper final initialization deadline"
			);
			Ok(())
		})();
		if let Err(error) = admission {
			flight.error = Some(format!("{error:#}"));
			flight.cancel();
		}
		Ok(flight)
	}
	fn cancel(&mut self) {
		self.cancel_requested = true;
		if let Some(socket) = &self.socket {
			// EOF asks the same keeper to kill/reap; it never spawns or adopts.
			let _ = socket.shutdown(Shutdown::Write);
		}
	}
	fn tick(&mut self) -> Result<()> {
		if self.collection_complete {
			return Ok(());
		}
		if let Some(stderr) = &self.stderr {
			nonblocking(stderr.as_raw_fd())?;
		}
		let channel_eof = drain(
			&mut self.socket,
			&mut self.raw,
			REPLY_BOUND,
			&mut self.error,
		)?;
		let error_eof = drain(&mut self.stderr, &mut self.err, MAX_STREAM, &mut self.error)?;
		if !self.reaped && exited_without_reap(self.pid)? && channel_eof && error_eof {
			let status = self.child.wait().context("reap exact keeper Child")?;
			self.reaped = true;
			self.status = Some(
				status
					.code()
					.unwrap_or_else(|| -status.signal().unwrap_or(0)),
			);
			if let Some(fd) = &self.child_pidfd {
				ensure!(pidfd_exited(fd)?, "keeper pidfd is not terminal");
			}
		}
		if self.reaped && channel_eof && error_eof {
			if !self.frame_complete {
				// No complete bounded request was sent; the helper cannot have
				// crossed its read-exact admission into a business spawn.
				self.collection_complete = true;
				return Ok(());
			}
			let reply: Reply = serde_json::from_slice(&self.raw)
				.context("keeper exited without a complete collection receipt; custody retained")?;
			ensure!(
				reply.schema == KEEP_SCHEMA
					&& reply.request_sha256 == self.request_sha256
					&& reply.collection_complete
					&& (reply.output.is_some() != reply.error.is_some()),
				"keeper collection receipt differs"
			);
			if let Some(output) = &reply.output {
				ensure!(
					output.leader_reaped
						&& output.original_group_empty
						&& output.stdout_eof
						&& output.stderr_eof
						&& output.stdout.len() <= MAX_RECORD
						&& output.stderr.len() <= MAX_STREAM,
					"keeper collection output is incomplete"
				);
			}
			self.reply = Some(reply);
			self.collection_complete = true;
		}
		Ok(())
	}
	pub(super) fn collect(
		&mut self,
		request: &CommandRequest,
		limits: &Limits<'_>,
	) -> Result<OwnedOutput> {
		loop {
			let now = Instant::now();
			let cancelled = limits.cancelled.load(Ordering::Acquire);
			self.timed_out |= now >= request.work_deadline || now >= limits.deadline;
			if cancelled || self.timed_out || self.error.is_some() {
				self.cancel();
			}
			if let Err(error) = self.tick() {
				self.cancel();
				return Err(error);
			}
			if self.collection_complete {
				ensure!(
					Instant::now() < request.hard_deadline && Instant::now() < limits.deadline,
					"keeper collection crossed the original absolute deadline"
				);
				ensure!(
					self.error.is_none() && self.err.is_empty() && self.status == Some(0),
					"original keeper failed: {:?}; stderr={}",
					self.error,
					String::from_utf8_lossy(&self.err)
				);
				let reply = self
					.reply
					.take()
					.context("no business command was admitted")?;
				let mut output = reply.output.ok_or_else(|| {
					anyhow::anyhow!(
						"original keeper refused: {}",
						reply.error.unwrap_or_default()
					)
				})?;
				output.cancelled |= cancelled || self.cancel_requested;
				output.timed_out |= self.timed_out;
				return Ok(output);
			}
			if Instant::now() >= request.hard_deadline || Instant::now() >= limits.deadline {
				self.cancel();
				anyhow::bail!("original keeper cleanup pending at the original absolute deadline");
			}
			thread::sleep(Duration::from_millis(1));
		}
	}
}
struct RetainedKeeper {
	flight: KeeperFlight,
	custody: Arc<Custody>,
}
struct KeeperSlot {
	id: String,
	retained: Option<RetainedKeeper>,
	done: bool,
	error: Option<String>,
}
type HeldKeeper = Arc<Mutex<KeeperSlot>>;
static KEEPER_CLEANUP: OnceLock<Mutex<Vec<HeldKeeper>>> = OnceLock::new();
pub(super) fn retain(mut flight: KeeperFlight, custody: Arc<Custody>, reason: String) {
	flight.cancel();
	let slot = Arc::new(Mutex::new(KeeperSlot {
		id: format!("keeper-{}-{}", flight.pid, flight.start_ticks),
		retained: Some(RetainedKeeper { flight, custody }),
		done: false,
		error: Some(reason),
	}));
	let registry = KEEPER_CLEANUP.get_or_init(|| Mutex::new(Vec::new()));
	registry
		.lock()
		.unwrap_or_else(|e| e.into_inner())
		.push(Arc::clone(&slot));
	let worker = Arc::clone(&slot);
	let spawn = thread::Builder::new()
		.name("hia-keeper-cleanup".into())
		.spawn(move || loop {
			let mut state = worker.lock().unwrap_or_else(|e| e.into_inner());
			let Some(held) = state.retained.as_mut() else {
				return;
			};
			let result = held.flight.tick();
			let complete = held.flight.collection_complete;
			let exited_without_receipt = held.flight.reaped && !complete;
			if complete {
				state.retained = None;
				state.done = true;
				return;
			}
			if let Err(error) = result {
				state.error = Some(format!("{error:#}"));
			}
			// A failed keeper cannot be replaced or used as evidence of collection.
			// Keep the original lease, UNKNOWN, and the exact Child record indefinitely.
			if exited_without_receipt {
				return;
			}
			drop(state);
			thread::sleep(Duration::from_millis(20));
		});
	if let Err(error) = spawn {
		slot.lock().unwrap_or_else(|e| e.into_inner()).error = Some(format!(
			"keeper cleanup thread unavailable; custody retained: {error}"
		));
	}
}
pub(super) fn pending(custody: &Arc<Custody>) -> Result<bool> {
	let Some(registry) = KEEPER_CLEANUP.get() else {
		return Ok(false);
	};
	let all = registry
		.try_lock()
		.map_err(|_| anyhow::anyhow!("keeper cleanup registry busy"))?;
	for slot in all.iter() {
		let state = slot
			.try_lock()
			.map_err(|_| anyhow::anyhow!("keeper cleanup slot busy"))?;
		if state
			.retained
			.as_ref()
			.is_some_and(|held| Arc::ptr_eq(&held.custody, custody))
		{
			return Ok(true);
		}
	}
	Ok(false)
}
pub(super) fn observations() -> Vec<CleanupObservation> {
	let Some(registry) = KEEPER_CLEANUP.get() else {
		return Vec::new();
	};
	registry
		.lock()
		.unwrap_or_else(|e| e.into_inner())
		.iter()
		.map(|slot| {
			let state = slot.lock().unwrap_or_else(|e| e.into_inner());
			CleanupObservation {
				id: state.id.clone(),
				original_command_passed: false,
				collection_complete: state.done,
				last_error: state.error.clone(),
			}
		})
		.collect()
}
#[cfg(test)]
#[path = "android_scalar_adb_keeper_tests.rs"]
mod tests;
