// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Owner-qualified membership capture. Contents remain a later observation.
use super::*;
use std::sync::atomic::AtomicBool;

static CAPTURES: OnceLock<Mutex<BTreeMap<u64, Weak<CapturedMembership>>>> = OnceLock::new();
static NEXT_CAPTURE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Serialize)]
pub(in super::super) struct CaptureInterval {
	started_unix_ms: u64,
	completed_unix_ms: u64,
	elapsed_ms: u64,
	publication_gate_wait_ms: u64,
	publication_gate_held_ms: u64,
}

#[cfg(hia_process_list_page_native)]
impl CaptureInterval {
	pub(in super::super) fn native_words(self) -> [u64; 5] {
		[
			self.started_unix_ms,
			self.completed_unix_ms,
			self.elapsed_ms,
			self.publication_gate_wait_ms,
			self.publication_gate_held_ms,
		]
	}
}

pub(super) struct CapturedMembership {
	id: u64,
	root: PathBuf,
	names: Arc<Names>,
	interval: CaptureInterval,
	gate_held_ms: AtomicU64,
	invalidated: AtomicBool,
	watch: Mutex<MemberWatch>,
}

impl Drop for CapturedMembership {
	fn drop(&mut self) {
		// Publication drops upgraded Arcs only after releasing this map lock.
		if let Some(captures) = CAPTURES.get() {
			captures
				.lock()
				.unwrap_or_else(|error| error.into_inner())
				.remove(&self.id);
		}
	}
}

pub(super) fn read_gate(budget: &Budget) -> Result<std::sync::RwLockReadGuard<'static, ()>> {
	loop {
		budget.check()?;
		match REGISTRY_ACCESS.try_read() {
			Ok(guard) => return Ok(guard),
			Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(1)),
			Err(TryLockError::Poisoned(_)) => bail!("job registry read lock unavailable"),
		}
	}
}

impl CapturedMembership {
	pub(super) fn begin(
		root: &Path,
		directories: &Directories,
		budget: &Budget,
		memory_limit: usize,
		mut reserve: impl FnMut(usize) -> Result<()>,
	) -> Result<Arc<Self>> {
		let waiting = Instant::now();
		let read = read_gate(budget)?;
		let wait_ms = waiting.elapsed().as_millis().try_into()?;
		let gate_started = Instant::now();
		if !super::super::super::config::inventory_owner_is_current(root)? {
			bail!("captured inventory membership requires the current controller owner");
		}
		directories.finish(root)?;
		let started = Instant::now();
		let started_unix_ms = now_ms().try_into()?;
		let mut watch = MemberWatch::new(&directories.jobs)?;
		let before = stamp(&directories.jobs.metadata()?);
		let extra = Self::extra_bytes(root.as_os_str().len());
		let names = Arc::new(entries(&directories.jobs, budget, memory_limit, |bytes| {
			let total = bytes
				.checked_add(extra)
				.context("inventory capture byte overflow")?;
			if total > memory_limit {
				bail!("durable inventory progress cache byte bound exceeded");
			}
			reserve(total)
		})?);
		watch.check(&names, true, budget)?;
		if stamp(&directories.jobs.metadata()?) != before {
			bail!("durable inventory membership changed during capture");
		}
		directories.finish(root)?;
		if !super::super::super::config::inventory_owner_is_current(root)? {
			bail!("controller inventory ownership changed");
		}
		budget.check()?;
		let id = NEXT_CAPTURE
			.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
				next.checked_add(1)
			})
			.map_err(|_| anyhow::anyhow!("inventory capture identities exhausted"))?;
		let captured = Arc::new(Self {
			id,
			root: root.to_path_buf(),
			names,
			interval: CaptureInterval {
				started_unix_ms,
				completed_unix_ms: now_ms().try_into()?,
				elapsed_ms: started.elapsed().as_millis().try_into()?,
				publication_gate_wait_ms: wait_ms,
				publication_gate_held_ms: 0,
			},
			gate_held_ms: AtomicU64::new(0),
			invalidated: AtomicBool::new(false),
			watch: Mutex::new(watch),
		});
		let bytes = name_bytes(&captured.names) + captured.retained_bytes();
		if bytes > memory_limit {
			bail!("durable inventory progress cache byte bound exceeded");
		}
		reserve(bytes)?;
		CAPTURES
			.get_or_init(|| Mutex::new(BTreeMap::new()))
			.lock()
			.map_err(|_| anyhow::anyhow!("inventory capture registry unavailable"))?
			.insert(id, Arc::downgrade(&captured));
		captured.gate_held_ms.store(
			gate_started.elapsed().as_millis().try_into()?,
			Ordering::Release,
		);
		drop(read);
		// Registration precedes release of the publication gate. A replacement
		// cannot slip between the captured names and the invalidation hook.
		Ok(captured)
	}

	fn extra_bytes(root_capacity: usize) -> usize {
		// Payload accounting includes the capture Arc and a conservative map
		// node allowance. Kernel watch queues and transient read buffers are not
		// retained user payload, just as descriptors were not in strict mode.
		std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>() + root_capacity + 256
	}

	pub(super) fn retained_bytes(&self) -> usize {
		Self::extra_bytes(self.root.capacity())
	}

	pub(super) fn names(&self) -> Arc<Names> {
		self.names.clone()
	}
	pub(super) fn interval(&self) -> CaptureInterval {
		CaptureInterval {
			publication_gate_held_ms: self.gate_held_ms.load(Ordering::Acquire),
			..self.interval
		}
	}
	pub(super) fn invalidated(&self) -> bool {
		self.invalidated.load(Ordering::Acquire)
	}

	pub(super) fn check(&self, root: &Path, budget: &Budget) -> Result<()> {
		budget.check()?;
		if root != self.root || !super::super::super::config::inventory_owner_is_current(root)? {
			bail!("controller inventory ownership changed");
		}
		if self.invalidated() {
			bail!("captured inventory member changed; restart from the first page");
		}
		let result = loop {
			budget.check()?;
			match self.watch.try_lock() {
				Ok(mut watch) => break watch.check(&self.names, false, budget),
				Err(TryLockError::WouldBlock) => std::thread::yield_now(),
				Err(TryLockError::Poisoned(_)) => {
					break Err(anyhow::anyhow!("inventory member watch unavailable"))
				}
			}
		};
		if result.is_err() {
			self.invalidated.store(true, Ordering::Release);
		}
		result?;
		if self.invalidated() {
			bail!("captured inventory member changed; restart from the first page");
		}
		Ok(())
	}
}

/// Called while the same publication write guard is held. Conservatively
/// invalidate even if the subsequent write fails; an observation refusal cannot
/// prevent preservation of a launch outcome. Only additions outside a captured
/// cohort remain admissible.
pub(in super::super) fn before_publish(path: &Path) {
	let Some(registry) = CAPTURES.get() else {
		return;
	};
	let captures: Vec<_> = registry
		.lock()
		.unwrap_or_else(|error| error.into_inner())
		.values()
		.filter_map(Weak::upgrade)
		.collect();
	let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
		return;
	};
	for capture in captures {
		if path.parent() == Some(capture.root.join("jobs").as_path())
			&& !matches!(capture.names.find(name), Ok(None))
		{
			capture.invalidated.store(true, Ordering::Release);
		}
	}
}

#[cfg(target_os = "linux")]
struct MemberWatch {
	file: File,
	descriptor: i32,
}
#[cfg(not(target_os = "linux"))]
struct MemberWatch;

impl MemberWatch {
	fn new(directory: &File) -> Result<Self> {
		#[cfg(target_os = "linux")]
		{
			let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
			if fd < 0 {
				return Err(std::io::Error::last_os_error().into());
			}
			let file = unsafe { File::from_raw_fd(fd) };
			let path = std::ffi::CString::new(format!("/proc/self/fd/{}", directory.as_raw_fd()))?;
			let mask = libc::IN_MODIFY
				| libc::IN_ATTRIB
				| libc::IN_CLOSE_WRITE
				| libc::IN_CREATE
				| libc::IN_DELETE
				| libc::IN_MOVED_FROM
				| libc::IN_MOVED_TO
				| libc::IN_DELETE_SELF
				| libc::IN_MOVE_SELF
				| libc::IN_ONLYDIR;
			let descriptor = unsafe { libc::inotify_add_watch(fd, path.as_ptr(), mask) };
			if descriptor < 0 {
				return Err(std::io::Error::last_os_error().into());
			}
			Ok(Self { file, descriptor })
		}
		#[cfg(not(target_os = "linux"))]
		{
			let _ = directory;
			Ok(Self)
		}
	}

	fn check(&mut self, names: &Names, capturing: bool, budget: &Budget) -> Result<()> {
		#[cfg(target_os = "linux")]
		{
			let mut bytes = [0u8; 8192];
			loop {
				budget.check()?;
				let count = unsafe {
					libc::read(
						self.file.as_raw_fd(),
						bytes.as_mut_ptr().cast(),
						bytes.len(),
					)
				};
				if count < 0 {
					let error = std::io::Error::last_os_error();
					if error.kind() == std::io::ErrorKind::WouldBlock {
						return Ok(());
					}
					if error.kind() == std::io::ErrorKind::Interrupted {
						continue;
					}
					return Err(error.into());
				}
				if count == 0 {
					bail!("inventory member watch ended");
				}
				let mut offset = 0;
				let count = count as usize;
				while offset < count {
					let header = std::mem::size_of::<libc::inotify_event>();
					if count - offset < header {
						bail!("inventory member watch event truncated");
					}
					let event = unsafe {
						std::ptr::read_unaligned(
							bytes.as_ptr().add(offset).cast::<libc::inotify_event>(),
						)
					};
					let end = offset
						.checked_add(header)
						.and_then(|value| value.checked_add(event.len as usize))
						.context("inventory member watch event overflow")?;
					if end > count
						|| event.wd != self.descriptor
						|| event.mask
							& (libc::IN_Q_OVERFLOW
								| libc::IN_IGNORED | libc::IN_DELETE_SELF
								| libc::IN_MOVE_SELF | libc::IN_UNMOUNT)
							!= 0 || event.len == 0
					{
						bail!("inventory member watch scope changed or overflowed");
					}
					let raw = &bytes[offset + header..end];
					let nul = raw
						.iter()
						.position(|byte| *byte == 0)
						.context("inventory member watch name unavailable")?;
					let name = std::str::from_utf8(&raw[..nul])
						.context("inventory member watch name is not UTF-8")?;
					if (capturing && name.ends_with(".json")) || names.find(name)?.is_some() {
						bail!("captured inventory member changed; restart from the first page");
					}
					offset = end;
				}
			}
		}
		#[cfg(not(target_os = "linux"))]
		{
			let _ = (names, capturing);
			budget.check()
		}
	}
}
