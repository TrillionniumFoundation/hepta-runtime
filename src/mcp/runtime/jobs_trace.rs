// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded diagnostic observations only; never authorization, cache or dispatch control.
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const CAPACITY: usize = 4096;
const PROGRESS_RECORDS: u64 = 4096;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Stage {
	Request,
	AuditBegin,
	AuditFinish,
	Router,
	OwnerFence,
	OwnerWorker,
	KeyLane,
	Lookup,
	#[cfg(target_os = "macos")]
	SlotWait,
	#[cfg(target_os = "macos")]
	SlotGranted,
	#[cfg(target_os = "macos")]
	SlotReleased,
	#[cfg(target_os = "macos")]
	LookupWorker,
	#[cfg(any(target_os = "macos", test))]
	WriterRegistered,
	#[cfg(target_os = "macos")]
	WriterReleased,
	StartIoWorker,
	#[cfg(any(not(target_os = "macos"), test))]
	Attempt,
	#[cfg(any(not(target_os = "macos"), test))]
	Pass,
	PassProgress,
	#[cfg(any(not(target_os = "macos"), test))]
	LookupEpoch,
	EpochRead,
	PendingPublication,
	PendingPublished,
	OutcomePublication,
	OutcomePublished,
	EventsAudit,
	RecordWrite,
	SshCall,
	SshQueued,
	SshSpawnAttempt,
	SshSpawned,
	SshChildReaped,
	SshReceipt,
	ReuseStatus,
}

#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct Numbers {
	pub attempt: u32,
	pub pass: u8,
	pub records: u64,
	pub raw_bytes: u64,
	pub f9_ns: u64,
	pub open_ns: u64,
	pub reserve_ns: u64,
	pub read_ns: u64,
	pub post_ns: u64,
	pub parse_ns: u64,
	pub hash_ns: u64,
	pub read_errors: u64,
	pub writers: usize,
	pub child_pid: u32,
	pub changed: bool,
	pub read_workers: usize,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Context {
	id: u64,
	key_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug)]
struct Event {
	context: Context,
	stage: Stage,
	state: &'static str,
	mono_ns: u64,
	unix_ms: u64,
	elapsed_ns: u64,
	numbers: Numbers,
}

struct Sink {
	send: mpsc::SyncSender<Event>,
	dropped: AtomicU64,
}

static SINK: OnceLock<Option<Sink>> = OnceLock::new();
static SEQUENCE: AtomicU64 = AtomicU64::new(1);

tokio::task_local! { static TASK: Option<Context>; }
thread_local! {
	static BLOCKING: Cell<Option<Context>> = const { Cell::new(None) };
	static POSITION: Cell<Numbers> = Cell::new(Numbers::default());
	static PASS: RefCell<Option<PassState>> = const { RefCell::new(None) };
}

fn ns(duration: std::time::Duration) -> u64 {
	duration.as_nanos().min(u64::MAX as u128) as u64
}

fn mono_ns() -> u64 {
	#[cfg(unix)]
	{
		let mut value = std::mem::MaybeUninit::<libc::timespec>::uninit();
		if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, value.as_mut_ptr()) } == 0 {
			let value = unsafe { value.assume_init() };
			if value.tv_sec >= 0 && value.tv_nsec >= 0 {
				return (value.tv_sec as u64)
					.saturating_mul(1_000_000_000)
					.saturating_add(value.tv_nsec as u64);
			}
		}
	}
	0
}

fn unix_ms() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.unwrap_or_default()
		.as_millis()
		.min(u64::MAX as u128) as u64
}

fn line(event: Event, dropped: u64) -> String {
	let mut key_hash = String::with_capacity(64);
	for byte in event.context.key_hash {
		use std::fmt::Write;
		let _ = write!(key_hash, "{byte:02x}");
	}
	format!("hepta_jobs_diag pid={} call={} key_sha256={} stage={:?} state={} mono_ns={} unix_ms={} elapsed_ns={} attempt={} pass={} records={} raw_bytes={} f9_ns={} open_ns={} reserve_ns={} read_ns={} post_ns={} parse_ns={} hash_ns={} read_errors={} writers={} child_pid={} changed={} read_workers={} substage_ns_are_work_sums={} dropped_events={}",
		std::process::id(), event.context.id, key_hash, event.stage, event.state,
		event.mono_ns, event.unix_ms, event.elapsed_ns,
		event.numbers.attempt, event.numbers.pass, event.numbers.records,
		event.numbers.raw_bytes, event.numbers.f9_ns, event.numbers.open_ns,
		event.numbers.reserve_ns, event.numbers.read_ns, event.numbers.post_ns, event.numbers.parse_ns,
		event.numbers.hash_ns, event.numbers.read_errors, event.numbers.writers,
		event.numbers.child_pid, event.numbers.changed, event.numbers.read_workers,
		event.numbers.read_workers > 1, dropped)
}

fn write_event(
	writer: &mut impl std::io::Write,
	event: Event,
	dropped: u64,
) -> std::io::Result<()> {
	// Unlike the application's eprintln-based subscriber, an unavailable log
	// sink must return an I/O error rather than panic in a panic=abort release.
	writeln!(writer, "{}", line(event, dropped))
}

fn lost(count: u64) {
	if let Some(sink) = SINK.get().and_then(Option::as_ref) {
		let _ = sink
			.dropped
			.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
				Some(value.saturating_add(count))
			});
	}
}

fn initialize() {
	let _ = SINK.get_or_init(|| {
		let (send, receive) = mpsc::sync_channel::<Event>(CAPACITY);
		let worker = std::thread::Builder::new()
			.name("jobs-diagnostic-log".into())
			.spawn(move || {
				for event in receive {
					let dropped = SINK
						.get()
						.and_then(Option::as_ref)
						.map_or(0, |sink| sink.dropped.swap(0, Ordering::Relaxed));
					// Formatting and fallible stderr I/O occur only on this thread.
					// No user subscriber or application error callback runs here.
					if write_event(&mut std::io::stderr().lock(), event, dropped).is_err() {
						lost(dropped.saturating_add(1));
					}
				}
			});
		worker.ok().map(|_| Sink {
			send,
			dropped: AtomicU64::new(0),
		})
	});
}

impl Context {
	pub(crate) fn new(host: &str, key: Option<&str>) -> Option<Self> {
		let key = key?;
		if host.len() > 128 || key.is_empty() || key.len() > 256 {
			return None;
		}
		let id = SEQUENCE
			.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
				value.checked_add(1)
			})
			.ok()?;
		let mut hash = Sha256::new();
		hash.update(b"hepta-jobs-diagnostic-key-v1\0");
		hash.update((host.len() as u64).to_le_bytes());
		hash.update(host.as_bytes());
		hash.update((key.len() as u64).to_le_bytes());
		hash.update(key.as_bytes());
		initialize();
		Some(Self {
			id,
			key_hash: hash.finalize().into(),
		})
	}

	pub(crate) fn from_request(request: &rmcp::model::CallToolRequestParams) -> Option<Self> {
		if request.name.as_ref() != "process_start" {
			return None;
		}
		let arguments = request.arguments.as_ref()?;
		Self::new(
			arguments.get("host")?.as_str()?,
			arguments.get("idempotency_key")?.as_str(),
		)
	}

	pub(crate) fn event(
		self,
		stage: Stage,
		state: &'static str,
		elapsed_ns: u64,
		numbers: Numbers,
	) {
		let Some(sink) = SINK.get().and_then(Option::as_ref) else {
			return;
		};
		let event = Event {
			context: self,
			stage,
			state,
			mono_ns: mono_ns(),
			unix_ms: unix_ms(),
			elapsed_ns,
			numbers,
		};
		if sink.send.try_send(event).is_err() {
			lost(1);
		}
	}
}

pub(crate) fn current() -> Option<Context> {
	TASK.try_with(|value| *value)
		.ok()
		.flatten()
		.or_else(|| BLOCKING.with(Cell::get))
}

pub(crate) async fn scope<T>(context: Option<Context>, future: impl Future<Output = T>) -> T {
	TASK.scope(context, future).await
}

pub(crate) struct BlockingGuard(Option<Context>, PhantomData<Rc<()>>);
impl Drop for BlockingGuard {
	fn drop(&mut self) {
		BLOCKING.with(|value| value.set(self.0));
	}
}
pub(crate) fn enter_blocking(context: Option<Context>) -> BlockingGuard {
	BlockingGuard(BLOCKING.with(|value| value.replace(context)), PhantomData)
}

pub(crate) struct Span {
	context: Option<Context>,
	stage: Stage,
	started: Instant,
	finished: bool,
}
impl Span {
	pub(crate) fn new(stage: Stage) -> Self {
		Self::with(current(), stage)
	}
	pub(crate) fn with(context: Option<Context>, stage: Stage) -> Self {
		if let Some(context) = context {
			context.event(stage, "begin", 0, Numbers::default());
		}
		Self {
			context,
			stage,
			started: Instant::now(),
			finished: false,
		}
	}
	pub(crate) fn finish(mut self, ok: bool) {
		if let Some(context) = self.context {
			context.event(
				self.stage,
				if ok { "ok" } else { "error" },
				ns(self.started.elapsed()),
				Numbers::default(),
			);
		}
		self.finished = true;
	}
}
impl Drop for Span {
	fn drop(&mut self) {
		if !self.finished {
			if let Some(context) = self.context {
				context.event(
					self.stage,
					"dropped",
					ns(self.started.elapsed()),
					Numbers::default(),
				);
			}
		}
	}
}

#[cfg(any(not(target_os = "macos"), test))]
pub(crate) struct PositionGuard(Numbers, PhantomData<Rc<()>>);
#[cfg(any(not(target_os = "macos"), test))]
impl PositionGuard {
	pub(crate) fn attempt(attempt: u32) -> Self {
		Self(
			POSITION.with(|value| {
				value.replace(Numbers {
					attempt,
					..value.get()
				})
			}),
			PhantomData,
		)
	}
	pub(crate) fn pass(pass: u8) -> Self {
		Self(
			POSITION.with(|value| {
				value.replace(Numbers {
					pass,
					..value.get()
				})
			}),
			PhantomData,
		)
	}
}
#[cfg(any(not(target_os = "macos"), test))]
impl Drop for PositionGuard {
	fn drop(&mut self) {
		POSITION.with(|value| value.set(self.0));
	}
}

#[derive(Clone, Copy)]
struct PassState {
	context: Context,
	numbers: Numbers,
	progress: bool,
}
#[cfg(any(not(target_os = "macos"), test))]
pub(crate) struct PassGuard {
	previous: Option<PassState>,
	started: Instant,
	complete: bool,
	_not_send: PhantomData<Rc<()>>,
}
#[cfg(any(not(target_os = "macos"), test))]
impl PassGuard {
	pub(crate) fn new() -> Self {
		Self::with_readers(1)
	}
	pub(crate) fn with_readers(read_workers: usize) -> Self {
		let state = current().map(|context| PassState {
			context,
			numbers: Numbers {
				read_workers,
				..POSITION.with(Cell::get)
			},
			progress: true,
		});
		if let Some(state) = state {
			state.context.event(Stage::Pass, "begin", 0, state.numbers);
		}
		let previous = PASS.with(|value| value.replace(state));
		Self {
			previous,
			started: Instant::now(),
			complete: false,
			_not_send: PhantomData,
		}
	}
	pub(crate) fn complete(&mut self) {
		self.complete = true;
	}
}
#[cfg(any(not(target_os = "macos"), test))]
impl Drop for PassGuard {
	fn drop(&mut self) {
		let state = PASS.with(|value| value.replace(self.previous));
		if let Some(state) = state {
			state.context.event(
				Stage::Pass,
				if self.complete { "ok" } else { "incomplete" },
				ns(self.started.elapsed()),
				state.numbers,
			);
		}
	}
}

pub(crate) struct ReadTimer {
	started: Option<Instant>,
	checkpoint: Option<Instant>,
	parse: Option<Instant>,
	f9_ns: u64,
	open_ns: u64,
	reserve_ns: u64,
	read_ns: u64,
	post_ns: u64,
	bytes: u64,
	complete: bool,
	_not_send: PhantomData<Rc<()>>,
}
impl ReadTimer {
	pub(crate) fn new() -> Self {
		let active =
			PASS.with(|value| value.try_borrow().ok().is_some_and(|state| state.is_some()));
		Self {
			started: active.then(Instant::now),
			checkpoint: None,
			parse: None,
			f9_ns: 0,
			open_ns: 0,
			reserve_ns: 0,
			read_ns: 0,
			post_ns: 0,
			bytes: 0,
			complete: false,
			_not_send: PhantomData,
		}
	}
	pub(crate) fn opened(&mut self) {
		if let Some(started) = self.started {
			self.open_ns = ns(started.elapsed());
			self.checkpoint = Some(Instant::now());
		}
	}
	pub(crate) fn reading(&mut self) {
		if let Some(checkpoint) = self.checkpoint {
			self.reserve_ns = ns(checkpoint.elapsed());
			self.checkpoint = Some(Instant::now());
		}
	}
	pub(crate) fn bytes(&mut self, count: usize) {
		self.bytes = count as u64;
		if let Some(checkpoint) = self.checkpoint {
			self.read_ns = ns(checkpoint.elapsed());
			self.checkpoint = Some(Instant::now());
		}
	}
	pub(crate) fn parsing(&mut self) {
		if let Some(started) = self.started {
			self.f9_ns = ns(started.elapsed());
			self.post_ns = self
				.checkpoint
				.map_or(0, |checkpoint| ns(checkpoint.elapsed()));
			self.parse = Some(Instant::now());
		}
	}
	pub(crate) fn complete(&mut self) {
		self.complete = true;
	}
}
impl Drop for ReadTimer {
	fn drop(&mut self) {
		let Some(started) = self.started else {
			return;
		};
		PASS.with(|value| {
			let Ok(mut state) = value.try_borrow_mut() else {
				return;
			};
			let Some(state) = state.as_mut() else {
				return;
			};
			let numbers = &mut state.numbers;
			numbers.records = numbers.records.saturating_add(1);
			numbers.raw_bytes = numbers.raw_bytes.saturating_add(self.bytes);
			numbers.f9_ns = numbers.f9_ns.saturating_add(if self.parse.is_some() {
				self.f9_ns
			} else {
				ns(started.elapsed())
			});
			numbers.open_ns = numbers.open_ns.saturating_add(self.open_ns);
			numbers.reserve_ns = numbers.reserve_ns.saturating_add(self.reserve_ns);
			numbers.read_ns = numbers.read_ns.saturating_add(self.read_ns);
			numbers.post_ns = numbers.post_ns.saturating_add(self.post_ns);
			numbers.parse_ns = numbers
				.parse_ns
				.saturating_add(self.parse.map_or(0, |parse| ns(parse.elapsed())));
			numbers.read_errors = numbers
				.read_errors
				.saturating_add(u64::from(!self.complete));
			if state.progress && numbers.records.is_multiple_of(PROGRESS_RECORDS) {
				state
					.context
					.event(Stage::PassProgress, "observed", 0, *numbers);
			}
		});
	}
}

/// Worker-local metrics never emit their own pass or progress events. The
/// coordinator sums all completed work after the bounded batch has joined.
#[cfg(all(target_os = "macos", test))]
pub(crate) fn reader_position() -> Numbers {
	PASS.with(|value| {
		value.try_borrow().ok().and_then(|state| {
			state.as_ref().map(|state| Numbers {
				attempt: state.numbers.attempt,
				pass: state.numbers.pass,
				read_workers: state.numbers.read_workers,
				..Default::default()
			})
		})
	})
	.unwrap_or_default()
}

#[cfg(all(target_os = "macos", test))]
struct ReaderMetricsGuard {
	previous: Option<PassState>,
	active: bool,
	_not_send: PhantomData<Rc<()>>,
}
#[cfg(all(target_os = "macos", test))]
impl ReaderMetricsGuard {
	fn finish(mut self) -> Numbers {
		let state = PASS.with(|value| value.replace(self.previous.take()));
		self.active = false;
		state.map_or(Numbers::default(), |state| state.numbers)
	}
}
#[cfg(all(target_os = "macos", test))]
impl Drop for ReaderMetricsGuard {
	fn drop(&mut self) {
		if self.active {
			PASS.with(|value| value.replace(self.previous.take()));
		}
	}
}

#[cfg(all(target_os = "macos", test))]
pub(crate) fn capture_reader<T>(
	context: Option<Context>,
	position: Numbers,
	read: impl FnOnce() -> T,
) -> (T, Numbers) {
	let _context = enter_blocking(context);
	let state = context.map(|context| PassState {
		context,
		numbers: position,
		progress: false,
	});
	let previous = PASS.with(|value| value.replace(state));
	let scope = ReaderMetricsGuard {
		previous,
		active: true,
		_not_send: PhantomData,
	};
	let value = read();
	(value, scope.finish())
}

#[cfg(all(target_os = "macos", test))]
pub(crate) fn merge_reader_metrics(work: Numbers) {
	PASS.with(|value| {
		let Ok(mut state) = value.try_borrow_mut() else {
			return;
		};
		let Some(state) = state.as_mut() else {
			return;
		};
		let before = state.numbers.records;
		let numbers = &mut state.numbers;
		numbers.records = numbers.records.saturating_add(work.records);
		numbers.raw_bytes = numbers.raw_bytes.saturating_add(work.raw_bytes);
		numbers.f9_ns = numbers.f9_ns.saturating_add(work.f9_ns);
		numbers.open_ns = numbers.open_ns.saturating_add(work.open_ns);
		numbers.reserve_ns = numbers.reserve_ns.saturating_add(work.reserve_ns);
		numbers.read_ns = numbers.read_ns.saturating_add(work.read_ns);
		numbers.post_ns = numbers.post_ns.saturating_add(work.post_ns);
		numbers.parse_ns = numbers.parse_ns.saturating_add(work.parse_ns);
		numbers.hash_ns = numbers.hash_ns.saturating_add(work.hash_ns);
		numbers.read_errors = numbers.read_errors.saturating_add(work.read_errors);
		if state.progress && before / PROGRESS_RECORDS != numbers.records / PROGRESS_RECORDS {
			state
				.context
				.event(Stage::PassProgress, "observed", 0, *numbers);
		}
	});
}

#[cfg(any(not(target_os = "macos"), test))]
pub(crate) fn hash_started() -> Option<Instant> {
	PASS.with(|value| value.try_borrow().ok().is_some_and(|state| state.is_some()))
		.then(Instant::now)
}
#[cfg(any(not(target_os = "macos"), test))]
pub(crate) fn hash_finished(started: Option<Instant>) {
	if let Some(started) = started {
		PASS.with(|value| {
			if let Ok(mut state) = value.try_borrow_mut() {
				if let Some(state) = state.as_mut() {
					state.numbers.hash_ns =
						state.numbers.hash_ns.saturating_add(ns(started.elapsed()));
				}
			}
		});
	}
}

#[cfg(test)]
#[path = "jobs_trace_tests.rs"]
mod tests;
