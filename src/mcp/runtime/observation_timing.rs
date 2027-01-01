// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Opt-in bounded phase diagnostics. These records confer no process or output authority.

use std::fmt::Write as _;
use std::future::Future;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::Instant;

const MAX_EVENTS: usize = 8192;
const MAX_BYTES: usize = 2 * 1024 * 1024;
const QUEUED_LINES: usize = 128;
const STOP_RESERVE: usize = 512;
const SCHEMA: &str = "hepta.runtime.observation-phase-timing.v1";

static ATTEMPTED: AtomicBool = AtomicBool::new(false);
static TRACE: OnceLock<Arc<Trace>> = OnceLock::new();

/// Only reviewed call sites select a label. No request field, path or error is logged.
#[derive(Clone, Copy)]
pub enum Phase {
	ProviderPrepare,
	ProviderOriginal,
	ProviderLaunch,
	ProviderOutput,
	NativeInitial,
	NativePages,
	NativeFinal,
	WorkerReport,
	PoolRoundtrip,
	PoolAdmission,
	PoolMaster,
	PoolBeforeLease,
	PoolPeer,
	PoolSsh,
	PoolFinal,
	ProfileFiles,
	ProfileAgent,
}

impl Phase {
	fn name(self) -> &'static str {
		match self {
			Self::ProviderPrepare => "provider_prepare",
			Self::ProviderOriginal => "provider_original_lookup",
			Self::ProviderLaunch => "provider_original_launch",
			Self::ProviderOutput => "provider_bound_output",
			Self::NativeInitial => "native_initial_lookup",
			Self::NativePages => "native_complete_output_read",
			Self::NativeFinal => "native_final_lookup",
			Self::WorkerReport => "bound_worker_report_validation",
			Self::PoolRoundtrip => "pool_roundtrip",
			Self::PoolAdmission => "pool_admission_profile",
			Self::PoolMaster => "pool_master_admission",
			Self::PoolBeforeLease => "pool_prelease_profile",
			Self::PoolPeer => "pool_original_peer_check",
			Self::PoolSsh => "pool_ssh_capture_and_reap",
			Self::PoolFinal => "pool_response_profile",
			Self::ProfileFiles => "profile_full_file_reads",
			Self::ProfileAgent => "profile_agent_observation",
		}
	}
}

struct State {
	sender: Option<mpsc::SyncSender<Vec<u8>>>,
	events: usize,
	bytes: usize,
	next_call: u64,
	stopped: bool,
}

struct Trace {
	started: Instant,
	state: Mutex<State>,
	dropped: AtomicU64,
}

impl Trace {
	fn with_factory<W, F>(factory: F) -> io::Result<Arc<Self>>
	where
		W: Write + Send + 'static,
		F: FnOnce() -> io::Result<W> + Send + 'static,
	{
		let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(QUEUED_LINES);
		std::thread::Builder::new()
			.name("runtime-phase-diagnostics".into())
			.spawn(move || {
				let Ok(mut writer) = factory() else {
					return;
				};
				for raw in receiver {
					if writer.write_all(&raw).is_err() {
						break;
					}
				}
			})?;
		Ok(Arc::new(Self {
			started: Instant::now(),
			state: Mutex::new(State {
				sender: Some(sender),
				events: 0,
				bytes: 0,
				next_call: 0,
				stopped: false,
			}),
			dropped: AtomicU64::new(0),
		}))
	}

	fn submit(&self, state: &mut State, raw: Vec<u8>) -> bool {
		state.events += 1;
		state.bytes += raw.len();
		if state
			.sender
			.as_ref()
			.is_some_and(|sender| sender.try_send(raw).is_ok())
		{
			true
		} else {
			self.dropped.fetch_add(1, Ordering::Relaxed);
			false
		}
	}

	fn stop_locked(&self, state: &mut State, reason: &'static str) {
		if state.stopped {
			return;
		}
		state.stopped = true;
		let raw = format!(
			"{{\"schema\":\"{SCHEMA}\",\"sequence\":{},\"event\":\"stopped\",\"reason\":\"{reason}\",\"elapsed_ns\":\"{}\",\"dropped\":{}}}\n",
			state.events + 1,
			self.started.elapsed().as_nanos(),
			self.dropped.load(Ordering::Relaxed)
		)
		.into_bytes();
		if state.events < MAX_EVENTS && state.bytes + raw.len() <= MAX_BYTES {
			self.submit(state, raw);
		}
		// The writer drains independently. Shutdown never waits for diagnostic I/O.
		state.sender.take();
	}

	fn record(
		&self,
		phase: Phase,
		event: &'static str,
		call: u64,
		parent: u64,
		started: Option<Instant>,
	) -> Option<(u64, Instant)> {
		let Ok(mut state) = self.state.try_lock() else {
			self.dropped.fetch_add(1, Ordering::Relaxed);
			return None;
		};
		if state.stopped {
			return None;
		}
		let now = Instant::now();
		let call = if event == "start" {
			state.next_call += 1;
			state.next_call
		} else {
			call
		};
		let duration = started.map_or_else(
			|| "null".to_owned(),
			|start| format!("\"{}\"", now.duration_since(start).as_nanos()),
		);
		let mut line = String::with_capacity(320);
		let _ = writeln!(
			line,
			"{{\"schema\":\"{SCHEMA}\",\"sequence\":{},\"call\":{call},\"parent\":{parent},\"phase\":\"{}\",\"event\":\"{event}\",\"elapsed_ns\":\"{}\",\"duration_ns\":{duration},\"dropped\":{}}}",
			state.events + 1,
			phase.name(),
			now.duration_since(self.started).as_nanos(),
			self.dropped.load(Ordering::Relaxed)
		);
		if state.events >= MAX_EVENTS - 1 || state.bytes + line.len() + STOP_RESERVE > MAX_BYTES {
			let reason = if state.events >= MAX_EVENTS - 1 {
				"event_limit"
			} else {
				"byte_limit"
			};
			self.stop_locked(&mut state, reason);
			return None;
		}
		self.submit(&mut state, line.into_bytes())
			.then_some((call, now))
	}

	fn stop(&self) {
		if let Ok(mut state) = self.state.try_lock() {
			self.stop_locked(&mut state, "observer_closed");
		} else {
			self.dropped.fetch_add(1, Ordering::Relaxed);
		}
	}
}

/// Dropping an in-flight phase records abandonment, never success or timeout.
pub struct Span {
	trace: Option<Arc<Trace>>,
	phase: Phase,
	call: u64,
	parent: u64,
	started: Option<Instant>,
}

impl Span {
	fn at(trace: Option<Arc<Trace>>, phase: Phase, parent: u64) -> Self {
		let observed = trace
			.as_ref()
			.and_then(|trace| trace.record(phase, "start", 0, parent, None));
		let (call, started) = observed.map_or((0, None), |(call, started)| (call, Some(started)));
		Self {
			trace: if call == 0 { None } else { trace },
			phase,
			call,
			parent,
			started,
		}
	}

	pub fn begin(phase: Phase) -> Self {
		Self::at(TRACE.get().cloned(), phase, 0)
	}

	pub fn child(phase: Phase, parent: u64) -> Self {
		Self::at(TRACE.get().cloned(), phase, parent)
	}

	pub fn id(&self) -> u64 {
		self.call
	}

	pub fn returned(mut self) {
		if let Some(trace) = self.trace.take() {
			trace.record(self.phase, "returned", self.call, self.parent, self.started);
		}
	}
}

impl Drop for Span {
	fn drop(&mut self) {
		if let Some(trace) = self.trace.take() {
			trace.record(
				self.phase,
				"abandoned",
				self.call,
				self.parent,
				self.started,
			);
		}
	}
}

/// The exact value/error is returned unchanged. A returned phase is not a business PASS.
pub fn measure<T>(phase: Phase, action: impl FnOnce() -> T) -> T {
	let span = Span::begin(phase);
	let value = action();
	span.returned();
	value
}

pub async fn observe<T>(phase: Phase, future: impl Future<Output = T>) -> T {
	observe_child(phase, 0, future).await
}

pub async fn observe_child<T>(phase: Phase, parent: u64, future: impl Future<Output = T>) -> T {
	let span = Span::child(phase, parent);
	let value = future.await;
	span.returned();
	value
}

/// An administrator chooses a fresh output file, before serving any requests.
/// Failure disables only diagnostics. No synchronous fallback or existing-file write.
pub fn start(path: &Path) -> Option<Guard> {
	if ATTEMPTED.swap(true, Ordering::AcqRel) {
		return None;
	}
	let path = path.to_owned();
	let trace = Trace::with_factory(move || private_writer(&path)).ok()?;
	TRACE.set(trace.clone()).ok()?;
	Some(Guard(trace))
}

pub struct Guard(Arc<Trace>);
impl Drop for Guard {
	fn drop(&mut self) {
		self.0.stop();
	}
}

#[cfg(unix)]
struct PrivateWriter {
	file: std::fs::File,
	path: std::path::PathBuf,
	identity: (u64, u64, u32, u32),
	bytes: u64,
}

#[cfg(unix)]
impl Write for PrivateWriter {
	fn write(&mut self, raw: &[u8]) -> io::Result<usize> {
		use std::os::unix::fs::MetadataExt;
		let before = self.file.metadata()?;
		let current = std::fs::symlink_metadata(&self.path)?;
		for meta in [&before, &current] {
			if !meta.is_file()
				|| (meta.dev(), meta.ino(), meta.uid(), meta.mode()) != self.identity
				|| meta.nlink() != 1
				|| meta.len() != self.bytes
			{
				return Err(io::Error::other("diagnostic output changed"));
			}
		}
		let written = self.file.write(raw)?;
		self.bytes += written as u64;
		Ok(written)
	}

	fn flush(&mut self) -> io::Result<()> {
		self.file.flush()
	}
}

#[cfg(unix)]
fn private_writer(path: &Path) -> io::Result<impl Write + Send + 'static> {
	use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
	let parent = path
		.parent()
		.ok_or_else(|| io::Error::other("diagnostic parent missing"))?;
	let parent_before = std::fs::symlink_metadata(parent)?;
	if !path.is_absolute()
		|| path.components().any(|part| {
			matches!(
				part,
				std::path::Component::ParentDir | std::path::Component::CurDir
			)
		}) || !parent_before.is_dir()
		|| parent_before.mode() & 0o022 != 0
		|| parent.canonicalize()? != parent
	{
		return Err(io::Error::other(
			"diagnostic parent is not a canonical private directory",
		));
	}
	let file = std::fs::OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(path)?;
	let meta = file.metadata()?;
	let parent_after = std::fs::symlink_metadata(parent)?;
	if !meta.is_file()
		|| meta.mode() & 0o7777 != 0o600
		|| meta.nlink() != 1
		|| meta.len() != 0
		|| meta.uid() != parent_before.uid()
		|| (
			parent_before.dev(),
			parent_before.ino(),
			parent_before.uid(),
			parent_before.mode(),
		) != (
			parent_after.dev(),
			parent_after.ino(),
			parent_after.uid(),
			parent_after.mode(),
		) {
		return Err(io::Error::other("diagnostic creation identity changed"));
	}
	Ok(PrivateWriter {
		file,
		path: path.to_owned(),
		identity: (meta.dev(), meta.ino(), meta.uid(), meta.mode()),
		bytes: 0,
	})
}

#[cfg(not(unix))]
fn private_writer(_path: &Path) -> io::Result<impl Write + Send + 'static> {
	Err::<io::Sink, _>(io::Error::other("diagnostic private files require Unix"))
}

#[cfg(all(test, unix))]
#[path = "observation_timing_tests.rs"]
mod tests;
