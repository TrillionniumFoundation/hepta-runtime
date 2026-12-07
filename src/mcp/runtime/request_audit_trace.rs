// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Opt-in, bounded-vocabulary audit diagnostics. No request or path is formatted.
use anyhow::Result;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SLOW: Duration = Duration::from_millis(100);
const MAX_EVENTS: usize = 256;

fn enabled() -> bool {
	static ENABLED: OnceLock<bool> = OnceLock::new();
	*ENABLED.get_or_init(|| {
		std::env::var_os("HEPTA_REQUEST_AUDIT_TRACE").is_some_and(|value| value == "1")
	})
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cause {
	code: &'static str,
	errno: Option<i32>,
}

fn cause(error: &anyhow::Error) -> Cause {
	for source in error.chain() {
		if let Some(error) = source.downcast_ref::<std::io::Error>() {
			let code = match error.kind() {
				std::io::ErrorKind::NotFound => "io_not_found",
				std::io::ErrorKind::PermissionDenied => "io_permission_denied",
				std::io::ErrorKind::AlreadyExists => "io_already_exists",
				std::io::ErrorKind::Interrupted => "io_interrupted",
				std::io::ErrorKind::WouldBlock => "io_would_block",
				std::io::ErrorKind::WriteZero => "io_write_zero",
				std::io::ErrorKind::UnexpectedEof => "io_unexpected_eof",
				_ => "io_other",
			};
			return Cause {
				code,
				errno: error.raw_os_error(),
			};
		}
	}
	if error
		.chain()
		.any(|source| source.downcast_ref::<serde_json::Error>().is_some())
	{
		return Cause {
			code: "record_json",
			errno: None,
		};
	}
	// Compare against a closed vocabulary; never emit the original error text.
	// Typed message access also avoids invoking an arbitrary Error::fmt in a
	// critical section. Unknown error implementations stay unclassified.
	let message: Option<&str> = error
		.downcast_ref::<&'static str>()
		.copied()
		.or_else(|| error.downcast_ref::<String>().map(String::as_str));
	let code = match message.unwrap_or("") {
		"audit queue closed or full; no automatic replay" => "queue_closed_or_full",
		"audit queue unavailable" => "queue_lock",
		"audit coordinator closed; never replay" => "coordinator_closed",
		"audit acknowledgement unavailable; never replay" => "reply_disconnected",
		"audit cohort durability unavailable; never replay" => "cohort_refused",
		"audit file barrier worker unavailable; never replay" => "sync_worker_unavailable",
		"audit file barrier pool unavailable" => "sync_pool_unavailable",
		"audit file barrier cohort exceeded" => "sync_cohort_bound",
		"request audit state lock unavailable" => "store_lock",
		"request audit active registry unavailable" => "active_registry",
		"request read pin state unavailable" => "read_pin_registry",
		"request hot cache unavailable" => "hot_cache_lock",
		"request hot cache binding changed" => "hot_binding_changed",
		"request hot namespace changed during validation" => "hot_namespace_unstable",
		"private request audit directory refused" => "private_directory",
		"private request audit inode refused" => "private_inode",
		"request audit receipt binding changed" => "receipt_binding_changed",
		"request archive identity changed" => "archive_identity_changed",
		"request archive terminal outcome changed" => "archive_outcome_changed",
		"audit cohort directory identity changed" => "cohort_directory_changed",
		"audit cohort root binding changed" => "cohort_root_changed",
		"audit cohort archive binding changed" => "cohort_archive_changed",
		"request identity entropy unavailable" => "identity_entropy",
		"invalid bounded audit admission" | "invalid audit cohort admission" => "invalid_admission",
		"request unavailable to this scope" => "read_scope",
		_ => "internal_other",
	};
	Cause { code, errno: None }
}

#[derive(Clone, Copy)]
struct Event {
	stage: &'static str,
	unix_ms: u64,
	elapsed_us: u64,
	cohort: usize,
	slot: Option<usize>,
	failed: bool,
	cause: Cause,
	dropped: u64,
}

struct Buffer {
	send: mpsc::SyncSender<Event>,
	wake: mpsc::SyncSender<()>,
	dropped: Arc<AtomicU64>,
	_worker: Option<std::thread::JoinHandle<()>>,
}

impl Buffer {
	fn new() -> Self {
		let (send, receive) = mpsc::sync_channel(MAX_EVENTS);
		let (wake, wakeup) = mpsc::sync_channel(1);
		let dropped = Arc::new(AtomicU64::new(0));
		let worker_dropped = Arc::clone(&dropped);
		// A subscriber can block on stderr indefinitely. Only this fixed writer
		// owns that wait; request and durability workers only try_send.
		let worker = std::thread::Builder::new()
			.name("request-audit-diagnostics".into())
			.spawn(move || {
				while wakeup.recv().is_ok() {
					for event in receive.try_iter().take(MAX_EVENTS) {
						emit(event);
					}
					let dropped = worker_dropped.swap(0, Ordering::Relaxed);
					if dropped != 0 {
						emit(Event {
							stage: "trace_events_dropped",
							unix_ms: unix_ms(),
							elapsed_us: 0,
							cohort: 0,
							slot: None,
							failed: false,
							cause: Cause {
								code: "none",
								errno: None,
							},
							dropped,
						});
					}
				}
			})
			.ok();
		// If the writer cannot start, both receivers are dropped. Diagnostics
		// remain best effort; a logging failure never changes an operation.
		Self {
			send,
			wake,
			dropped,
			_worker: worker,
		}
	}

	fn enqueue(&self, event: Event) {
		if self.send.try_send(event).is_err() {
			self.dropped.fetch_add(1, Ordering::Relaxed);
		}
	}

	fn request_flush(&self) {
		// One pending wakeup is enough. This is neither an acknowledgement of
		// log delivery nor a durability barrier, and never waits for the writer.
		let _ = self.wake.try_send(());
	}
}

fn buffer() -> &'static Buffer {
	static BUFFER: OnceLock<Buffer> = OnceLock::new();
	BUFFER.get_or_init(Buffer::new)
}

fn unix_ms() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.unwrap_or_default()
		.as_millis()
		.min(u64::MAX as u128) as u64
}

fn emit(event: Event) {
	// An optional subscriber must not change the operation's return value.
	let _ = std::panic::catch_unwind(|| {
		// main.rs intentionally emits only the message field. Keep every safe
		// diagnostic value in that field so the real stderr subscriber sees it.
		tracing::warn!(target: "hepta_request_audit_trace",
			"opt-in request audit diagnostic stage={} unix_ms={} elapsed_us={} cohort={} slot={:?} failed={} cause={} errno={:?} dropped_events={}",
			event.stage,
			event.unix_ms,
			event.elapsed_us,
			event.cohort,
			event.slot,
			event.failed,
			event.cause.code,
			event.cause.errno,
			event.dropped);
	});
}

/// Ask the fixed diagnostic writer to drain at API boundaries. No caller
/// touches a subscriber or waits for stderr. Queued diagnostics are bounded and
/// best effort; this function does not acknowledge log delivery or durability.
pub(in crate::mcp::runtime) fn flush() {
	if enabled() {
		buffer().request_flush();
	}
}

pub(in crate::mcp::runtime) struct Span {
	stage: &'static str,
	cohort: usize,
	slot: Option<usize>,
	started: Option<Instant>,
}

impl Span {
	pub(in crate::mcp::runtime) fn new(
		stage: &'static str,
		cohort: usize,
		slot: Option<usize>,
	) -> Self {
		let started = if enabled() {
			let _ = buffer();
			Some(Instant::now())
		} else {
			None
		};
		Self {
			stage,
			cohort,
			slot,
			started,
		}
	}

	pub(in crate::mcp::runtime) fn finish<T>(self, result: Result<T>) -> Result<T> {
		self.record(result.as_ref().err());
		result
	}

	pub(in crate::mcp::runtime) fn record(&self, error: Option<&anyhow::Error>) {
		let Some(started) = self.started else {
			return;
		};
		let elapsed = started.elapsed();
		if error.is_none() && elapsed < SLOW {
			return;
		}
		let cause = error.map(cause).unwrap_or(Cause {
			code: "none",
			errno: None,
		});
		let event = Event {
			stage: self.stage,
			unix_ms: unix_ms(),
			elapsed_us: elapsed.as_micros().min(u64::MAX as u128) as u64,
			cohort: self.cohort,
			slot: self.slot,
			failed: error.is_some(),
			cause,
			dropped: 0,
		};
		buffer().enqueue(event);
	}
}

pub(in crate::mcp::runtime) fn measure<T>(
	stage: &'static str,
	cohort: usize,
	slot: Option<usize>,
	operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
	let span = Span::new(stage, cohort, slot);
	span.finish(operation())
}

#[cfg(test)]
#[path = "request_audit_trace_tests.rs"]
mod tests;
