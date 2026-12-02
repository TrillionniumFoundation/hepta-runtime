// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Audit diagnostic privacy and bounded writer isolation controls.
use super::*;
use std::sync::{Arc, Condvar, Mutex};

// Match main.rs::MessageVisitor, including its deliberate rejection of all
// structured fields except message. Capture the emitted line instead of
// writing stderr so this exercises the real tracing event representation.
struct MessageVisitor<'a>(&'a mut String);

impl tracing::field::Visit for MessageVisitor<'_> {
	fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
		if field.name() == "message" {
			let _ = std::fmt::write(self.0, format_args!("{:?}", value));
		}
	}

	fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
		if field.name() == "message" {
			self.0.push_str(value);
		}
	}
}

struct MessageOnlySubscriber {
	lines: Arc<Mutex<Vec<String>>>,
}

impl tracing::Subscriber for MessageOnlySubscriber {
	fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
		metadata.level() <= &tracing::Level::WARN
	}

	fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
		tracing::span::Id::from_u64(1)
	}

	fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

	fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

	fn event(&self, event: &tracing::Event<'_>) {
		let mut line = format!("[{}] ", event.metadata().level());
		event.record(&mut MessageVisitor(&mut line));
		self.lines.lock().unwrap().push(line);
	}

	fn enter(&self, _span: &tracing::span::Id) {}
	fn exit(&self, _span: &tracing::span::Id) {}
}

#[test]
fn actual_message_only_subscriber_receives_all_diagnostics_without_sensitive_context() {
	let lines = Arc::new(Mutex::new(Vec::new()));
	let subscriber = MessageOnlySubscriber {
		lines: Arc::clone(&lines),
	};
	let error = anyhow::Error::new(std::io::Error::from_raw_os_error(5))
		.context("sensitive-owner-token-path-and-payload-fixture");
	tracing::subscriber::with_default(subscriber, || {
		// This control must lose its structured value, exactly like main.rs.
		tracing::warn!(target: "hepta_request_audit_trace",
			stage = "invisible-structured-control", "control message");
		emit(Event {
			stage: "file_sync_worker",
			unix_ms: 1792580060123,
			elapsed_us: 2245123,
			cohort: 8,
			slot: Some(3),
			failed: true,
			cause: cause(&error),
			dropped: 0,
		});
		emit(Event {
			stage: "store_lock_wait",
			unix_ms: 1792580060223,
			elapsed_us: 123456,
			cohort: 0,
			slot: None,
			failed: false,
			cause: Cause {
				code: "none",
				errno: None,
			},
			dropped: 0,
		});
		emit(Event {
			stage: "trace_events_dropped",
			unix_ms: 1792580060323,
			elapsed_us: 0,
			cohort: 0,
			slot: None,
			failed: false,
			cause: Cause {
				code: "none",
				errno: None,
			},
			dropped: 7,
		});
	});
	let lines = lines.lock().unwrap();
	assert_eq!(lines.len(), 4);
	assert_eq!(lines[0], "[WARN] control message");
	for expected in [
		"stage=file_sync_worker",
		"unix_ms=1792580060123",
		"elapsed_us=2245123",
		"cohort=8",
		"slot=Some(3)",
		"failed=true",
		"cause=io_",
		"errno=Some(5)",
		"dropped_events=0",
	] {
		assert!(
			lines[1].contains(expected),
			"missing {expected}: {}",
			lines[1]
		);
	}
	for expected in [
		"stage=store_lock_wait",
		"unix_ms=1792580060223",
		"elapsed_us=123456",
		"cohort=0",
		"slot=None",
		"failed=false",
		"cause=none",
		"errno=None",
	] {
		assert!(
			lines[2].contains(expected),
			"missing {expected}: {}",
			lines[2]
		);
	}
	assert!(lines[3].contains("stage=trace_events_dropped"));
	assert!(lines[3].contains("dropped_events=7"));
	assert!(lines
		.iter()
		.all(|line| !line.contains("sensitive") && !line.contains("invisible-structured-control")));
}

#[test]
fn diagnostic_cause_retains_io_errno_through_context_without_emitting_context() {
	let error = anyhow::Error::new(std::io::Error::from_raw_os_error(5))
		.context("sensitive-owner-token-path-and-payload-fixture");
	let detail = cause(&error);
	assert_eq!(detail.errno, Some(5));
	assert!(detail.code.starts_with("io_"));
	assert!(!format!("{detail:?}").contains("sensitive"));
}

#[test]
fn unrecognized_internal_text_is_never_in_the_diagnostic_vocabulary() {
	let error = anyhow::anyhow!("sensitive-owner-token-path-and-payload-fixture");
	assert_eq!(
		cause(&error),
		Cause {
			code: "internal_other",
			errno: None
		}
	);
}

type WriterGate = Arc<(Mutex<bool>, Condvar)>;

struct ReleaseWriter(WriterGate);

impl Drop for ReleaseWriter {
	fn drop(&mut self) {
		*self.0 .0.lock().unwrap() = true;
		self.0 .1.notify_all();
	}
}

struct BlockedSubscriber {
	gate: WriterGate,
	entered: mpsc::SyncSender<std::thread::ThreadId>,
	first: std::sync::atomic::AtomicBool,
	timed_out: Arc<std::sync::atomic::AtomicBool>,
	lines: Arc<Mutex<Vec<String>>>,
	observed: mpsc::Sender<String>,
}

impl tracing::Subscriber for BlockedSubscriber {
	fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
		true
	}

	fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
		tracing::span::Id::from_u64(1)
	}

	fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
	fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
	fn enter(&self, _span: &tracing::span::Id) {}
	fn exit(&self, _span: &tracing::span::Id) {}

	fn event(&self, event: &tracing::Event<'_>) {
		if !self.first.swap(true, Ordering::SeqCst) {
			self.entered.send(std::thread::current().id()).unwrap();
		}
		// Model the real subscriber's blocked stderr writer, including every
		// concurrent emitter. The fallback prevents a failed control hanging CI.
		let (released, timed) = self
			.gate
			.1
			.wait_timeout_while(
				self.gate.0.lock().unwrap(),
				Duration::from_secs(10),
				|released| !*released,
			)
			.unwrap();
		if timed.timed_out() && !*released {
			self.timed_out.store(true, Ordering::SeqCst);
		}
		drop(released);
		let mut line = String::new();
		event.record(&mut MessageVisitor(&mut line));
		self.lines.lock().unwrap().push(line.clone());
		let _ = self.observed.send(line);
	}
}

struct Fixture {
	entered: mpsc::Receiver<std::thread::ThreadId>,
	observed: mpsc::Receiver<String>,
	timed_out: Arc<std::sync::atomic::AtomicBool>,
	lines: Arc<Mutex<Vec<String>>>,
	release: ReleaseWriter,
}

fn blocked_subscriber() -> Fixture {
	let gate = Arc::new((Mutex::new(false), Condvar::new()));
	let (entered, entering) = mpsc::sync_channel(1);
	let (observed, observations) = mpsc::channel();
	let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
	let lines = Arc::new(Mutex::new(Vec::new()));
	tracing::subscriber::set_global_default(BlockedSubscriber {
		gate: gate.clone(),
		entered,
		first: std::sync::atomic::AtomicBool::new(false),
		timed_out: timed_out.clone(),
		lines: lines.clone(),
		observed,
	})
	.unwrap();
	Fixture {
		entered: entering,
		observed: observations,
		timed_out,
		lines,
		release: ReleaseWriter(gate),
	}
}

fn writer_event(stage: &'static str) -> Event {
	Event {
		stage,
		unix_ms: 123,
		elapsed_us: 0,
		cohort: 1,
		slot: None,
		failed: false,
		cause: Cause {
			code: "none",
			errno: None,
		},
		dropped: 0,
	}
}

#[test]
fn blocked_subscriber_keeps_queue_bounded_and_current_thread_executor_live() {
	let fixture = blocked_subscriber();
	let mut buffer = Buffer::new();
	assert!(buffer._worker.is_some());
	buffer.enqueue(writer_event("blocked_writer"));
	buffer.request_flush();
	let writer = fixture
		.entered
		.recv_timeout(Duration::from_secs(5))
		.unwrap();
	assert_ne!(writer, std::thread::current().id());
	let started = Instant::now();
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap()
		.block_on(async {
			for _ in 0..MAX_EVENTS + 17 {
				buffer.enqueue(writer_event("queued_while_blocked"));
				buffer.request_flush();
			}
			tokio::time::timeout(Duration::from_secs(2), async {
				tokio::task::yield_now().await;
				tokio::time::sleep(Duration::from_millis(1)).await;
			})
			.await
			.unwrap();
		});
	assert!(started.elapsed() < Duration::from_secs(2));
	assert_eq!(buffer.dropped.load(Ordering::Relaxed), 17);
	assert!(fixture.lines.lock().unwrap().is_empty());
	drop(fixture.release);
	let worker = buffer._worker.take().unwrap();
	drop(buffer);
	worker.join().unwrap();
	let lines = fixture.lines.lock().unwrap();
	assert_eq!(lines.len(), MAX_EVENTS + 2);
	assert_eq!(
		lines
			.iter()
			.filter(|line| line.contains("stage=blocked_writer "))
			.count(),
		1
	);
	assert_eq!(
		lines
			.iter()
			.filter(|line| line.contains("stage=queued_while_blocked "))
			.count(),
		MAX_EVENTS
	);
	assert_eq!(
		lines
			.iter()
			.filter(|line| line.contains("stage=trace_events_dropped ")
				&& line.contains("dropped_events=17"))
			.count(),
		1
	);
	assert!(!fixture.timed_out.load(Ordering::SeqCst));
}

#[cfg(unix)]
#[test]
fn actual_audit_refusal_returns_while_diagnostic_subscriber_is_blocked() {
	use std::os::unix::fs::PermissionsExt;
	std::env::set_var("HEPTA_REQUEST_AUDIT_TRACE", "1");
	let fixture = blocked_subscriber();
	let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
	std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let config = serde_json::from_value(serde_json::json!({
		"state_dir":root.path(),
		"hosts":{"fixture":{"ssh_target":"never-connect.invalid",
			"remote_state_dir":"/private/audit-trace-fixture", "platform":"linux",
			"execution_mode":"operator"}}
	}))
	.unwrap();
	crate::mcp::runtime::config::init_runtime(config).unwrap();
	let refused = root.path().join("request-audit");
	std::fs::write(&refused, b"owned audit directory refusal").unwrap();
	buffer().enqueue(writer_event("blocked_writer"));
	buffer().request_flush();
	let writer = fixture
		.entered
		.recv_timeout(Duration::from_secs(5))
		.unwrap();
	assert_ne!(writer, std::thread::current().id());
	let started = Instant::now();
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap()
		.block_on(async {
			let result = tokio::time::timeout(
				Duration::from_secs(2),
				super::super::begin_with_read(&"a".repeat(64), "effective_config", None),
			)
			.await
			.unwrap();
			let error = result.err().unwrap().to_string();
			assert!(error.contains("request was not dispatched"));
			assert!(!error.contains(&root.path().display().to_string()));
			tokio::time::timeout(Duration::from_secs(2), tokio::task::yield_now())
				.await
				.unwrap();
		});
	assert!(started.elapsed() < Duration::from_secs(2));
	assert_eq!(
		std::fs::read(&refused).unwrap(),
		b"owned audit directory refusal"
	);
	assert!(!root.path().join("request-archive-v11").exists());
	assert!(fixture.lines.lock().unwrap().is_empty());
	drop(fixture.release);
	let deadline = Instant::now() + Duration::from_secs(5);
	loop {
		let remaining = deadline.checked_duration_since(Instant::now()).unwrap();
		let line = fixture.observed.recv_timeout(remaining).unwrap();
		assert!(!line.contains(&root.path().display().to_string()));
		if line.contains("stage=begin_with_read_inner_failure ") {
			break;
		}
	}
	assert!(!fixture.timed_out.load(Ordering::SeqCst));
}
