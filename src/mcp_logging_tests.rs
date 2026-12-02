// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual tracing, bounded UTF-8 formatting and backpressured writer controls.

use super::*;
use std::fmt::Write as _;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

type Gate = Arc<(Mutex<bool>, Condvar)>;

struct Release(Gate);

impl Drop for Release {
	fn drop(&mut self) {
		*self.0 .0.lock().unwrap() = true;
		self.0 .1.notify_all();
	}
}

struct Capture {
	bytes: Arc<Mutex<Vec<u8>>>,
	gate: Option<Gate>,
	entered: Option<mpsc::SyncSender<std::thread::ThreadId>>,
	timed_out: Arc<std::sync::atomic::AtomicBool>,
}

impl Write for Capture {
	fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
		if let Some(entered) = self.entered.take() {
			entered.send(std::thread::current().id()).unwrap();
		}
		if let Some(gate) = &self.gate {
			let (released, timed) = gate
				.1
				.wait_timeout_while(
					gate.0.lock().unwrap(),
					Duration::from_secs(10),
					|released| !*released,
				)
				.unwrap();
			if timed.timed_out() && !*released {
				self.timed_out.store(true, Ordering::SeqCst);
			}
		}
		self.bytes.lock().unwrap().extend_from_slice(bytes);
		Ok(bytes.len())
	}

	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}

#[test]
fn actual_tracing_keeps_message_only_wire_and_level_filter() {
	let bytes = Arc::new(Mutex::new(Vec::new()));
	let mut sink = Sink::new(Capture {
		bytes: bytes.clone(),
		gate: None,
		entered: None,
		timed_out: Arc::new(std::sync::atomic::AtomicBool::new(false)),
	});
	let worker = sink._worker.take().unwrap();
	let dispatch = tracing::Dispatch::new(StderrSubscriber {
		level: Level::WARN,
		sink,
	});
	tracing::dispatcher::with_default(&dispatch, || {
		tracing::debug!("filtered message");
		tracing::warn!(
			unrelated = "omitted structured field",
			"original message {}",
			7
		);
	});
	drop(dispatch);
	worker.join().unwrap();
	assert_eq!(&*bytes.lock().unwrap(), b"[WARN] original message 7\n");
}

#[test]
fn blocked_stderr_cannot_hold_tracing_caller_or_current_thread_timer() {
	let bytes = Arc::new(Mutex::new(Vec::new()));
	let gate = Arc::new((Mutex::new(false), Condvar::new()));
	let release = Release(gate.clone());
	let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
	let (entered, entering) = mpsc::sync_channel(1);
	let mut sink = Sink::new(Capture {
		bytes: bytes.clone(),
		gate: Some(gate),
		entered: Some(entered),
		timed_out: timed_out.clone(),
	});
	let dropped = sink.dropped.clone();
	let worker = sink._worker.take().unwrap();
	let dispatch = tracing::Dispatch::new(StderrSubscriber {
		level: Level::WARN,
		sink,
	});
	tracing::dispatcher::with_default(&dispatch, || tracing::warn!("blocked writer"));
	let writer = entering.recv_timeout(Duration::from_secs(5)).unwrap();
	assert_ne!(writer, std::thread::current().id());
	let started = Instant::now();
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap()
		.block_on(async {
			tracing::dispatcher::with_default(&dispatch, || {
				for _ in 0..MAX_LINES + 19 {
					tracing::warn!("bounded queued message");
				}
			});
			tokio::time::timeout(Duration::from_secs(2), async {
				tokio::task::yield_now().await;
				tokio::time::sleep(Duration::from_millis(1)).await;
			})
			.await
			.unwrap();
		});
	assert!(started.elapsed() < Duration::from_secs(2));
	assert!(bytes.lock().unwrap().is_empty());
	assert_eq!(dropped.load(Ordering::Relaxed), 19);
	drop(release);
	drop(dispatch);
	worker.join().unwrap();
	let raw = bytes.lock().unwrap();
	let text = std::str::from_utf8(&raw).unwrap();
	assert_eq!(text.lines().count(), MAX_LINES + 2);
	assert_eq!(
		text.matches("[WARN] bounded queued message\n").count(),
		MAX_LINES
	);
	assert!(text.contains("[WARN] MCP diagnostic messages dropped=19\n"));
	assert!(!timed_out.load(Ordering::SeqCst));
}

#[test]
fn oversized_diagnostic_is_bounded_utf8_with_explicit_truncation() {
	let mut message = Message::new(&Level::ERROR);
	let original = "中文🦊".repeat(MAX_LINE_BYTES);
	assert!(message.write_str(&original).is_err());
	assert!(message
		.write_str("must not be appended after overflow")
		.is_err());
	let raw = message.finish();
	assert!(raw.len() <= MAX_LINE_BYTES);
	let text = std::str::from_utf8(&raw).unwrap();
	assert!(text.starts_with("[ERROR] 中文🦊"));
	assert!(text.ends_with(&format!("{TRUNCATED}\n")));
	assert!(!text.contains("must not be appended"));
}

struct BrokenPipe;

impl Write for BrokenPipe {
	fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
		Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
	}
	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}

#[test]
fn failed_writer_disconnects_without_synchronous_request_fallback() {
	let mut sink = Sink::new(BrokenPipe);
	let worker = sink._worker.take().unwrap();
	sink.submit(Message::new(&Level::WARN).finish());
	worker.join().unwrap();
	let started = Instant::now();
	for _ in 0..100 {
		sink.submit(Message::new(&Level::WARN).finish());
	}
	assert!(started.elapsed() < Duration::from_secs(2));
	assert_eq!(sink.dropped.load(Ordering::Relaxed), 100);
}
