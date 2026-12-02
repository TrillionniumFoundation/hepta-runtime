// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded best-effort MCP diagnostics whose stderr writer never owns a request.

use std::fmt::{self, Write as _};
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use tracing::Level;

const MAX_LINES: usize = 256;
const MAX_LINE_BYTES: usize = 8192;
const TRUNCATED: &str = " [message truncated]";

struct Message {
	text: String,
	truncated: bool,
}

impl Message {
	fn new(level: &Level) -> Self {
		let mut message = Self {
			text: String::new(),
			truncated: false,
		};
		let _ = write!(message, "[{level}] ");
		message
	}

	fn finish(mut self) -> Vec<u8> {
		if self.truncated {
			self.text.push_str(TRUNCATED);
		}
		self.text.push('\n');
		self.text.into_bytes()
	}
}

impl fmt::Write for Message {
	fn write_str(&mut self, text: &str) -> fmt::Result {
		if self.truncated {
			return Err(fmt::Error);
		}
		let remaining = MAX_LINE_BYTES - TRUNCATED.len() - 1 - self.text.len();
		if text.len() <= remaining {
			self.text.push_str(text);
			return Ok(());
		}
		let mut boundary = remaining;
		while !text.is_char_boundary(boundary) {
			boundary -= 1;
		}
		self.text.push_str(&text[..boundary]);
		self.truncated = true;
		Err(fmt::Error)
	}
}

struct Sink {
	send: mpsc::SyncSender<Vec<u8>>,
	dropped: Arc<AtomicU64>,
	_worker: Option<std::thread::JoinHandle<()>>,
}

impl Sink {
	fn new(mut writer: impl Write + Send + 'static) -> Self {
		let (send, receive) = mpsc::sync_channel::<Vec<u8>>(MAX_LINES);
		let dropped = Arc::new(AtomicU64::new(0));
		let worker_dropped = Arc::clone(&dropped);
		let worker = std::thread::Builder::new()
			.name("mcp-stderr-diagnostics".into())
			.spawn(move || {
				while let Ok(line) = receive.recv() {
					if writer.write_all(&line).is_err() {
						break;
					}
					let dropped = worker_dropped.swap(0, Ordering::Relaxed);
					if dropped != 0 {
						let notice = format!("[WARN] MCP diagnostic messages dropped={dropped}\n");
						if writer.write_all(notice.as_bytes()).is_err() {
							break;
						}
					}
				}
			})
			.ok();
		// No synchronous fallback: logging failure must not become request I/O.
		Self {
			send,
			dropped,
			_worker: worker,
		}
	}

	fn submit(&self, line: Vec<u8>) {
		if self.send.try_send(line).is_err() {
			self.dropped.fetch_add(1, Ordering::Relaxed);
		}
	}
}

struct StderrSubscriber {
	level: Level,
	sink: Sink,
}

impl tracing::Subscriber for StderrSubscriber {
	fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
		metadata.level() <= &self.level
	}

	fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
		tracing::span::Id::from_u64(1)
	}

	fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
	fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
	fn enter(&self, _span: &tracing::span::Id) {}
	fn exit(&self, _span: &tracing::span::Id) {}

	fn event(&self, event: &tracing::Event<'_>) {
		let mut message = Message::new(event.metadata().level());
		event.record(&mut MessageVisitor(&mut message));
		self.sink.submit(message.finish());
	}
}

struct MessageVisitor<'a>(&'a mut Message);

impl tracing::field::Visit for MessageVisitor<'_> {
	fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
		if field.name() == "message" {
			let _ = write!(self.0, "{value:?}");
		}
	}

	fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
		if field.name() == "message" {
			let _ = self.0.write_str(value);
		}
	}
}

pub(super) fn install(level: Level) -> Result<(), tracing::subscriber::SetGlobalDefaultError> {
	tracing::subscriber::set_global_default(StderrSubscriber {
		level,
		sink: Sink::new(std::io::stderr()),
	})
}

#[cfg(test)]
#[path = "mcp_logging_tests.rs"]
mod tests;
