// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Metadata-only diagnostics controls; no SSH, process job or HIA execution.

use super::*;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

struct Directory(PathBuf);
impl Directory {
	fn new() -> Self {
		let id = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
		let path =
			std::env::temp_dir().join(format!("runtime-phase-control-{}-{id}", std::process::id()));
		fs::create_dir(&path).unwrap();
		fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
		Self(path)
	}
}
impl Drop for Directory {
	fn drop(&mut self) {
		fs::remove_dir_all(&self.0).unwrap();
	}
}

#[derive(Clone)]
struct Retained {
	bytes: Arc<Mutex<Vec<u8>>>,
	closed: Arc<AtomicBool>,
}
struct Recording(Retained);
impl Write for Recording {
	fn write(&mut self, raw: &[u8]) -> io::Result<usize> {
		self.0.bytes.lock().unwrap().extend_from_slice(raw);
		Ok(raw.len())
	}
	fn flush(&mut self) -> io::Result<()> {
		Ok(())
	}
}
impl Drop for Recording {
	fn drop(&mut self) {
		self.0.closed.store(true, Ordering::Release);
	}
}
fn recorded() -> (Arc<Trace>, Retained) {
	let retained = Retained {
		bytes: Arc::new(Mutex::new(Vec::new())),
		closed: Arc::new(AtomicBool::new(false)),
	};
	let writer = Recording(retained.clone());
	(Trace::with_factory(move || Ok(writer)).unwrap(), retained)
}
fn closed(trace: &Trace, retained: &Retained) -> String {
	trace.stop();
	let deadline = Instant::now() + Duration::from_secs(3);
	while !retained.closed.load(Ordering::Acquire) {
		assert!(Instant::now() < deadline, "metadata writer did not close");
		std::thread::yield_now();
	}
	String::from_utf8(retained.bytes.lock().unwrap().clone()).unwrap()
}

#[test]
fn labels_are_a_finite_non_request_domain() {
	let phases = [
		Phase::ProviderPrepare,
		Phase::ProviderOriginal,
		Phase::ProviderLaunch,
		Phase::ProviderOutput,
		Phase::NativeInitial,
		Phase::NativePages,
		Phase::NativeFinal,
		Phase::WorkerReport,
		Phase::PoolRoundtrip,
		Phase::PoolAdmission,
		Phase::PoolMaster,
		Phase::PoolBeforeLease,
		Phase::PoolPeer,
		Phase::PoolSsh,
		Phase::PoolFinal,
		Phase::ProfileFiles,
		Phase::ProfileAgent,
	];
	let names: std::collections::BTreeSet<_> = phases.into_iter().map(Phase::name).collect();
	assert_eq!(names.len(), 17);
	assert!(names
		.iter()
		.all(|name| name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')));
}

#[test]
fn retained_start_return_and_stop_have_no_business_success_field() {
	let (trace, retained) = recorded();
	let span = Span::at(Some(trace.clone()), Phase::ProviderPrepare, 0);
	assert_eq!(span.id(), 1);
	span.returned();
	let raw = closed(&trace, &retained);
	assert_eq!(raw.lines().count(), 3);
	assert!(raw.contains("\"event\":\"start\""));
	assert!(raw.contains("\"event\":\"returned\""));
	assert!(raw.contains("\"reason\":\"observer_closed\""));
	for forbidden in [
		"status",
		"PASS",
		"succeeded",
		"request",
		"arguments",
		"environment",
	] {
		assert!(!raw.contains(forbidden));
	}
}

#[test]
fn drop_records_abandonment_not_timeout_or_success() {
	let (trace, retained) = recorded();
	drop(Span::at(Some(trace.clone()), Phase::PoolSsh, 0));
	let raw = closed(&trace, &retained);
	assert!(raw.contains("\"event\":\"abandoned\""));
	assert!(!raw.contains("returned"));
	assert!(!raw.contains("timeout"));
}

#[test]
fn panic_payload_is_preserved_without_serialization() {
	let (trace, retained) = recorded();
	let result = std::panic::catch_unwind(|| {
		let _span = Span::at(Some(trace.clone()), Phase::WorkerReport, 0);
		std::panic::panic_any(String::from("not-a-diagnostic-field"));
	});
	assert_eq!(
		*result.unwrap_err().downcast::<String>().unwrap(),
		"not-a-diagnostic-field"
	);
	let raw = closed(&trace, &retained);
	assert!(raw.contains("abandoned"));
	assert!(!raw.contains("not-a-diagnostic-field"));
}

#[test]
fn child_identity_is_explicit_and_parent_remains_separate() {
	let (trace, retained) = recorded();
	let parent = Span::at(Some(trace.clone()), Phase::PoolRoundtrip, 0);
	let child = Span::at(Some(trace.clone()), Phase::PoolAdmission, parent.id());
	assert_eq!((parent.id(), child.id()), (1, 2));
	child.returned();
	parent.returned();
	let raw = closed(&trace, &retained);
	assert_eq!(raw.matches("\"parent\":1").count(), 2);
}

#[test]
fn cancellation_drops_original_future_once() {
	struct Pending(Arc<AtomicU64>);
	impl Future for Pending {
		type Output = ();
		fn poll(self: std::pin::Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
			Poll::Pending
		}
	}
	impl Drop for Pending {
		fn drop(&mut self) {
			self.0.fetch_add(1, Ordering::Relaxed);
		}
	}
	let dropped = Arc::new(AtomicU64::new(0));
	let mut future = Box::pin(observe(Phase::PoolSsh, Pending(dropped.clone())));
	let mut cx = Context::from_waker(Waker::noop());
	assert_eq!(future.as_mut().poll(&mut cx), Poll::Pending);
	drop(future);
	assert_eq!(dropped.load(Ordering::Relaxed), 1);
}

#[test]
fn no_trace_preserves_result_and_error_identity() {
	let value = Box::new([3, 1, 4]);
	let address = value.as_ref() as *const [i32; 3];
	let actual = measure(Phase::ProviderPrepare, || value);
	assert_eq!(actual.as_ref() as *const [i32; 3], address);
	let err = Box::new("original error");
	let address = err.as_ref() as *const &str;
	let mut future = pin!(observe_child(Phase::NativeFinal, 0, async {
		Err::<(), _>(err)
	}));
	let Poll::Ready(Err(actual)) = future
		.as_mut()
		.poll(&mut Context::from_waker(Waker::noop()))
	else {
		panic!("expected original error");
	};
	assert_eq!(actual.as_ref() as *const &str, address);
}

#[test]
fn failed_writer_does_not_raise_in_original_call() {
	struct Failed;
	impl Write for Failed {
		fn write(&mut self, _: &[u8]) -> io::Result<usize> {
			Err(io::Error::other("private failure text"))
		}
		fn flush(&mut self) -> io::Result<()> {
			Ok(())
		}
	}
	let trace = Trace::with_factory(|| Ok(Failed)).unwrap();
	for _ in 0..256 {
		Span::at(Some(trace.clone()), Phase::PoolAdmission, 0).returned();
	}
	trace.stop();
}

#[test]
fn failed_output_creation_has_no_synchronous_fallback() {
	let trace =
		Trace::with_factory(|| Err::<io::Sink, _>(io::Error::other("unavailable"))).unwrap();
	Span::at(Some(trace.clone()), Phase::ProviderPrepare, 0).returned();
	trace.stop();
}

#[test]
fn contended_recorder_never_waits_for_its_lock() {
	let (trace, retained) = recorded();
	let guard = trace.state.lock().unwrap();
	assert_eq!(
		Span::at(Some(trace.clone()), Phase::ProviderPrepare, 0).id(),
		0
	);
	assert_eq!(trace.dropped.load(Ordering::Relaxed), 1);
	drop(guard);
	let raw = closed(&trace, &retained);
	assert!(raw.contains("\"dropped\":1"));
}

#[test]
fn event_limit_retains_bounded_stop_without_changing_call_result() {
	let (trace, retained) = recorded();
	{
		let mut state = trace.state.lock().unwrap();
		state.events = MAX_EVENTS - 1;
	}
	assert_eq!(Span::at(Some(trace.clone()), Phase::PoolSsh, 0).id(), 0);
	let raw = closed(&trace, &retained);
	assert!(raw.contains("event_limit"));
	assert!(trace.state.lock().unwrap().events <= MAX_EVENTS);
}

#[test]
fn byte_limit_reserves_complete_stop_record() {
	let (trace, retained) = recorded();
	trace.state.lock().unwrap().bytes = MAX_BYTES - STOP_RESERVE;
	assert_eq!(Span::at(Some(trace.clone()), Phase::PoolSsh, 0).id(), 0);
	let raw = closed(&trace, &retained);
	assert!(raw.contains("byte_limit"));
	assert!(trace.state.lock().unwrap().bytes <= MAX_BYTES);
}

#[test]
fn queued_writer_cannot_block_request_or_shutdown() {
	let (entered_tx, entered_rx) = mpsc::channel();
	let (release_tx, release_rx) = mpsc::channel();
	struct Held {
		entered: Option<mpsc::Sender<()>>,
		release: Option<mpsc::Receiver<()>>,
	}
	impl Write for Held {
		fn write(&mut self, raw: &[u8]) -> io::Result<usize> {
			if let Some(entered) = self.entered.take() {
				entered.send(()).unwrap();
			}
			if let Some(release) = self.release.take() {
				release.recv_timeout(Duration::from_secs(3)).unwrap();
			}
			Ok(raw.len())
		}
		fn flush(&mut self) -> io::Result<()> {
			Ok(())
		}
	}
	let trace = Trace::with_factory(move || {
		Ok(Held {
			entered: Some(entered_tx),
			release: Some(release_rx),
		})
	})
	.unwrap();
	Span::at(Some(trace.clone()), Phase::PoolSsh, 0).returned();
	entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
	for _ in 0..(QUEUED_LINES * 2) {
		Span::at(Some(trace.clone()), Phase::PoolSsh, 0).returned();
	}
	trace.stop();
	assert!(trace.dropped.load(Ordering::Relaxed) > 0);
	release_tx.send(()).unwrap();
}

#[test]
fn creates_only_new_single_link_private_output() {
	let directory = Directory::new();
	let path = directory.0.join("phases.jsonl");
	let mut writer = private_writer(&path).unwrap();
	writer.write_all(b"test\n").unwrap();
	let info = fs::symlink_metadata(&path).unwrap();
	assert!(info.is_file());
	assert_eq!((info.mode() & 0o7777, info.nlink()), (0o600, 1));
	assert!(private_writer(&path).is_err());
	assert_eq!(fs::read(path).unwrap(), b"test\n");
}

#[test]
fn refuses_relative_parent_alias_and_writable_parent() {
	let directory = Directory::new();
	assert!(private_writer(Path::new("relative.jsonl")).is_err());
	let alias = directory.0.join("alias");
	std::os::unix::fs::symlink(&directory.0, &alias).unwrap();
	assert!(private_writer(&alias.join("phases.jsonl")).is_err());
	fs::remove_file(alias).unwrap();
	fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o777)).unwrap();
	assert!(private_writer(&directory.0.join("phases.jsonl")).is_err());
	fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn refuses_existing_symlink_and_hardlink_without_writing_target() {
	let directory = Directory::new();
	let target = directory.0.join("target");
	fs::write(&target, b"immutable").unwrap();
	let link = directory.0.join("linked");
	std::os::unix::fs::symlink(&target, &link).unwrap();
	assert!(private_writer(&link).is_err());
	fs::remove_file(&link).unwrap();
	fs::hard_link(&target, &link).unwrap();
	assert!(private_writer(&link).is_err());
	assert_eq!(fs::read(&target).unwrap(), b"immutable");
}

#[test]
fn changed_output_name_is_not_followed_or_recreated() {
	let directory = Directory::new();
	let path = directory.0.join("phases.jsonl");
	let mut writer = private_writer(&path).unwrap();
	writer.write_all(b"first\n").unwrap();
	fs::rename(&path, directory.0.join("original")).unwrap();
	fs::write(&path, b"replacement").unwrap();
	assert!(writer.write_all(b"later\n").is_err());
	assert_eq!(fs::read(&path).unwrap(), b"replacement");
	assert_eq!(fs::read(directory.0.join("original")).unwrap(), b"first\n");
}

#[test]
fn changed_output_mode_or_link_count_is_refused() {
	for change in 0..2 {
		let directory = Directory::new();
		let path = directory.0.join("phases.jsonl");
		let mut writer = private_writer(&path).unwrap();
		if change == 0 {
			fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
		} else {
			fs::hard_link(&path, directory.0.join("link")).unwrap();
		}
		assert!(writer.write_all(b"not written\n").is_err());
		assert_eq!(fs::read(path).unwrap(), b"");
	}
}

#[test]
fn changed_output_length_is_refused() {
	let directory = Directory::new();
	let path = directory.0.join("phases.jsonl");
	let mut writer = private_writer(&path).unwrap();
	fs::write(&path, b"external").unwrap();
	assert!(writer.write_all(b"later\n").is_err());
	assert_eq!(fs::read(path).unwrap(), b"external");
}

#[test]
fn explicit_global_start_is_once_only_and_logs_no_payload() {
	let directory = Directory::new();
	let path = directory.0.join("phases.jsonl");
	let guard = start(&path).unwrap();
	assert!(start(&directory.0.join("second.jsonl")).is_none());
	let actual = measure(Phase::ProviderPrepare, || {
		Err::<(), _>("payload-must-not-be-logged")
	});
	assert_eq!(actual, Err("payload-must-not-be-logged"));
	drop(guard);
	let deadline = Instant::now() + Duration::from_secs(3);
	let raw = loop {
		let raw = fs::read_to_string(&path).unwrap_or_default();
		if raw.contains("observer_closed") {
			break raw;
		}
		assert!(Instant::now() < deadline);
		std::thread::yield_now();
	};
	assert!(!raw.contains("payload-must-not-be-logged"));
	assert!(!directory.0.join("second.jsonl").exists());
}
