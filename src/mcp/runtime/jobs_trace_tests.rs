// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Diagnostic privacy and context propagation are independent of business results.
use super::*;

fn context(id: u64) -> Context {
	Context {
		id,
		key_hash: [7; 32],
	}
}

#[test]
fn formatter_has_only_closed_metadata_and_full_correlation_hash() {
	let event = Event {
		context: context(17),
		stage: Stage::Pass,
		state: "ok",
		mono_ns: 31,
		unix_ms: 41,
		elapsed_ns: 51,
		numbers: Numbers {
			attempt: 2,
			pass: 1,
			records: 54000,
			raw_bytes: 190000000,
			..Default::default()
		},
	};
	let line = line(event, 3);
	for field in [
		"call=17",
		"stage=Pass",
		"mono_ns=31",
		"attempt=2",
		"pass=1",
		"records=54000",
		"raw_bytes=190000000",
		"dropped_events=3",
	] {
		assert!(line.contains(field));
	}
	assert!(line.contains(&"07".repeat(32)));
	for forbidden in [
		"args=", "stdin=", "token=", "path=", "host=", "key=", "body=",
	] {
		assert!(!line.contains(forbidden));
	}
}

#[test]
fn broken_pipe_log_writer_returns_error_without_panicking_or_formatting_error_text() {
	struct Broken;
	impl std::io::Write for Broken {
		fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
			Err(std::io::Error::new(
				std::io::ErrorKind::BrokenPipe,
				"private-error-fixture",
			))
		}
		fn flush(&mut self) -> std::io::Result<()> {
			Ok(())
		}
	}
	let event = Event {
		context: context(17),
		stage: Stage::Pass,
		state: "ok",
		mono_ns: 31,
		unix_ms: 41,
		elapsed_ns: 51,
		numbers: Numbers::default(),
	};
	let result = std::panic::catch_unwind(|| write_event(&mut Broken, event, 2));
	assert!(result.is_ok());
	assert_eq!(
		result.unwrap().unwrap_err().kind(),
		std::io::ErrorKind::BrokenPipe
	);
	let mut captured = Vec::new();
	write_event(&mut captured, event, 2).unwrap();
	let output = String::from_utf8(captured).unwrap();
	assert!(output.contains("dropped_events=2"));
	assert!(!output.contains("private-error-fixture"));
}

#[test]
fn hash_binds_exact_host_key_without_retaining_private_input() {
	let first = Context::new("pocket4", Some("secret-key-fixture")).unwrap();
	let repeated = Context::new("pocket4", Some("secret-key-fixture")).unwrap();
	let other_host = Context::new("desktop", Some("secret-key-fixture")).unwrap();
	let other_key = Context::new("pocket4", Some("other-secret-key")).unwrap();
	assert_eq!(first.key_hash, repeated.key_hash);
	assert_ne!(first.id, repeated.id);
	assert_ne!(first.key_hash, other_host.key_hash);
	assert_ne!(first.key_hash, other_key.key_hash);
	assert!(!format!("{first:?}").contains("secret-key-fixture"));
	assert!(Context::new("pocket4", None).is_none());
	assert!(Context::new("pocket4", Some("")).is_none());
	assert!(Context::new("pocket4", Some(&"x".repeat(257))).is_none());
}

#[tokio::test]
async fn async_context_survives_polls_and_is_explicitly_transferred_to_blocking_worker() {
	assert!(current().is_none());
	let value = scope(Some(context(71)), async {
		tokio::task::yield_now().await;
		assert_eq!(current().unwrap().id, 71);
		super::super::run_start_io((), || {
			assert_eq!(current().unwrap().id, 71);
			Ok(23)
		})
		.await
		.unwrap()
	})
	.await;
	assert_eq!(value, 23);
	assert!(current().is_none());
}

#[test]
fn blocking_context_restores_after_errors_and_unwind() {
	assert!(current().is_none());
	{
		let _outer = enter_blocking(Some(context(8)));
		let result = std::panic::catch_unwind(|| {
			let _inner = enter_blocking(Some(context(9)));
			assert_eq!(current().unwrap().id, 9);
			panic!("fixture");
		});
		assert!(result.is_err());
		assert_eq!(current().unwrap().id, 8);
	}
	assert!(current().is_none());
}

#[test]
fn pass_counters_and_positions_restore_after_both_completion_and_error() {
	let _context = enter_blocking(Some(context(5)));
	let _attempt = PositionGuard::attempt(3);
	let _position = PositionGuard::pass(2);
	{
		let mut pass = PassGuard::new();
		{
			let mut read = ReadTimer::new();
			read.bytes(701);
			read.parsing();
			read.complete();
		}
		{
			let mut read = ReadTimer::new();
			read.bytes(17);
		}
		hash_finished(hash_started());
		PASS.with(|value| {
			let state = value.borrow();
			let numbers = state.as_ref().unwrap().numbers;
			assert_eq!(numbers.attempt, 3);
			assert_eq!(numbers.pass, 2);
			assert_eq!(numbers.records, 2);
			assert_eq!(numbers.raw_bytes, 718);
			assert_eq!(numbers.read_errors, 1);
		});
		pass.complete();
	}
	assert!(PASS.with(|value| value.borrow().is_none()));
	let result = std::panic::catch_unwind(|| {
		let _pass = PassGuard::new();
		panic!("fixture incomplete pass");
	});
	assert!(result.is_err());
	assert!(PASS.with(|value| value.borrow().is_none()));
}

#[test]
fn saturated_diagnostic_channel_does_not_block_or_change_original_result() {
	let (send, receive) = mpsc::sync_channel(1);
	let event = Event {
		context: context(2),
		stage: Stage::WriterRegistered,
		state: "registered",
		mono_ns: 1,
		unix_ms: 2,
		elapsed_ns: 0,
		numbers: Numbers::default(),
	};
	assert!(send.try_send(event).is_ok());
	assert!(matches!(
		send.try_send(event),
		Err(mpsc::TrySendError::Full(_))
	));
	drop(receive);
	assert!(matches!(
		send.try_send(event),
		Err(mpsc::TrySendError::Disconnected(_))
	));
}

#[test]
fn full_original_schema_and_f9_reader_errors_still_refuse_under_trace() {
	use super::super::*;
	let root = tempfile::tempdir().unwrap();
	let path = root.path().join("original.json");
	std::fs::write(&path, b"{}").unwrap();
	let _context = enter_blocking(Some(context(6)));
	let _position = PositionGuard::pass(1);
	let _pass = PassGuard::new();
	let result = read_record_at(&path, "original");
	assert!(result.is_err());
	PASS.with(|state| assert_eq!(state.borrow().as_ref().unwrap().numbers.read_errors, 1));
}

#[test]
fn complete_original_pass_has_identical_selection_fingerprint_and_refusal_with_trace() {
	use super::super::*;
	let root = tempfile::tempdir().unwrap();
	for index in 0..3 {
		let row: JobRecord = serde_json::from_value(serde_json::json!({
			"id":format!("original-{index}"), "host":"pocket4", "ssh_target":"never-connect.invalid",
			"unit":"original-unit", "remote_job_dir":"/never-launch", "executable":"/usr/bin/true",
			"args":["private-argv-fixture\n\"escaped\""], "cwd":null, "env_keys":[],
			"created_unix_ms":1,"idempotency_key":format!("original-key-{index}"),
			"request_fingerprint":1,"request_digest":"a".repeat(64),"launch_state":"launched"
		}))
		.unwrap();
		save_record_at(&root.path().join(format!("{}.json", row.id)), &row).unwrap();
	}
	let original = scan_registry_records(root.path(), "pocket4", "original-key-1", true).unwrap();
	{
		let _context = enter_blocking(Some(context(97)));
		let _attempt = PositionGuard::attempt(1);
		let _position = PositionGuard::pass(1);
		let observed =
			scan_registry_records(root.path(), "pocket4", "original-key-1", true).unwrap();
		assert_eq!(original, observed);
		assert!(PASS.with(|state| state.borrow().is_none()));
	}
	std::fs::write(
		root.path().join("unrelated-invalid.json"),
		b"{\"args\":[17]}",
	)
	.unwrap();
	let original =
		scan_registry_records(root.path(), "pocket4", "original-key-1", true).unwrap_err();
	let _context = enter_blocking(Some(context(98)));
	let observed =
		scan_registry_records(root.path(), "pocket4", "original-key-1", true).unwrap_err();
	assert_eq!(original.to_string(), observed.to_string());
	assert!(PASS.with(|state| state.borrow().is_none()));
}

#[cfg(target_os = "macos")]
#[test]
fn parallel_read_metrics_count_actual_receipts_and_errors_once() {
	use super::super::*;
	let root = tempfile::tempdir().unwrap();
	let row: JobRecord = serde_json::from_value(serde_json::json!({
		"id":"good", "host":"pocket4", "ssh_target":"never-connect.invalid",
		"unit":"fixture", "remote_job_dir":"/never-launch", "executable":"/usr/bin/true",
		"args":["fixture\n\"escaped\""], "cwd":null, "env_keys":[], "created_unix_ms":1,
		"idempotency_key":"fixture", "request_fingerprint":1, "launch_state":"launched"
	}))
	.unwrap();
	let good = root.path().join("good.json");
	let bad = root.path().join("bad.json");
	save_record_at(&good, &row).unwrap();
	std::fs::write(&bad, b"{").unwrap();
	let bytes = good.metadata().unwrap().len() + bad.metadata().unwrap().len();
	let ctx = context(100);
	let _context = enter_blocking(Some(ctx));
	let _attempt = PositionGuard::attempt(3);
	let _position = PositionGuard::pass(2);
	let _pass = PassGuard::with_readers(4);
	let position = reader_position();
	std::thread::scope(|scope| {
		let reads = [(good, "good", true), (bad, "bad", false)].map(|(path, id, expected)| {
			scope.spawn(move || {
				let (ok, metrics) = capture_reader(Some(ctx), position, || {
					assert_eq!(current().unwrap().id, ctx.id);
					read_borrowed_record_at_into(&path, id, &mut Vec::new()).is_ok()
				});
				assert_eq!(ok, expected);
				assert!(current().is_none());
				assert!(PASS.with(|state| state.borrow().is_none()));
				metrics
			})
		});
		for read in reads {
			merge_reader_metrics(read.join().unwrap());
		}
	});
	let numbers = PASS.with(|state| state.borrow().unwrap().numbers);
	assert_eq!(
		(numbers.attempt, numbers.pass, numbers.read_workers),
		(3, 2, 4)
	);
	assert_eq!(
		(numbers.records, numbers.raw_bytes, numbers.read_errors),
		(2, bytes, 1)
	);
	let rendered = line(
		Event {
			context: ctx,
			stage: Stage::Pass,
			state: "incomplete",
			mono_ns: 1,
			unix_ms: 1,
			elapsed_ns: 1,
			numbers,
		},
		0,
	);
	assert!(rendered.contains("read_workers=4 substage_ns_are_work_sums=true"));
}
