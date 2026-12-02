// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Persistent terminal audit contention cannot occupy the async executor or bypass durability.
use super::super::pty::{retain_pty_after_audit, PtyRefParams};
use super::*;
use std::sync::Condvar;

struct AppendObservation {
	path: PathBuf,
	action: String,
	sender: tokio::sync::oneshot::Sender<(std::thread::ThreadId, Vec<u8>)>,
}

static APPEND_OBSERVER: Mutex<Option<AppendObservation>> = Mutex::new(None);

pub(super) fn observe_append(prepared: &PreparedAudit) {
	let mut observer = APPEND_OBSERVER.lock().unwrap();
	if observer.as_ref().is_some_and(|observer| {
		observer.path == prepared.path
			&& serde_json::from_slice::<Value>(&prepared.line).unwrap()["action"] == observer.action
	}) {
		let observer = observer.take().unwrap();
		let _ = observer
			.sender
			.send((std::thread::current().id(), prepared.line.clone()));
	}
}

type Gate = Arc<(Mutex<bool>, Condvar)>;

struct ReleaseGate(Gate);

impl Drop for ReleaseGate {
	fn drop(&mut self) {
		let (lock, changed) = &*self.0;
		*lock.lock().unwrap() = true;
		changed.notify_all();
	}
}

fn gate() -> (Gate, ReleaseGate) {
	let gate = Arc::new((Mutex::new(false), Condvar::new()));
	(gate.clone(), ReleaseGate(gate))
}

fn wait_gate(gate: &Gate) -> Result<()> {
	let guard = gate.0.lock().unwrap();
	let (_released, timed) = gate
		.1
		.wait_timeout_while(guard, Duration::from_secs(10), |released| !*released)
		.unwrap();
	if timed.timed_out() {
		bail!("PTY audit fixture barrier was not released");
	}
	Ok(())
}

fn runtime() -> tokio::runtime::Runtime {
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap()
}

fn install_fixture() -> tempfile::TempDir {
	let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	}
	let config = serde_json::from_value(json!({
		"state_dir":root.path(),
		"hosts":{"main":{"ssh_target":"never-connect.invalid",
			"remote_state_dir":"/private/pty-audit-fixture", "platform":"linux",
			"execution_mode":"operator", "allow_pty":true, "allow_job_network":true}}
	}))
	.unwrap();
	super::super::config::init_runtime(config).unwrap();
	let directory = root.path().join("terminals");
	std::fs::create_dir(&directory).unwrap();
	std::fs::write(
		directory.join("dpty-audit-fixture.json"),
		serde_json::to_vec(&json!({
			"session_id":"dpty-audit-fixture", "host":"main",
			"ssh_target":"never-connect.invalid", "remote_state_dir":"/private/pty-audit-fixture",
			"job_dir":"/private/pty-audit-fixture/terminals/dpty-audit-fixture", "request":{}
		}))
		.unwrap(),
	)
	.unwrap();
	root
}

fn event(root: &Path, action: &str) -> PreparedAudit {
	prepare_audit_at(
		root.join("audit/events.jsonl"),
		action,
		"main",
		"dpty-audit-fixture",
		&json!({"phase":"result", "bytes_written":7, "outcome_unknown":false}),
	)
	.unwrap()
}

fn original_result() -> Value {
	json!({"host":"main", "session_id":"dpty-audit-fixture", "bytes_written":7,
		"complete":true, "reused":false, "automatic_retry":false,
		"persistent_across_runtime_restart":true})
}

#[test]
fn persistent_terminal_intent_waits_off_executor_and_survives_cancelled_waiter() {
	let root = install_fixture();
	let path = root.path().join("audit/events.jsonl");
	let blocker_event = event(root.path(), "unrelated-existing-audit");
	runtime().block_on(async {
		let (gate, release) = gate();
		let (locked, held) = tokio::sync::oneshot::channel();
		let blocker = tokio::task::spawn_blocking(move || {
			append_audit_with(blocker_event, |file| {
				let _ = locked.send(());
				wait_gate(&gate)?;
				Ok(file.sync_data()?)
			})
		});
		tokio::time::timeout(Duration::from_secs(5), held)
			.await
			.unwrap()
			.unwrap();
		let (entered, started) = tokio::sync::oneshot::channel();
		*APPEND_OBSERVER.lock().unwrap() = Some(AppendObservation {
			path: path.clone(),
			action: "persistent_pty_close_intent".into(),
			sender: entered,
		});
		let executor = std::thread::current().id();
		let caller = tokio::spawn(async {
			super::super::terminal::close(&PtyRefParams {
				host: "main".into(),
				session_id: "dpty-audit-fixture".into(),
			})
			.await
		});
		let (writer, frozen) = tokio::time::timeout(Duration::from_secs(5), started)
			.await
			.unwrap()
			.unwrap();
		assert_ne!(
			executor, writer,
			"the actual terminal intent must leave the executor"
		);
		assert!(!caller.is_finished());
		let heartbeat = tokio::spawn(async {
			tokio::time::sleep(Duration::from_millis(1)).await;
			super::super::effective_config::effective_config(
				serde_json::from_value(json!({})).unwrap(),
			)
			.unwrap()
		});
		let summary = tokio::time::timeout(Duration::from_secs(5), heartbeat)
			.await
			.unwrap()
			.unwrap();
		assert_eq!(
			serde_json::from_str::<Value>(&summary).unwrap()["target_probe_performed"],
			false
		);
		assert!(
			!caller.is_finished(),
			"contended intent cannot acknowledge durability"
		);
		caller.abort();
		assert!(caller.await.unwrap_err().is_cancelled());
		drop(release);
		blocker.await.unwrap().unwrap();
		tokio::time::timeout(Duration::from_secs(5), async {
			loop {
				if tokio::fs::read(&path).await.unwrap().ends_with(&frozen) {
					break;
				}
				tokio::task::yield_now().await;
			}
		})
		.await
		.unwrap();
		tokio::task::spawn_blocking(|| {
			let _guard = AUDIT_LOCK.get().unwrap().lock().unwrap();
		})
		.await
		.unwrap();
		let value: Value = serde_json::from_slice(&frozen).unwrap();
		assert_eq!(value["subject"], "dpty-audit-fixture");
		assert_eq!(value["outcome"]["remote_operation_submitted"], false);
		// Cancellation happened while intent was still contended. Its eventual
		// durable append does not enter or replay the remote continuation.
		let rows = tokio::fs::read_to_string(&path).await.unwrap();
		assert_eq!(rows.lines().count(), 2);
		assert!(!rows.contains("\"action\":\"persistent_pty_close\""));
	});
}

#[test]
fn persistent_terminal_intent_failure_refuses_dispatch_and_redacts_details() {
	let root = install_fixture();
	std::fs::create_dir(root.path().join("audit/events.jsonl")).unwrap();
	let error = runtime()
		.block_on(super::super::terminal::close(&PtyRefParams {
			host: "main".into(),
			session_id: "dpty-audit-fixture".into(),
		}))
		.unwrap_err();
	assert_eq!(
		error.to_string(),
		"PTY intent audit unavailable; no terminal operation dispatched"
	);
	assert!(!format!("{error:?}").contains(root.path().to_str().unwrap()));
}

#[test]
fn pty_completion_waits_for_actual_sync_and_preserves_the_original_ack() {
	let root = tempfile::tempdir().unwrap();
	let prepared = event(root.path(), "persistent_pty_write");
	let frozen = prepared.line.clone();
	let path = prepared.path.clone();
	runtime().block_on(async {
		let (gate, release) = gate();
		let (entered, started) = tokio::sync::oneshot::channel();
		let caller = tokio::spawn(async move {
			let completion = run_owned_audit(prepared, move |event| {
				append_audit_with(event, |file| {
					let _ = entered.send(std::thread::current().id());
					wait_gate(&gate)?;
					Ok(file.sync_data()?)
				})
			})
			.await;
			retain_pty_after_audit(original_result(), completion)
		});
		let writer = tokio::time::timeout(Duration::from_secs(5), started)
			.await
			.unwrap()
			.unwrap();
		assert_ne!(writer, std::thread::current().id());
		assert!(!caller.is_finished());
		tokio::time::timeout(
			Duration::from_secs(5),
			tokio::time::sleep(Duration::from_millis(1)),
		)
		.await
		.unwrap();
		assert!(
			!caller.is_finished(),
			"written bytes are not yet a durable completion"
		);
		assert_eq!(tokio::fs::read(&path).await.unwrap(), frozen);
		drop(release);
		let retained = tokio::time::timeout(Duration::from_secs(5), caller)
			.await
			.unwrap()
			.unwrap();
		assert_eq!(retained["audit_recorded"], true);
		for (key, value) in original_result().as_object().unwrap() {
			assert_eq!(&retained[key], value);
		}
	});
}

#[test]
fn cancelled_pty_completion_keeps_the_frozen_event_until_actual_sync() {
	let root = tempfile::tempdir().unwrap();
	let prepared = event(root.path(), "persistent_pty_write");
	let frozen = prepared.line.clone();
	let path = prepared.path.clone();
	runtime().block_on(async {
		let (gate, release) = gate();
		let (entered, started) = tokio::sync::oneshot::channel();
		let (finished, completed) = tokio::sync::oneshot::channel();
		let caller = tokio::spawn(run_owned_audit(prepared, move |event| {
			let result = append_audit_with(event, |file| {
				let _ = entered.send(());
				wait_gate(&gate)?;
				file.sync_data()?;
				Ok(())
			});
			let _ = finished.send(result.is_ok());
			result
		}));
		tokio::time::timeout(Duration::from_secs(5), started)
			.await
			.unwrap()
			.unwrap();
		caller.abort();
		assert!(caller.await.unwrap_err().is_cancelled());
		drop(release);
		assert!(tokio::time::timeout(Duration::from_secs(5), completed)
			.await
			.unwrap()
			.unwrap());
		assert_eq!(tokio::fs::read(&path).await.unwrap(), frozen);
	});
}

#[test]
fn pty_completion_append_sync_and_worker_failures_preserve_results_without_replay() {
	for failure in ["append", "sync", "panic"] {
		let root = tempfile::tempdir().unwrap();
		let prepared = event(root.path(), "persistent_pty_write");
		if failure == "append" {
			std::fs::create_dir_all(&prepared.path).unwrap();
		}
		let completion =
			runtime().block_on(run_owned_audit(prepared, move |event| match failure {
				"append" => append_audit(event).context("PRIVATE_APPEND_ERROR"),
				"sync" => append_audit_with(event, |_| bail!("PRIVATE_SYNC_ERROR")),
				_ => panic!("private worker panic fixture"),
			}));
		let retained = retain_pty_after_audit(original_result(), completion);
		assert_eq!(retained["audit_recorded"], false);
		assert_eq!(retained["automatic_retry"], false);
		for (key, value) in original_result().as_object().unwrap() {
			assert_eq!(&retained[key], value);
		}
		assert!(!retained.to_string().contains("PRIVATE_"));
		assert!(!retained.to_string().contains(root.path().to_str().unwrap()));
	}
}
