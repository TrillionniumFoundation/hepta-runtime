// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::super::super::android_scalar::controller::LifecycleState;
use super::*;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::sync::atomic::AtomicUsize;

struct Fake {
	owner: String,
	cancelled: AtomicBool,
	started: AtomicUsize,
	admissions: AtomicUsize,
	release_work: AtomicBool,
	release_cleanup: AtomicBool,
	lease: Mutex<Option<File>>,
}
impl Fake {
	fn new(path: &std::path::Path, owner: &str) -> Arc<Self> {
		let f = OpenOptions::new()
			.read(true)
			.write(true)
			.create_new(true)
			.mode(0o600)
			.open(path)
			.expect("private lease");
		f.try_lock().expect("lease");
		Arc::new(Self {
			owner: owner.to_owned(),
			cancelled: AtomicBool::new(false),
			started: AtomicUsize::new(0),
			admissions: AtomicUsize::new(0),
			release_work: AtomicBool::new(true),
			release_cleanup: AtomicBool::new(true),
			lease: Mutex::new(Some(f)),
		})
	}
}
impl Controller for Fake {
	fn admit_scope(&self, scope: &str, _deadline: Instant) -> Result<()> {
		ensure!(scope == self.owner, "wrong real scope");
		self.admissions.fetch_add(1, Ordering::SeqCst);
		Ok(())
	}
	fn handle(&self, _request: &[u8], _scope: &str, deadline: Instant) -> Result<Vec<u8>> {
		self.started.fetch_add(1, Ordering::SeqCst);
		while !self.release_work.load(Ordering::SeqCst) && !self.cancelled.load(Ordering::SeqCst) {
			ensure!(Instant::now() < deadline, "fake deadline");
			thread::sleep(Duration::from_millis(1));
		}
		ensure!(!self.cancelled.load(Ordering::SeqCst), "cancelled");
		Ok(br#"{"state":"RUNNING","automatic_business_retry":false}"#.to_vec())
	}
	fn cancel(&self) {
		self.cancelled.store(true, Ordering::SeqCst);
	}
	fn close(&self, _deadline: Instant) -> Lifecycle {
		self.cancel();
		let complete = self.release_cleanup.load(Ordering::SeqCst);
		if complete {
			self.lease.lock().expect("lease mutex").take();
		}
		Lifecycle {
			controller_id: "owned".to_owned(),
			state: if complete {
				LifecycleState::Closed
			} else {
				LifecycleState::Closing
			},
			collection_complete: complete,
			original_command_passed: false,
			error: None,
		}
	}
}
fn setup() -> (tempfile::TempDir, Arc<Fake>, Arc<Resident>) {
	let temp = tempfile::tempdir().expect("root");
	std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).expect("mode");
	let fake = Fake::new(&temp.path().join("lease"), &"a".repeat(64));
	let resident = Resident::start(fake.clone(), SessionMode::Fresh).expect("resident");
	(temp, fake, resident)
}
fn lock_available(path: &std::path::Path) -> bool {
	let file = OpenOptions::new()
		.read(true)
		.write(true)
		.open(path)
		.expect("lease");
	file.try_lock().is_ok()
}
async fn wait_started(fake: &Fake) {
	let deadline = Instant::now() + Duration::from_secs(1);
	while fake.started.load(Ordering::SeqCst) == 0 {
		assert!(Instant::now() < deadline, "worker starts");
		tokio::time::sleep(Duration::from_millis(1)).await;
	}
}
#[test]
fn default_selection_is_absent_and_unqualified_explicit_selection_refuses_before_io() {
	assert!(initialize_selected(None).expect("default").is_none());
	let profile = AndroidScalarProfile {
		profile: PROFILE.to_owned(),
		ready: false,
		mode: SessionMode::Fresh,
		operator_plan: OperatorPlanPin {
			path: "/not-created/android-plan".into(),
			bytes: 100,
			sha256: "a".repeat(64),
		},
	};
	assert!(initialize_selected(Some(&profile)).is_err());
	assert!(!enabled("process_android_scalar_call") && !enabled("process_android_scalar_observe"));
}
#[tokio::test]
async fn actual_resident_thread_returns_then_guard_joins_and_releases_its_private_lease() {
	let (temp, fake, resident) = setup();
	assert!(!lock_available(&temp.path().join("lease")));
	let result = resident
		.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now() + Duration::from_secs(1),
			CancellationToken::new(),
			false,
		)
		.await
		.expect("response");
	assert_eq!(result["state"], "RUNNING");
	assert_eq!(fake.started.load(Ordering::SeqCst), 1);
	ResidentGuard { resident }.close().expect("collected");
	assert!(lock_available(&temp.path().join("lease")));
}
#[tokio::test]
async fn wrong_scope_cannot_dispatch_or_cancel_the_resident_owner() {
	let (_temp, fake, resident) = setup();
	assert!(resident
		.request(
			b"{}".to_vec(),
			"b".repeat(64),
			Instant::now() + Duration::from_secs(1),
			CancellationToken::new(),
			false
		)
		.await
		.is_err());
	assert_eq!(fake.started.load(Ordering::SeqCst), 0);
	assert!(!fake.cancelled.load(Ordering::SeqCst));
	resident
		.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now() + Duration::from_secs(1),
			CancellationToken::new(),
			false,
		)
		.await
		.expect("right scope remains available");
	ResidentGuard { resident }.close().expect("close");
}
#[tokio::test]
async fn aborted_admitted_rpc_keeps_real_lease_until_original_collection() {
	let (temp, fake, resident) = setup();
	fake.release_work.store(false, Ordering::SeqCst);
	fake.release_cleanup.store(false, Ordering::SeqCst);
	let r = Arc::clone(&resident);
	let task = tokio::spawn(async move {
		r.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now() + Duration::from_secs(1),
			CancellationToken::new(),
			false,
		)
		.await
	});
	wait_started(&fake).await;
	task.abort();
	let _ = task.await;
	assert!(fake.cancelled.load(Ordering::SeqCst));
	assert!(!lock_available(&temp.path().join("lease")));
	let (done_tx, done_rx) = mpsc::channel();
	let guard = ResidentGuard { resident };
	let closer = thread::spawn(move || {
		drop(guard);
		done_tx.send(()).expect("closed");
	});
	assert!(done_rx.recv_timeout(Duration::from_millis(20)).is_err());
	assert!(!lock_available(&temp.path().join("lease")));
	fake.release_cleanup.store(true, Ordering::SeqCst);
	done_rx
		.recv_timeout(Duration::from_secs(1))
		.expect("collection");
	closer.join().expect("join");
	assert!(lock_available(&temp.path().join("lease")));
	assert_eq!(fake.started.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn cancelling_a_merely_queued_request_cannot_cancel_the_active_original() {
	let (_temp, fake, resident) = setup();
	fake.release_work.store(false, Ordering::SeqCst);
	let r = Arc::clone(&resident);
	let first = tokio::spawn(async move {
		r.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now() + Duration::from_secs(1),
			CancellationToken::new(),
			false,
		)
		.await
	});
	wait_started(&fake).await;
	let r = Arc::clone(&resident);
	let second = tokio::spawn(async move {
		r.request(
			b"{}".to_vec(),
			"b".repeat(64),
			Instant::now() + Duration::from_secs(1),
			CancellationToken::new(),
			false,
		)
		.await
	});
	tokio::task::yield_now().await;
	second.abort();
	let _ = second.await;
	assert!(!fake.cancelled.load(Ordering::SeqCst));
	fake.release_work.store(true, Ordering::SeqCst);
	first.await.expect("first task").expect("original result");
	ResidentGuard { resident }.close().expect("close");
	assert_eq!(fake.started.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn recovery_mode_rejects_business_before_queue_but_allows_original_observation() {
	let temp = tempfile::tempdir().expect("root");
	let fake = Fake::new(&temp.path().join("lease"), &"a".repeat(64));
	let resident = Resident::start(fake.clone(), SessionMode::ObserveOnly).expect("recover");
	assert!(resident
		.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now() + Duration::from_secs(1),
			CancellationToken::new(),
			false
		)
		.await
		.is_err());
	assert_eq!(fake.started.load(Ordering::SeqCst), 0);
	resident
		.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now() + Duration::from_secs(1),
			CancellationToken::new(),
			true,
		)
		.await
		.expect("observe");
	assert_eq!(fake.started.load(Ordering::SeqCst), 1);
	ResidentGuard { resident }.close().expect("close");
}
#[tokio::test]
async fn expired_or_pre_cancelled_rpc_does_not_admit_or_take_cancellation_authority() {
	let (_temp, fake, resident) = setup();
	let ct = CancellationToken::new();
	ct.cancel();
	assert!(resident
		.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now() + Duration::from_secs(1),
			ct,
			false
		)
		.await
		.is_err());
	assert!(resident
		.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now(),
			CancellationToken::new(),
			false
		)
		.await
		.is_err());
	assert_eq!(fake.started.load(Ordering::SeqCst), 0);
	assert_eq!(fake.admissions.load(Ordering::SeqCst), 0);
	assert!(!fake.cancelled.load(Ordering::SeqCst));
	ResidentGuard { resident }.close().expect("close");
}
#[test]
fn closed_profile_types_reject_extra_fields_and_unknown_modes() {
	let value = serde_json::json!({"profile":PROFILE,"ready":true,"mode":"restart-and-retry",
		"operator_plan":{"path":"/operator/plan","bytes":1,"sha256":"a".repeat(64)}});
	assert!(serde_json::from_value::<AndroidScalarProfile>(value).is_err());
	let input = serde_json::json!({"request_key":"key","installation_sha256":"b".repeat(64),
		"arguments":["1"],"timeout_ms":1,"observation_timeout_seconds":1,"device":"caller-selected"});
	assert!(serde_json::from_value::<CallParams>(input).is_err());
}

#[test]
fn final_mcp_encoding_cannot_outlive_original_deadline() {
	let response = BoundedResponse {
		value: serde_json::json!({"state":"RUNNING"}),
		deadline: Instant::now() + Duration::from_millis(1),
		cancelled: CancellationToken::new(),
	};
	assert!(response
		.finish(|value| {
			thread::sleep(Duration::from_millis(3));
			Ok(value)
		})
		.is_err());
}
#[test]
fn final_mcp_encoding_observes_original_cancellation() {
	let token = CancellationToken::new();
	let response = BoundedResponse {
		value: serde_json::json!({"state":"RUNNING"}),
		deadline: Instant::now() + Duration::from_secs(1),
		cancelled: token.clone(),
	};
	assert!(response
		.finish(|value| {
			token.cancel();
			Ok(value)
		})
		.is_err());
}

fn mcp_fixture(state: &str) -> serde_json::Value {
	serde_json::json!({
		"schema":"hepta.runtime.android-scalar-operator-response.v1",
		"profile":PROFILE,"automatic_business_retry":false,
		"outcome":{"state":state,"original":{"request_key":"original-key"},
			"evidence":{"returncode":0,"timed_out":false,"cancelled":false,
				"leader_reaped":true,"original_group_empty":true,
				"stdout_eof":true,"stderr_eof":true,"device_logs_durable":true}}
	})
}
fn mcp_encode(value: serde_json::Value) -> Result<rmcp::model::CallToolResult> {
	let mut result = rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(
		serde_json::to_string(&value)?,
	)]);
	result.structured_content = Some(value);
	Ok(result)
}
fn mcp_finish(value: serde_json::Value) -> Result<rmcp::model::CallToolResult> {
	BoundedResponse {
		value,
		deadline: Instant::now() + Duration::from_secs(1),
		cancelled: CancellationToken::new(),
	}
	.finish_mcp(mcp_encode)
}
#[test]
fn mcp_unknown_never_becomes_a_success_result() {
	let value = mcp_fixture("UNKNOWN");
	let result = mcp_finish(value.clone()).expect("unknown preserved");
	assert_eq!(result.is_error, Some(true));
	assert_eq!(result.structured_content, Some(value));
}
#[test]
fn mcp_terminal_failure_or_incomplete_collection_never_becomes_success() {
	for (field, value) in [
		("returncode", serde_json::json!(2)),
		("timed_out", serde_json::json!(true)),
		("cancelled", serde_json::json!(true)),
	] {
		let mut response = mcp_fixture("TERMINAL");
		response["outcome"]["evidence"][field] = value;
		let result = mcp_finish(response.clone()).expect("failure evidence preserved");
		assert_eq!(result.is_error, Some(true));
		assert_eq!(result.structured_content, Some(response));
	}
	for field in [
		"leader_reaped",
		"original_group_empty",
		"stdout_eof",
		"stderr_eof",
		"device_logs_durable",
	] {
		let mut value = mcp_fixture("TERMINAL");
		value["outcome"]["evidence"][field] = serde_json::json!(false);
		assert!(mcp_finish(value).is_err(), "{field}");
	}
	assert!(mcp_finish(mcp_fixture("UNRECOGNIZED")).is_err());
}
#[test]
fn mcp_completed_and_running_preserve_their_exact_distinct_envelopes() {
	for state in ["TERMINAL", "RUNNING"] {
		let value = mcp_fixture(state);
		let result = mcp_finish(value.clone()).expect("real state");
		assert_eq!(result.is_error, Some(false));
		assert_eq!(result.structured_content, Some(value));
	}
}

use crate::mcp::runtime::android_scalar_effect_test_support::FenceFixture;

#[tokio::test]
async fn frozen_global_owner_refuses_before_android_scope_reservation_or_dispatch() {
	let fence = FenceFixture::new("frozen", "v4");
	let (_temp, fake, resident) = setup();
	let result = resident
		.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now() + Duration::from_secs(1),
			CancellationToken::new(),
			false,
		)
		.await;
	let started = fake.started.load(Ordering::SeqCst);
	let admitted = fake.admissions.load(Ordering::SeqCst);
	ResidentGuard { resident }.close().expect("close");
	assert!(
		result.is_err(),
		"frozen global authority admitted a business operation"
	);
	assert_eq!((admitted, started), (0, 0));
	assert!(fence.exclusive_available());
}
#[tokio::test]
async fn wrong_global_owner_refuses_before_android_scope_reservation_or_dispatch() {
	let fence = FenceFixture::new("admitting", "v11");
	let (_temp, fake, resident) = setup();
	let result = resident
		.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now() + Duration::from_secs(1),
			CancellationToken::new(),
			false,
		)
		.await;
	let counts = (
		fake.admissions.load(Ordering::SeqCst),
		fake.started.load(Ordering::SeqCst),
	);
	ResidentGuard { resident }.close().expect("close");
	assert!(
		result.is_err(),
		"wrong global owner admitted a business operation"
	);
	assert_eq!(counts, (0, 0));
	assert!(fence.exclusive_available());
}
#[tokio::test]
async fn required_partial_global_configuration_refuses_before_android_queue() {
	let fence = FenceFixture::new("admitting", "v4");
	unsafe {
		std::env::remove_var("HEPTA_EFFECT_OWNER_SELF");
	}
	let (_temp, fake, resident) = setup();
	let result = resident
		.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now() + Duration::from_secs(1),
			CancellationToken::new(),
			false,
		)
		.await;
	let counts = (
		fake.admissions.load(Ordering::SeqCst),
		fake.started.load(Ordering::SeqCst),
	);
	ResidentGuard { resident }.close().expect("close");
	assert!(result.is_err());
	assert_eq!(counts, (0, 0));
	assert!(fence.exclusive_available());
}
#[tokio::test]
async fn blocked_global_admission_uses_original_deadline_and_never_queues() {
	let fence = FenceFixture::new("admitting", "v4");
	let exclusive = fence.lock();
	assert!(crate::mcp::runtime::android_scalar_effect_test_support::exclusive(&exclusive));
	let (_temp, fake, resident) = setup();
	let result = resident
		.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now() + Duration::from_millis(30),
			CancellationToken::new(),
			false,
		)
		.await;
	assert!(result.is_err());
	assert_eq!(fake.started.load(Ordering::SeqCst), 0);
	assert_eq!(fake.admissions.load(Ordering::SeqCst), 0);
	drop(exclusive);
	ResidentGuard { resident }.close().expect("close");
}
#[tokio::test]
async fn cancelled_rpc_retains_original_global_permit_through_resident_collection() {
	let fence = FenceFixture::new("admitting", "v4");
	let (_temp, fake, resident) = setup();
	fake.release_work.store(false, Ordering::SeqCst);
	fake.release_cleanup.store(false, Ordering::SeqCst);
	let r = Arc::clone(&resident);
	let task = tokio::spawn(async move {
		r.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now() + Duration::from_secs(2),
			CancellationToken::new(),
			false,
		)
		.await
	});
	wait_started(&fake).await;
	let before = fence.exclusive_available();
	task.abort();
	let _ = task.await;
	let after_cancel = fence.exclusive_available();
	fake.release_cleanup.store(true, Ordering::SeqCst);
	ResidentGuard { resident }.close().expect("close");
	assert!(
		!before && !after_cancel,
		"global admission ended before original collection"
	);
	assert!(fence.exclusive_available());
	assert_eq!(fake.started.load(Ordering::SeqCst), 1);
}
struct UnknownController(Arc<Fake>);
impl Controller for UnknownController {
	fn admit_scope(&self, scope: &str, deadline: Instant) -> Result<()> {
		self.0.admit_scope(scope, deadline)
	}
	fn handle(&self, raw: &[u8], scope: &str, deadline: Instant) -> Result<Vec<u8>> {
		self.0.handle(raw, scope, deadline)?;
		Ok(br#"{"state":"UNKNOWN","automatic_business_retry":false}"#.to_vec())
	}
	fn pending_cleanup(&self) -> Result<bool> {
		Ok(!self.0.release_cleanup.load(Ordering::SeqCst))
	}
	fn cancel(&self) {
		self.0.cancel();
	}
	fn close(&self, deadline: Instant) -> Lifecycle {
		self.0.close(deadline)
	}
}
#[tokio::test]
async fn unknown_with_pending_collection_cannot_release_the_global_guard() {
	let fence = FenceFixture::new("admitting", "v4");
	let temp = tempfile::tempdir().expect("root");
	let fake = Fake::new(&temp.path().join("lease"), &"a".repeat(64));
	fake.release_cleanup.store(false, Ordering::SeqCst);
	let resident = Resident::start(
		Arc::new(UnknownController(Arc::clone(&fake))),
		SessionMode::Fresh,
	)
	.expect("resident");
	let result = resident
		.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now() + Duration::from_secs(1),
			CancellationToken::new(),
			false,
		)
		.await
		.expect("original unknown");
	let blocked = !fence.exclusive_available();
	fake.release_cleanup.store(true, Ordering::SeqCst);
	ResidentGuard { resident }.close().expect("collection");
	assert_eq!(result["state"], "UNKNOWN");
	assert!(blocked);
	assert!(fence.exclusive_available());
	assert_eq!(fake.started.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn original_observation_remains_available_when_new_effect_owner_is_frozen() {
	let fence = FenceFixture::new("frozen", "v4");
	let temp = tempfile::tempdir().expect("root");
	let fake = Fake::new(&temp.path().join("lease"), &"a".repeat(64));
	let resident = Resident::start(fake.clone(), SessionMode::ObserveOnly).expect("resident");
	let result = resident
		.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now() + Duration::from_secs(1),
			CancellationToken::new(),
			true,
		)
		.await;
	ResidentGuard { resident }.close().expect("close");
	assert!(result.is_ok());
	assert_eq!(fake.started.load(Ordering::SeqCst), 1);
	assert!(
		fence.exclusive_available(),
		"an original read acquired a new-effect permit"
	);
}

#[test]
fn original_session_modes_are_unchanged_and_resume_configuration_is_closed() {
	for (mode, wire) in [
		(SessionMode::Fresh, "\"fresh\""),
		(SessionMode::ObserveOnly, "\"observe_only\""),
	] {
		assert_eq!(serde_json::to_string(&mode).unwrap(), wire);
		assert_eq!(serde_json::to_string(mode.as_str()).unwrap(), wire);
		assert_eq!(serde_json::from_str::<SessionMode>(wire).unwrap(), mode);
	}
	let valid = serde_json::json!({"profile":PROFILE,"ready":true,
		"mode":{"resume_one_call":{"permit":{"path":"/operator/permit","bytes":100,"sha256":"b".repeat(64)},
			"physical_sha256":"c".repeat(64)}},
		"operator_plan":{"path":"/operator/plan","bytes":100,"sha256":"a".repeat(64)}});
	let parsed: AndroidScalarProfile = serde_json::from_value(valid.clone()).unwrap();
	parsed.validate().expect("explicit operator selection");
	assert_eq!(parsed.mode.as_str(), "resume_one_call");
	assert_eq!(
		serde_json::to_string(parsed.mode.as_str()).unwrap(),
		"\"resume_one_call\""
	);
	for field in ["ready", "path", "bytes", "hash", "physical", "extra"] {
		let mut value = valid.clone();
		match field {
			"ready" => value["ready"] = serde_json::json!(false),
			"path" => {
				value["mode"]["resume_one_call"]["permit"]["path"] = serde_json::json!("relative")
			}
			"bytes" => value["mode"]["resume_one_call"]["permit"]["bytes"] = serde_json::json!(0),
			"hash" => {
				value["mode"]["resume_one_call"]["permit"]["sha256"] = serde_json::json!("bad")
			}
			"physical" => {
				value["mode"]["resume_one_call"]["physical_sha256"] = serde_json::json!("bad")
			}
			_ => value["mode"]["resume_one_call"]["allow_all_keys"] = serde_json::json!(true),
		}
		assert!(
			serde_json::from_value::<AndroidScalarProfile>(value)
				.and_then(|p| p.validate().map_err(serde::de::Error::custom))
				.is_err(),
			"{field}"
		);
	}
}
#[test]
fn mcp_requests_cannot_issue_resume_authority_or_choose_an_operator_mode() {
	for field in [
		"mode",
		"permit",
		"physical_sha256",
		"ready",
		"operator_plan",
	] {
		let mut call = serde_json::json!({"request_key":"new","installation_sha256":"b".repeat(64),
			"arguments":["7"],"timeout_ms":100,"observation_timeout_seconds":1});
		call[field] = serde_json::json!(true);
		assert!(
			serde_json::from_value::<CallParams>(call).is_err(),
			"{field}"
		);
		let mut observe = serde_json::json!({"original":{"request_key":"old","job_id":"c".repeat(32),
			"launch_nonce":"d".repeat(32),"request_sha256":"e".repeat(64),"installation_sha256":"b".repeat(64),
			"device":{"binding_sha256":"a".repeat(64),"boot_id":"00000000-0000-0000-0000-000000000001",
				"uid":2000,"owner_sha256":"f".repeat(64)}},"observation_timeout_seconds":1});
		observe[field] = serde_json::json!(true);
		assert!(
			serde_json::from_value::<ObserveParams>(observe).is_err(),
			"{field}"
		);
	}
}
fn resume_mode() -> SessionMode {
	SessionMode::ResumeOneCall {
		permit: OperatorPlanPin {
			path: "/operator/pinned-permit".into(),
			bytes: 100,
			sha256: "b".repeat(64),
		},
		physical_sha256: "c".repeat(64),
	}
}
#[tokio::test]
async fn resume_mode_still_requires_global_owner_for_new_effect_but_allows_original_read() {
	for (state, owner) in [("frozen", "v4"), ("admitting", "v11")] {
		let fence = FenceFixture::new(state, owner);
		let temp = tempfile::tempdir().unwrap();
		let fake = Fake::new(&temp.path().join("lease"), &"a".repeat(64));
		let resident = Resident::start(fake.clone(), resume_mode()).unwrap();
		let result = resident
			.request(
				b"{}".to_vec(),
				"a".repeat(64),
				Instant::now() + Duration::from_secs(1),
				CancellationToken::new(),
				false,
			)
			.await;
		assert!(result.is_err());
		assert_eq!(fake.admissions.load(Ordering::SeqCst), 0);
		assert_eq!(fake.started.load(Ordering::SeqCst), 0);
		resident
			.request(
				b"{}".to_vec(),
				"a".repeat(64),
				Instant::now() + Duration::from_secs(1),
				CancellationToken::new(),
				true,
			)
			.await
			.expect("original observation");
		ResidentGuard { resident }.close().expect("collected");
		assert_eq!(fake.started.load(Ordering::SeqCst), 1);
		assert!(fence.exclusive_available());
	}
}
#[tokio::test]
async fn resume_mode_cancellation_preserves_global_and_device_custody_until_collection() {
	let fence = FenceFixture::new("admitting", "v4");
	let temp = tempfile::tempdir().unwrap();
	let fake = Fake::new(&temp.path().join("lease"), &"a".repeat(64));
	fake.release_work.store(false, Ordering::SeqCst);
	fake.release_cleanup.store(false, Ordering::SeqCst);
	let resident = Resident::start(fake.clone(), resume_mode()).unwrap();
	let r = Arc::clone(&resident);
	let task = tokio::spawn(async move {
		r.request(
			b"{}".to_vec(),
			"a".repeat(64),
			Instant::now() + Duration::from_secs(2),
			CancellationToken::new(),
			false,
		)
		.await
	});
	wait_started(&fake).await;
	task.abort();
	let _ = task.await;
	assert!(!fence.exclusive_available());
	assert!(!lock_available(&temp.path().join("lease")));
	fake.release_cleanup.store(true, Ordering::SeqCst);
	ResidentGuard { resident }
		.close()
		.expect("actual collection");
	assert!(fence.exclusive_available());
	assert!(lock_available(&temp.path().join("lease")));
	assert_eq!(fake.started.load(Ordering::SeqCst), 1);
}
