// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Original five-page observation, failure attribution and no-launch injection seam.

use super::*;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const ORIGINAL_BYTES: usize = 73_616;
const JOB: &str = "1a1b5bcfe89-12894-d3";
const PRIVATE_ERROR: &str = "fixture-private-token-and-SSH-stderr";

#[derive(Clone, Copy)]
enum Case {
	Complete,
	CompleteFailure,
	InitialFailedPublication,
	InitialFailedWrongJob,
	FinalFailedPublication,
	PageTimeout,
	PageCorruption,
	MultiplePageFailures,
	FinalLookupMissing,
	FinalLookupError,
	FinalNonceChanged,
	FinalPublicationInvalid,
	FinalStatusUnavailable,
	FinalJobChanged,
}

#[derive(Default)]
struct Calls {
	lookups: AtomicUsize,
	pages: Mutex<Vec<(u64, u64, u64)>>,
}

fn page(params: &ProcessReadParams, stdout: &[u8]) -> Value {
	let part = |bytes: &[u8], offset: u64| {
		let offset = offset as usize;
		let end = (offset + params.limit.unwrap() as usize).min(bytes.len());
		let encoded: String = bytes[offset..end]
			.iter()
			.map(|byte| format!("{byte:02x}"))
			.collect();
		json!({"offset":offset,"next_offset":end,"size":bytes.len(),
			"eof":end == bytes.len(),"bytes_hex":encoded})
	};
	json!({"job_id":JOB,
		"stdout":part(stdout, params.stdout_offset.unwrap()),
		"stderr":part(&[], params.stderr_offset.unwrap())})
}

async fn fixture(
	case: Case,
) -> (
	Result<Option<NativeTerminalOutput>>,
	Arc<Calls>,
	ProcessStartParams,
) {
	let original: ProcessStartParams = serde_json::from_value(json!({
		"host":"x230","executable":"/usr/bin/python3", "args":["original-read"],
		"idempotency_key":"original-read-key", "stdin":"same-original-request\n"
	}))
	.unwrap();
	let host: HostConfig = serde_json::from_value(json!({
		"ssh_target":"configured-original-host", "remote_state_dir":"/srv/original-state",
		"platform":"linux", "execution_mode":"isolated"
	}))
	.unwrap();
	let envelope = json!({
		"observation_only":true,"reused":true,"retried_launch":false,"launch":null,
		"job":{"id":JOB,"host":original.host,"idempotency_key":original.idempotency_key,
			"request_digest":jobs::request_digest(&original).unwrap(),"ssh_target":host.ssh_target,
			"remote_job_dir":format!("/srv/original-state/jobs/{JOB}"),
			"execution_mode":host.execution_mode,"executable":original.executable,
			"args":original.args,"cwd":original.cwd,"env_keys":[]},
		"status":{"job_id":JOB,"state":"succeeded","exit_code":0,
			"launch_nonce":"ac50f92801e2dac54c9bd528ce2a8ee1","at_unix_ms":1794050434735_u64,
			"cancelled":false,"timed_out":false,"terminal_publication_protocol":1,
			"terminal_publication_confirmed":true,"output_complete":true,"output_durable":true,
			"log_bytes":{"stdout":{"seen":ORIGINAL_BYTES,"stored":ORIGINAL_BYTES},
				"stderr":{"seen":0,"stored":0}},
			"log_errors":{"stdout":null,"stderr":null},
			"log_synced":{"stdout":true,"stderr":true},
			"log_truncated":{"stdout":false,"stderr":false}}
	});
	let exact = serde_json::to_vec(&original).unwrap();
	let calls = Arc::new(Calls::default());
	let stdout: Arc<Vec<u8>> = Arc::new((0..ORIGINAL_BYTES).map(|i| (i % 251) as u8).collect());
	let observe = |params: ProcessStartParams| {
		assert_eq!(serde_json::to_vec(&params).unwrap(), exact);
		let index = calls.lookups.fetch_add(1, Ordering::SeqCst);
		assert!(index < 2, "original lookup was retried");
		let mut envelope = envelope.clone();
		if matches!(case, Case::CompleteFailure)
			|| (index == 0
				&& matches!(
					case,
					Case::InitialFailedPublication | Case::InitialFailedWrongJob
				))
			|| (index == 1 && matches!(case, Case::FinalFailedPublication))
		{
			envelope["status"]["state"] = json!("failed");
			envelope["status"]["exit_code"] = json!(127);
			envelope["status"]["launch_error"] = json!(PRIVATE_ERROR);
			if !matches!(case, Case::CompleteFailure) {
				envelope["status"]["output_durable"] = Value::Null;
			}
			if matches!(case, Case::InitialFailedWrongJob) {
				envelope["status"]["job_id"] = json!("different-original-job");
			}
		}
		async move {
			if index == 1 {
				match case {
					Case::FinalLookupMissing => return Ok(None),
					Case::FinalLookupError => bail!(PRIVATE_ERROR),
					Case::FinalNonceChanged => {
						envelope["status"]["launch_nonce"] = json!("b".repeat(32))
					}
					Case::FinalPublicationInvalid => {
						envelope["status"]["output_durable"] = json!(false)
					}
					Case::FinalStatusUnavailable => {
						envelope["status"]["state"] = json!("status_unavailable")
					}
					Case::FinalJobChanged => {
						envelope["job"]["id"] = json!("replacement");
						envelope["job"]["remote_job_dir"] =
							json!("/srv/original-state/jobs/replacement");
					}
					_ => {}
				}
			}
			Ok(Some(envelope.to_string()))
		}
	};
	let read = |params: ProcessReadParams| {
		assert_eq!(params.host, original.host);
		assert_eq!(params.job_id, JOB);
		let offset = params.stdout_offset.unwrap();
		calls.pages.lock().unwrap().push((
			offset,
			params.stderr_offset.unwrap(),
			params.limit.unwrap(),
		));
		let stdout = stdout.clone();
		async move {
			if (matches!(case, Case::PageTimeout) && offset == 65_536)
				|| (matches!(case, Case::MultiplePageFailures) && offset == 32_768)
			{
				tokio::time::timeout(Duration::from_millis(2), std::future::pending::<()>())
					.await
					.context(PRIVATE_ERROR)?;
			}
			let mut value = page(&params, &stdout);
			if (matches!(case, Case::PageCorruption) && offset == 16_384)
				|| (matches!(case, Case::MultiplePageFailures) && offset == 0)
			{
				value["stdout"]["next_offset"] = json!(offset + 1);
			}
			Ok(value.to_string())
		}
	};
	// No global runtime initialization and no execute/start callback exist in
	// this fixture. The unchanged production entry test also counts SSH launches.
	let result =
		observe_terminal_output_with(&original, 512 * 1024, || Ok(&host), observe, read).await;
	(result, calls, original)
}

#[tokio::test]
async fn original_73616_byte_output_has_five_reads_and_two_bound_observations() {
	let (result, calls, original) = fixture(Case::Complete).await;
	let output = result.unwrap().unwrap();
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 2);
	let mut pages = calls.pages.lock().unwrap().clone();
	pages.sort_unstable();
	assert_eq!(
		pages,
		vec![
			(0, 0, 16384),
			(16384, 0, 16384),
			(32768, 0, 16384),
			(49152, 0, 16384),
			(65536, 0, 16384)
		]
	);
	assert!(output.matches_request(&original).unwrap());
	assert_eq!(output.job_id(), JOB);
	assert_eq!(output.outcome(), NativeJobOutcome::Succeeded);
	assert_eq!(output.observation_timing().page_reads, 5);
	assert_eq!(output.observation_timing().read_windows, 2);
	let (stdout, stderr) = output.into_streams();
	assert_eq!(
		stdout,
		(0..ORIGINAL_BYTES)
			.map(|i| (i % 251) as u8)
			.collect::<Vec<_>>()
	);
	assert!(stderr.is_empty());
}

#[tokio::test]
async fn last_page_timeout_retains_completed_window_cost_and_safe_cause() {
	let (result, calls, _) = fixture(Case::PageTimeout).await;
	let error = result.err().unwrap();
	let failure = error.downcast_ref::<Failure>().unwrap();
	assert_eq!(
		(failure.stage, failure.cause),
		(Stage::PageTransport, Cause::Deadline)
	);
	assert_eq!(
		(
			failure.page_reads_attempted,
			failure.validated_page_reads,
			failure.read_windows
		),
		(5, 4, 2)
	);
	assert_eq!(failure.retained_stdout_bytes, 65_536);
	assert_eq!(failure.pages.len(), 1);
	assert_eq!(
		(
			failure.pages[0].window,
			failure.pages[0].index,
			failure.pages[0].stdout_offset
		),
		(2, 4, 65_536)
	);
	assert!(failure.output_read >= failure.pages[0].elapsed);
	assert!(failure.elapsed >= failure.initial_observation + failure.output_read);
	assert!(!failure.pages[0].elapsed.is_zero());
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 1);
	assert_eq!(calls.pages.lock().unwrap().len(), 5);
	assert!(error
		.chain()
		.any(|cause| cause.to_string().contains(PRIVATE_ERROR)));
	let public = observation_failure_diagnostic(&error);
	assert!(public.contains("cause=deadline") && public.contains("window=2 page=4"));
	assert!(!public.contains(PRIVATE_ERROR));
}

#[tokio::test]
async fn corrupted_page_never_admits_bytes_or_skips_the_failed_range() {
	let (result, calls, _) = fixture(Case::PageCorruption).await;
	let error = result.err().unwrap();
	let failure = error.downcast_ref::<Failure>().unwrap();
	assert_eq!(
		(failure.stage, failure.cause),
		(Stage::PageIntegrity, Cause::InvalidPage)
	);
	assert_eq!(
		(
			failure.page_reads_attempted,
			failure.validated_page_reads,
			failure.read_windows
		),
		(4, 3, 1)
	);
	assert_eq!(failure.retained_stdout_bytes, 16_384);
	assert_eq!((failure.pages[0].window, failure.pages[0].index), (1, 1));
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 1);
	assert_eq!(calls.pages.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn failed_window_retains_every_failed_slot_without_starting_a_new_window() {
	let (result, calls, _) = fixture(Case::MultiplePageFailures).await;
	let error = result.err().unwrap();
	let failure = error.downcast_ref::<Failure>().unwrap();
	assert_eq!(failure.pages.len(), 2);
	assert_eq!(
		(failure.pages[0].index, failure.pages[0].cause),
		(0, Cause::InvalidPage)
	);
	assert_eq!(
		(failure.pages[1].index, failure.pages[1].cause),
		(2, Cause::Deadline)
	);
	assert_eq!(
		(failure.page_reads_attempted, failure.validated_page_reads),
		(4, 2)
	);
	assert_eq!(calls.pages.lock().unwrap().len(), 4);
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn final_lookup_failure_preserves_full_read_cost_without_authorizing_output() {
	for case in [Case::FinalLookupMissing, Case::FinalLookupError] {
		let (result, calls, _) = fixture(case).await;
		let error = result.err().unwrap();
		let failure = error.downcast_ref::<Failure>().unwrap();
		assert_eq!(
			(failure.stage, failure.cause),
			(Stage::FinalLookup, Cause::Unavailable)
		);
		assert_eq!(
			(
				failure.page_reads_attempted,
				failure.validated_page_reads,
				failure.read_windows
			),
			(5, 5, 2)
		);
		assert_eq!(failure.retained_stdout_bytes, ORIGINAL_BYTES);
		assert!(
			failure.elapsed
				>= failure.initial_observation + failure.output_read + failure.final_observation
		);
		assert_eq!(calls.lookups.load(Ordering::SeqCst), 2);
		assert_eq!(calls.pages.lock().unwrap().len(), 5);
		assert!(!observation_failure_diagnostic(&error).contains(PRIVATE_ERROR));
	}
}

#[tokio::test]
async fn final_publication_and_job_changes_are_distinguished_and_still_rejected() {
	for (case, stage, cause) in [
		(
			Case::FinalNonceChanged,
			Stage::FinalPublication,
			Cause::PublicationChanged,
		),
		(
			Case::FinalStatusUnavailable,
			Stage::FinalPublication,
			Cause::PublicationChanged,
		),
		(
			Case::FinalPublicationInvalid,
			Stage::FinalPublication,
			Cause::PublicationInvalid,
		),
		(
			Case::FinalJobChanged,
			Stage::FinalBinding,
			Cause::BindingMismatch,
		),
	] {
		let (result, calls, _) = fixture(case).await;
		let error = result.err().unwrap();
		let failure = error.downcast_ref::<Failure>().unwrap();
		assert_eq!((failure.stage, failure.cause), (stage, cause));
		assert_eq!(failure.retained_stdout_bytes, ORIGINAL_BYTES);
		assert_eq!(calls.lookups.load(Ordering::SeqCst), 2);
		assert_eq!(calls.pages.lock().unwrap().len(), 5);
	}
}

#[test]
fn diagnostic_is_bounded_even_for_four_failures_and_never_formats_the_source() {
	let mut failure = Failure::new(
		Stage::InitialPublication,
		Cause::PublicationInvalid,
		anyhow!(PRIVATE_ERROR),
	);
	failure.elapsed = Duration::MAX;
	failure.initial_observation = Duration::MAX;
	failure.output_read = Duration::MAX;
	failure.final_observation = Duration::MAX;
	failure.page_reads_attempted = usize::MAX;
	failure.validated_page_reads = usize::MAX;
	failure.read_windows = usize::MAX;
	failure.retained_stdout_bytes = usize::MAX;
	failure.retained_stderr_bytes = usize::MAX;
	failure.pages = (0..4)
		.map(|_| diagnostic::PageFailure {
			stage: Stage::InitialPublication,
			cause: Cause::PublicationChanged,
			window: usize::MAX,
			index: usize::MAX,
			stdout_offset: u64::MAX,
			stderr_offset: u64::MAX,
			limit: u64::MAX,
			elapsed: Duration::MAX,
		})
		.collect();
	let status = json!({"job_id":JOB,"state":"failed","exit_code":i32::MIN,
		"at_unix_ms":u64::MAX,"launch_error":PRIVATE_ERROR,
		"terminal_publication_protocol":1,"terminal_publication_confirmed":true,
		"output_complete":false,"output_durable":false});
	let error = diagnostic::retain_owner_report(failure.into(), &status, JOB);
	assert!(!format!("{:?}", error.downcast_ref::<Failure>().unwrap()).contains(PRIVATE_ERROR));
	let public = observation_failure_diagnostic(&error);
	assert!(public.contains("owner_reported_failure"));
	assert!(public.is_ascii());
	// Leaves room for HIA guidance in a conservative 2048-character message,
	// without truncating any failure in the four-page window.
	assert!(public.len() <= 1800, "{}", public.len());
	assert!(!public.contains(PRIVATE_ERROR));
	let forged_text = anyhow!("deadline timeout expired {PRIVATE_ERROR}");
	assert_eq!(Cause::transport(&forged_text), Cause::Unavailable);
}

#[tokio::test]
async fn reported_launch_failure_keeps_authentication_refusal_without_extra_reads() {
	let (result, calls, _) = fixture(Case::InitialFailedPublication).await;
	let error = result.err().unwrap();
	let failure = error.downcast_ref::<Failure>().unwrap();
	assert_eq!(
		(failure.stage, failure.cause),
		(Stage::InitialPublication, Cause::PublicationInvalid)
	);
	let public = observation_failure_diagnostic(&error);
	assert!(public.contains("owner_reported_failure exit_code=127"));
	assert!(public.contains("launch_error_recorded=true"));
	assert!(public.contains("publication_confirmed=Some(true)"));
	assert!(public.contains("output_durable=None"));
	assert!(!public.contains(PRIVATE_ERROR));
	assert!(!public.contains(JOB));
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 1);
	assert!(calls.pages.lock().unwrap().is_empty());
}

#[tokio::test]
async fn mismatched_status_cannot_supply_owner_failure_diagnostics() {
	let (result, calls, _) = fixture(Case::InitialFailedWrongJob).await;
	let error = result.err().unwrap();
	let failure = error.downcast_ref::<Failure>().unwrap();
	assert_eq!(
		(failure.stage, failure.cause),
		(Stage::InitialPublication, Cause::PublicationInvalid)
	);
	assert!(!observation_failure_diagnostic(&error).contains("owner_reported_failure"));
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 1);
	assert!(calls.pages.lock().unwrap().is_empty());
}

#[tokio::test]
async fn final_failure_report_comes_from_the_refused_final_observation() {
	let (result, calls, _) = fixture(Case::FinalFailedPublication).await;
	let error = result.err().unwrap();
	let failure = error.downcast_ref::<Failure>().unwrap();
	assert_eq!(
		(failure.stage, failure.cause),
		(Stage::FinalPublication, Cause::PublicationInvalid)
	);
	assert!(
		observation_failure_diagnostic(&error).contains("owner_reported_failure exit_code=127")
	);
	assert_eq!(failure.retained_stdout_bytes, ORIGINAL_BYTES);
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 2);
	assert_eq!(calls.pages.lock().unwrap().len(), 5);
}

#[tokio::test]
async fn authenticated_failure_remains_failed_and_preserves_the_original_read_count() {
	let (result, calls, original) = fixture(Case::CompleteFailure).await;
	let output = result.unwrap().unwrap();
	assert!(output.matches_request(&original).unwrap());
	assert_eq!(output.outcome(), NativeJobOutcome::Failed);
	assert_eq!(output.exit_code(), 127);
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 2);
	assert_eq!(calls.pages.lock().unwrap().len(), 5);
}

#[test]
fn owner_failure_diagnostics_retain_only_closed_typed_fields() {
	let status = json!({"job_id":JOB,"state":"failed","exit_code":127,
		"at_unix_ms":123_u64,"launch_error":PRIVATE_ERROR,
		"terminal_publication_protocol":1,"terminal_publication_confirmed":true,
		"output_complete":true,"output_durable":false});
	let render = |status: &Value| {
		let error = Failure::new(
			Stage::InitialPublication,
			Cause::PublicationInvalid,
			anyhow!(PRIVATE_ERROR),
		);
		let error = diagnostic::retain_owner_report(error.into(), status, JOB);
		let public = observation_failure_diagnostic(&error);
		assert!(!format!("{:?}", error.downcast_ref::<Failure>().unwrap()).contains(PRIVATE_ERROR));
		assert!(!public.contains(PRIVATE_ERROR));
		assert!(!public.contains(JOB));
		public
	};
	assert!(render(&status).contains("at_unix_ms=Some(123)"));
	for (field, value) in [
		("job_id", json!("other-original")),
		("state", json!("succeeded")),
		("exit_code", json!(i64::MAX)),
		("exit_code", json!("127")),
	] {
		let mut changed = status.clone();
		changed[field] = value;
		assert!(!render(&changed).contains("owner_reported_failure"));
	}
	let mut changed = status.clone();
	changed["launch_error"] = json!({"private":PRIVATE_ERROR});
	changed["at_unix_ms"] = json!(PRIVATE_ERROR);
	changed["output_complete"] = json!(PRIVATE_ERROR);
	let public = render(&changed);
	assert!(public.contains("launch_error_recorded=false"));
	assert!(public.contains("at_unix_ms=None"));
	assert!(public.contains("output_complete=None"));
}
