// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bound terminal-domain routing over the original native observation seam.
//!
//! These are synthetic owner/publication fixtures, not installed Worker or
//! kernel-quiescence qualifications. The real observer validates all original
//! request fields, complete pages and a separate final publication. No launch,
//! cancellation, lease write or replacement-key callback exists in this seam.

use super::*;
use crate::mcp::runtime::{
	hia_release_binding::ReleaseVersion,
	hia_release_ledger,
	hia_release_owner::FrozenOwner,
	hia_release_selection::connected,
	hia_release_terminal_profile::{self as terminal, Capture, Manifest, OperatorProfile, Profile},
	HostConfig,
};
use crate::native::{NativeJobOutcome, NativeTerminalOutput};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct ObservationCalls {
	lookups: AtomicUsize,
	pages: Mutex<Vec<(String, String, u64, u64)>>,
}

#[derive(Clone, Copy, Debug)]
enum FinalChange {
	None,
	Nonce,
	Job,
	Incomplete,
}

fn terminal_fixture() -> Capture {
	let row = |name: &str, digest: &str| hia_release_ledger::PinnedFile {
		path: format!("/srv/terminal/{name}"),
		sha256: digest.into(),
	};
	let manifest = Manifest {
		schema: terminal::MANIFEST_SCHEMA.into(),
		profile: Profile::SameBootDevelopmentV1,
		compiler_sha256: terminal::COMPILER_IMAGE_SHA256.into(),
		policy_source: row("source.hepta", terminal::POLICY_SOURCE_SHA256),
		policy_image: row("policy.image.bin", terminal::POLICY_IMAGE_SHA256),
		compiler_input: row("policy.input.bin", terminal::POLICY_SOURCE_SHA256),
		compiler_output: row("policy.output.bin", &"a".repeat(64)),
		compiler_receipt: row("policy.receipt.json", &"b".repeat(64)),
		manager_installation: None,
		cold_qualified: false,
		whole_stack_closure: false,
	};
	let manifest_json = String::from_utf8(
		crate::mcp::hia_worker_release::canonical_lf(&serde_json::to_value(manifest).unwrap())
			.unwrap(),
	)
	.unwrap();
	let captured = Capture {
		selection: OperatorProfile {
			profile: Profile::SameBootDevelopmentV1,
			manifest: "/srv/terminal/manifest.json".into(),
			manifest_sha256: sha256(manifest_json.as_bytes()),
		},
		manifest_json,
	};
	captured.configuration().unwrap();
	captured
}

fn selected_owner(
	connected_protocol: bool,
	terminal_selected: bool,
) -> (RuntimeConfig, FrozenOwner) {
	let (mut config, _, _) = crate::mcp::hia_worker_release::tests::fixture();
	let mut owner = hia_release_ledger::tests::owner();
	config.hia_worker = Some(owner.prepared.profile.clone());
	if terminal_selected {
		owner.terminal = Some(terminal_fixture());
	}
	if connected_protocol {
		owner.execution_protocol = connected::first_admission(owner.terminal.as_ref()).unwrap();
		assert!(owner.execution_protocol.is_some());
	}
	owner.validate().unwrap();
	owner
		.observe_retained(&owner.tool, &owner.transport_arguments, &config)
		.unwrap();
	(config, owner)
}

fn selected_adopt_owner(
	connected_protocol: bool,
	terminal_selected: bool,
) -> (RuntimeConfig, FrozenOwner) {
	let (config, mut owner) = selected_owner(connected_protocol, terminal_selected);
	let (request, _) = version_transition_report("hia_adopt", "0", "0", "1", "1");
	let arguments = request.worker.arguments;
	owner.tool = "hia_adopt".into();
	owner.transport_arguments = arguments.clone();
	owner.prepared =
		prepare_request(&config, &owner.tool, arguments, Path::new("/controller")).unwrap();
	owner.owner_key = owner.prepared.params.idempotency_key.clone().unwrap();
	owner.validate().unwrap();
	(config, owner)
}

fn domain_report(owner: &FrozenOwner, completed: bool) -> Value {
	let mut report = rejected_report(&owner.prepared);
	if let Some(pin) = &owner.prepared.profile.native_helpers_sha256 {
		report["native_helpers_sha256"] = json!(pin);
	}
	if completed {
		assert_eq!(owner.tool, "hia_artifact");
		report["response"] = json!({
			"contract_version":hia_contract::CONTRACT_VERSION,
			"request_id":format!("hia_{}", owner.prepared.worker.request_sha256),
			"status":"completed",
			"result":{
				"artifact":{"id":"recorded","sha256":"a".repeat(64),"uri":"hia://artifacts/recorded"},
				"byte_length":"14","content_admitted_as_program":false,
				"execution_authority_granted":false
			}
		});
	}
	report
}

fn original_envelope(owner: &FrozenOwner, host: &HostConfig, stdout: &[u8], state: &str) -> Value {
	let params = &owner.prepared.params;
	let exit = match state {
		"failed" => 1,
		"cancelled" => -15,
		"timed_out" => -9,
		_ => 0,
	};
	let mut envelope = json!({
		"observation_only":true,"reused":true,"retried_launch":false,"launch":null,
		"job":{
			"id":owner.job_id,"host":params.host,"idempotency_key":params.idempotency_key,
			"request_digest":crate::mcp::runtime::jobs::request_digest(params).unwrap(),
			"ssh_target":host.ssh_target,
			"remote_job_dir":format!("{}/jobs/{}",host.remote_state_dir.trim_end_matches('/'),owner.job_id),
			"execution_mode":host.execution_mode,"executable":params.executable,
			"args":params.args,"cwd":params.cwd,"env_keys":params.env.keys().collect::<Vec<_>>()
		},
		"status":{
			"job_id":owner.job_id,"state":state,"exit_code":exit,
			"launch_nonce":"ac50f92801e2dac54c9bd528ce2a8ee1","at_unix_ms":1794050434735_u64,
			"cancelled":state=="cancelled","timed_out":state=="timed_out",
			"terminal_publication_protocol":1,"terminal_publication_confirmed":true,
			"output_complete":true,"output_durable":true,
			"log_bytes":{"stdout":{"seen":stdout.len(),"stored":stdout.len()},"stderr":{"seen":0,"stored":0}},
			"log_errors":{"stdout":null,"stderr":null},
			"log_synced":{"stdout":true,"stderr":true},
			"log_truncated":{"stdout":false,"stderr":false}
		}
	});
	if let Some(protocol) = &owner.execution_protocol {
		envelope["job"]["hia_worker_execution_protocol"] = serde_json::to_value(protocol).unwrap();
	}
	if state == "unknown" {
		envelope["status"]["outcome"] = json!("unknown");
	}
	envelope
}

async fn read_original(
	owner: &FrozenOwner,
	host: &HostConfig,
	stdout: Vec<u8>,
	envelope: &Value,
	change: FinalChange,
) -> (Result<Option<NativeTerminalOutput>>, Arc<ObservationCalls>) {
	let original = &owner.prepared.params;
	let exact = serde_json::to_vec(original).unwrap();
	let calls = Arc::new(ObservationCalls::default());
	let bytes = Arc::new(stdout);
	let observe = |params: ProcessStartParams| {
		assert_eq!(serde_json::to_vec(&params).unwrap(), exact);
		assert_eq!(calls.lookups.fetch_add(1, Ordering::SeqCst), 0);
		let mut final_envelope = envelope.clone();
		match change {
			FinalChange::None => {}
			FinalChange::Nonce => final_envelope["status"]["launch_nonce"] = json!("b".repeat(32)),
			FinalChange::Job => {
				final_envelope["job"]["id"] = json!("replacement-job");
				final_envelope["job"]["remote_job_dir"] =
					json!(format!("{}/jobs/replacement-job", host.remote_state_dir));
			}
			FinalChange::Incomplete => {
				final_envelope["status"]["output_complete"] = json!(false);
			}
		}
		async move { Ok(Some(final_envelope.to_string())) }
	};
	let read = |params: crate::mcp::runtime::jobs::ProcessReadParams| {
		assert_eq!(params.host, original.host);
		assert_eq!(params.job_id, owner.job_id);
		calls.pages.lock().unwrap().push((
			params.host.clone(),
			params.job_id.clone(),
			params.stdout_offset.unwrap(),
			params.stderr_offset.unwrap(),
		));
		let bytes = bytes.clone();
		async move {
			let part = |data: &[u8], offset: u64| {
				let start = usize::try_from(offset).unwrap();
				let end = (start + usize::try_from(params.limit.unwrap()).unwrap()).min(data.len());
				let hex: String = data[start..end]
					.iter()
					.map(|byte| format!("{byte:02x}"))
					.collect();
				json!({"offset":start,"next_offset":end,"size":data.len(),"eof":end==data.len(),"bytes_hex":hex})
			};
			Ok(json!({
				"job_id":params.job_id,
				"stdout":part(&bytes,params.stdout_offset.unwrap()),
				"stderr":part(&[],params.stderr_offset.unwrap())
			})
			.to_string())
		}
	};
	let observed = crate::native::observe_terminal_output_with_initial(
		original,
		MAX_WORKER_BYTES,
		Some(envelope),
		|| Ok(host),
		observe,
		read,
	)
	.await;
	(observed, calls)
}

async fn classify_fixture(
	config: &RuntimeConfig,
	owner: &FrozenOwner,
	bytes: Vec<u8>,
	state: &str,
	change: FinalChange,
) -> (BoundWorkerObservation, Arc<ObservationCalls>) {
	let contract = owner
		.observe_retained(&owner.tool, &owner.transport_arguments, config)
		.unwrap();
	let host = config.host(&owner.prepared.params.host).unwrap();
	let envelope = original_envelope(owner, host, &bytes, state);
	bind_frozen_observation(owner, &envelope).unwrap();
	let operation = operation(&owner.prepared, &envelope).unwrap();
	let (output, calls) = read_original(owner, host, bytes, &envelope, change).await;
	let classified = classify_original_worker_observation(
		contract,
		&owner.prepared,
		operation,
		&envelope,
		output,
	)
	.unwrap();
	(classified, calls)
}

fn no_normal_consumer(observed: &BoundWorkerObservation) {
	assert_eq!(
		observed.terminal_consumer(ContractView::current(), false),
		None
	);
	assert_eq!(
		observed.terminal_consumer(ContractView::current(), true),
		Some(true)
	);
	assert_eq!(
		terminal::terminal_route(
			ReleaseVersion::LegacyV1,
			Some(Profile::SameBootDevelopmentV1),
			true,
		)
		.unwrap(),
		terminal::TerminalRoute::FailureCustody
	);
}

#[tokio::test]
async fn selected_valid_rejection_routes_only_the_same_original_lease_to_a_normal_terminal() {
	for connected_protocol in [false, true] {
		for terminal_selected in [false, true] {
			let (config, owner) = selected_adopt_owner(connected_protocol, terminal_selected);
			let original = serde_json::to_vec(&owner).unwrap();
			let lease = serde_json::to_value(hia_release_ledger::request(&owner).unwrap()).unwrap();
			let report = domain_report(&owner, false);
			for _ in 0..2 {
				let (observed, calls) = classify_fixture(
					&config,
					&owner,
					serde_json::to_vec(&report).unwrap(),
					"succeeded",
					FinalChange::None,
				)
				.await;
				assert!(matches!(
					&observed,
					BoundWorkerObservation::TerminalReport(_)
				));
				let route = observed.terminal_consumer(ContractView::current(), terminal_selected);
				assert_eq!(route, Some(false));
				assert_eq!(
					terminal::terminal_route(
						ReleaseVersion::LegacyV1,
						owner
							.terminal
							.as_ref()
							.map(|capture| capture.selection.profile),
						route.unwrap(),
					)
					.unwrap(),
					terminal::TerminalRoute::Normal
				);
				assert_eq!(observed.into_response(), report["response"]);
				assert_eq!(calls.lookups.load(Ordering::SeqCst), 1);
				assert_eq!(calls.pages.lock().unwrap().len(), 1);
				assert_eq!(serde_json::to_vec(&owner).unwrap(), original);
				assert_eq!(
					serde_json::to_value(hia_release_ledger::request(&owner).unwrap()).unwrap(),
					lease
				);
			}
		}
	}
}

#[tokio::test]
async fn selected_completed_report_preserves_the_original_normal_consumer_in_both_protocols() {
	for connected_protocol in [false, true] {
		for terminal_selected in [false, true] {
			let (config, owner) = selected_owner(connected_protocol, terminal_selected);
			let report = domain_report(&owner, true);
			let (observed, _) = classify_fixture(
				&config,
				&owner,
				serde_json::to_vec(&report).unwrap(),
				"succeeded",
				FinalChange::None,
			)
			.await;
			assert_eq!(
				observed.terminal_consumer(ContractView::current(), terminal_selected),
				Some(false)
			);
			assert_eq!(observed.into_response(), report["response"]);
		}
	}
}

#[tokio::test]
async fn selected_rejected_old_key_survives_a_new_selected_manifest_and_revoked_launch_policy() {
	for connected_protocol in [false, true] {
		for terminal_selected in [false, true] {
			let (mut config, owner) = selected_adopt_owner(connected_protocol, terminal_selected);
			let before = serde_json::to_vec(&owner).unwrap();
			let lease = serde_json::to_value(hia_release_ledger::request(&owner).unwrap()).unwrap();
			let selected = config.hia_worker.as_mut().unwrap();
			selected.worker_release_manifest = Some("/removed/new-release/subject.json".into());
			selected.worker_release_sha256 = Some("9".repeat(64));
			selected.python_executable = "/removed/new-release/entry".into();
			config.hosts.get_mut("worker").unwrap().allow_execute = false;
			config.hosts.get_mut("worker").unwrap().allow_write = false;
			let report = domain_report(&owner, false);
			let (observed, _) = classify_fixture(
				&config,
				&owner,
				serde_json::to_vec(&report).unwrap(),
				"succeeded",
				FinalChange::None,
			)
			.await;
			assert_eq!(
				observed.terminal_consumer(ContractView::current(), terminal_selected),
				Some(false)
			);
			assert_eq!(observed.into_response(), report["response"]);
			assert_eq!(serde_json::to_vec(&owner).unwrap(), before);
			assert_eq!(
				serde_json::to_value(hia_release_ledger::request(&owner).unwrap()).unwrap(),
				lease
			);
			let mut changed = owner.transport_arguments.clone();
			changed["expected_current"]["epoch"] = json!("2");
			assert!(owner
				.observe_retained(&owner.tool, &changed, &config)
				.is_err());
		}
	}
}

#[tokio::test]
async fn selected_unknown_domain_rejections_remain_unknown_and_never_select_normal_consumption() {
	for code in ["E_HIA_REQUEST_UNKNOWN", "E_HIA_TERMINATION_UNKNOWN"] {
		let (config, owner) = selected_adopt_owner(true, true);
		let mut report = domain_report(&owner, false);
		report["response"]["error"]["code"] = json!(code);
		let (observed, _) = classify_fixture(
			&config,
			&owner,
			serde_json::to_vec(&report).unwrap(),
			"succeeded",
			FinalChange::None,
		)
		.await;
		no_normal_consumer(&observed);
		let response = observed.into_response();
		assert_eq!(response["status"], "unknown");
		assert_eq!(response["error"]["code"], "HIA_REQUEST_UNKNOWN");
		assert_eq!(response["operation"], retained_operation(&owner));
	}
}

#[tokio::test]
async fn selected_physical_failures_cannot_promote_a_valid_rejected_stdout_to_normal_consumption() {
	for connected_protocol in [false, true] {
		for state in ["failed", "cancelled", "timed_out"] {
			let (config, owner) = selected_adopt_owner(connected_protocol, true);
			let report = domain_report(&owner, false);
			let (observed, _) = classify_fixture(
				&config,
				&owner,
				serde_json::to_vec(&report).unwrap(),
				state,
				FinalChange::None,
			)
			.await;
			no_normal_consumer(&observed);
			let response = observed.into_response();
			assert_eq!(response["status"], "unknown");
			assert_eq!(response["error"]["code"], "HIA_WORKER_TERMINATED");
			assert_eq!(response["operation"], retained_operation(&owner));
		}
	}
}

#[tokio::test]
async fn selected_running_original_keeps_accepted_without_reading_or_consuming_its_report_bytes() {
	let (config, owner) = selected_owner(true, true);
	let bytes = serde_json::to_vec(&domain_report(&owner, false)).unwrap();
	let (observed, calls) =
		classify_fixture(&config, &owner, bytes, "running", FinalChange::None).await;
	no_normal_consumer(&observed);
	let response = observed.into_response();
	assert_eq!(response["status"], "accepted");
	assert_eq!(response["operation"], retained_operation(&owner));
	assert!(calls.pages.lock().unwrap().is_empty());
}

#[tokio::test]
async fn selected_unknown_original_keeps_its_existing_key_without_reading_a_claimed_rejection() {
	let (config, owner) = selected_owner(false, false);
	let before = serde_json::to_vec(&owner).unwrap();
	let bytes = serde_json::to_vec(&domain_report(&owner, false)).unwrap();
	let (observed, calls) =
		classify_fixture(&config, &owner, bytes, "unknown", FinalChange::None).await;
	no_normal_consumer(&observed);
	let response = observed.into_response();
	assert_eq!(response["status"], "unknown");
	assert_eq!(response["error"]["code"], "HIA_OPERATION_UNKNOWN");
	assert_eq!(response["operation"], retained_operation(&owner));
	assert!(calls.pages.lock().unwrap().is_empty());
	assert_eq!(serde_json::to_vec(&owner).unwrap(), before);
}

#[tokio::test]
async fn selected_corrupt_complete_report_cannot_mint_a_terminal_domain_classification() {
	let (config, owner) = selected_owner(true, true);
	let valid = domain_report(&owner, false);
	for field in [
		"schema",
		"tool",
		"request_sha256",
		"profile_sha256",
		"catalog_sha256",
		"worker_sha256",
		"backend_sha256",
		"native_helpers_sha256",
		"complete",
		"unknown",
	] {
		let mut report = valid.clone();
		report[field] = match field {
			"complete" => json!(false),
			"unknown" => json!(true),
			_ => json!("wrong"),
		};
		let (observed, _) = classify_fixture(
			&config,
			&owner,
			serde_json::to_vec(&report).unwrap(),
			"succeeded",
			FinalChange::None,
		)
		.await;
		no_normal_consumer(&observed);
		let response = observed.into_response();
		assert_eq!(response["status"], "unknown", "{field}");
		assert_eq!(response["error"]["code"], "HIA_REPORT_INVALID", "{field}");
		assert_eq!(response["operation"], retained_operation(&owner));
	}
	for bytes in [Vec::new(), b"{".to_vec(), b"{\"complete\":true}".to_vec()] {
		let (observed, _) =
			classify_fixture(&config, &owner, bytes, "succeeded", FinalChange::None).await;
		no_normal_consumer(&observed);
		assert_eq!(
			observed.into_response()["error"]["code"],
			"HIA_REPORT_INVALID"
		);
	}
}

#[tokio::test]
async fn selected_nonzero_exit_cannot_be_a_succeeded_native_witness_even_with_a_valid_report() {
	let (config, owner) = selected_owner(true, true);
	let host = config.host(&owner.prepared.params.host).unwrap();
	let bytes = serde_json::to_vec(&domain_report(&owner, false)).unwrap();
	let mut raw = original_envelope(&owner, host, &bytes, "succeeded");
	raw["status"]["exit_code"] = json!(1);
	bind_frozen_observation(&owner, &raw).unwrap();
	let (output, calls) = read_original(&owner, host, bytes, &raw, FinalChange::None).await;
	assert!(output.is_err());
	assert!(calls.pages.lock().unwrap().is_empty());
	let observed = classify_original_worker_observation(
		ContractView::current(),
		&owner.prepared,
		operation(&owner.prepared, &raw).unwrap(),
		&raw,
		output,
	)
	.unwrap();
	no_normal_consumer(&observed);
	assert_eq!(
		observed.into_response()["error"]["code"],
		"HIA_OBSERVATION_UNAVAILABLE"
	);
}

#[tokio::test]
async fn selected_native_output_is_not_transferable_to_a_changed_payload_key_or_job() {
	let (config, owner) = selected_owner(true, true);
	let host = config.host(&owner.prepared.params.host).unwrap();
	for change in ["payload", "key", "job"] {
		let bytes = serde_json::to_vec(&domain_report(&owner, false)).unwrap();
		let raw = original_envelope(&owner, host, &bytes, "succeeded");
		let (output, _) = read_original(&owner, host, bytes, &raw, FinalChange::None).await;
		let output = output.unwrap().unwrap();
		assert_eq!(output.outcome(), NativeJobOutcome::Succeeded);
		assert_eq!(output.exit_code(), 0);
		let mut prepared = owner.prepared.clone();
		let mut original = operation(&prepared, &raw).unwrap();
		if change == "job" {
			original["job_id"] = json!("replacement-job");
		} else {
			let mut args = owner.transport_arguments.clone();
			if change == "payload" {
				args["source"]["text"] = json!("changed bytes");
			} else {
				args["request_key"] = json!("replacement-key");
			}
			prepared =
				prepare_request(&config, &owner.tool, args, Path::new("/controller")).unwrap();
		}
		let observed =
			classify_original_worker_output(ContractView::current(), &prepared, original, output)
				.unwrap();
		no_normal_consumer(&observed);
		assert_eq!(
			observed.into_response()["error"]["code"],
			"HIA_OWNER_BINDING_MISMATCH"
		);
	}
}

#[tokio::test]
async fn selected_final_publication_changes_keep_the_original_job_unconfirmed() {
	for change in [
		FinalChange::Nonce,
		FinalChange::Job,
		FinalChange::Incomplete,
	] {
		let (config, owner) = selected_owner(true, true);
		let before = serde_json::to_vec(&owner).unwrap();
		let bytes = serde_json::to_vec(&domain_report(&owner, false)).unwrap();
		let (observed, calls) = classify_fixture(&config, &owner, bytes, "succeeded", change).await;
		no_normal_consumer(&observed);
		let response = observed.into_response();
		assert_eq!(response["status"], "unknown", "{change:?}");
		assert_eq!(response["error"]["code"], "HIA_OBSERVATION_UNAVAILABLE");
		assert_eq!(response["operation"], retained_operation(&owner));
		assert_eq!(calls.lookups.load(Ordering::SeqCst), 1);
		assert_eq!(serde_json::to_vec(&owner).unwrap(), before);
	}
}

#[test]
fn selected_frozen_protocol_or_job_change_is_rejected_before_terminal_observation() {
	for connected_protocol in [false, true] {
		let (config, owner) = selected_owner(connected_protocol, true);
		let host = config.host(&owner.prepared.params.host).unwrap();
		let original = original_envelope(&owner, host, &[], "succeeded");
		bind_frozen_observation(&owner, &original).unwrap();
		for change in ["job", "protocol", "null", "native_read"] {
			let mut raw = original.clone();
			match change {
				"job" => raw["job"]["id"] = json!("replacement-job"),
				"protocol" => {
					if connected_protocol {
						raw["job"]
							.as_object_mut()
							.unwrap()
							.remove("hia_worker_execution_protocol");
					} else {
						raw["job"]["hia_worker_execution_protocol"] = serde_json::to_value(
							connected::first_admission(None).unwrap().unwrap(),
						)
						.unwrap();
					}
				}
				"null" => raw["job"]["hia_worker_execution_protocol"] = Value::Null,
				"native_read" => raw["job"]["hia_native_read_execution_protocol"] = json!({}),
				_ => unreachable!(),
			}
			assert!(
				bind_frozen_observation(&owner, &raw).is_err(),
				"{connected_protocol}/{change}"
			);
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[tokio::test]
async fn selected_retained_rejected_and_completed_reports_remain_observation_only() {
	for catalog in [
		hia_contract::RETAINED_EF881_SHA256,
		hia_contract::RETAINED_28673_SHA256,
	] {
		let (config, owner) = retained_tests::fixture_with_catalog(
			Path::new("/synthetic/controller"),
			"payload",
			catalog,
		);
		let contract = owner.validate_retained().unwrap();
		assert!(!contract.is_current());
		for completed in [false, true] {
			let report = domain_report(&owner, completed);
			let (observed, _) = classify_fixture(
				&config,
				&owner,
				serde_json::to_vec(&report).unwrap(),
				"succeeded",
				FinalChange::None,
			)
			.await;
			assert!(matches!(
				&observed,
				BoundWorkerObservation::TerminalReport(_)
			));
			assert_eq!(observed.terminal_consumer(contract, false), None);
			assert_eq!(observed.terminal_consumer(contract, true), None);
			assert_eq!(observed.into_response(), report["response"]);
		}
	}
}

#[tokio::test]
async fn selected_accepted_or_unknown_report_status_cannot_be_promoted_by_exit_zero() {
	let (config, owner) = selected_owner(true, true);
	for status in ["accepted", "unknown"] {
		let mut report = domain_report(&owner, false);
		report["response"]["status"] = json!(status);
		let (observed, _) = classify_fixture(
			&config,
			&owner,
			serde_json::to_vec(&report).unwrap(),
			"succeeded",
			FinalChange::None,
		)
		.await;
		no_normal_consumer(&observed);
		assert_eq!(
			observed.into_response()["error"]["code"],
			"HIA_REPORT_INVALID"
		);
	}
}

#[tokio::test]
async fn selected_outer_status_rejected_is_not_a_native_terminal_publication() {
	let (config, owner) = selected_owner(false, false);
	let bytes = serde_json::to_vec(&domain_report(&owner, false)).unwrap();
	let (observed, calls) =
		classify_fixture(&config, &owner, bytes, "rejected", FinalChange::None).await;
	no_normal_consumer(&observed);
	assert_eq!(observed.into_response()["status"], "accepted");
	assert!(calls.pages.lock().unwrap().is_empty());
}
