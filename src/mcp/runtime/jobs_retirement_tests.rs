// Copyright 2026 Muvon Un Limited
// Copyright 2026-2027 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Entry/ACK and frozen-profile controls; real original-launch races run separately.
use super::*;

fn original() -> JobRecord {
	serde_json::from_value(json!({
		"id":"original", "host":"fixture", "ssh_target":"never-connect.invalid",
		"unit":"hepta-runtime-job-original", "remote_job_dir":"/private/state/jobs/original",
		"execution_mode":"operator", "system_jobctl":false,
		"executable":"/usr/bin/false", "args":[], "cwd":null, "env_keys":[],
		"created_unix_ms":1, "idempotency_key":"original-key", "request_fingerprint":1,
		"request_digest":"a".repeat(64), "launch_state":"launch_unknown",
		"launch_error":"Remote launch outcome unavailable"
	}))
	.unwrap()
}

fn params() -> ProcessRetireUnobservedParams {
	ProcessRetireUnobservedParams {
		host: "fixture".into(),
		job_id: "original".into(),
		expected_request_digest: "a".repeat(64),
		acknowledge_historical_unknown: true,
	}
}

fn ack() -> Value {
	json!({
		"schema":"hepta.process-retire-unobserved-result.v1",
		"job_id":"original", "job_dir":"/private/state/jobs/original",
		"unit":"hepta-runtime-job-original", "request_digest":"a".repeat(64),
		"state":"retired_unobserved", "historical_execution_outcome":"unknown",
		"future_original_launch_fenced":true, "current_process_quiescence_verified":false,
		"business_effects_reverted":false, "original_request_must_not_be_replayed":true,
		"retirement_publication_confirmed":true, "reused_retirement":true,
		"fence_sha256":"b".repeat(64), "fence_bytes":1000,
		"created_unix_ms":1000, "retirement_observed_unix_ms":1001,
		"old_start_helper_sha256":"b4a01e3fb1f7f24b174948d804dab7857e339900d36f29436e1023750166c2ec",
		"directory_identity":{"device":1,"inode":2,"uid":1000},
		"launch_lock_identity":{"device":1,"inode":3,"uid":1000}
	})
}

fn qualified_ack() -> Value {
	let mut value = ack();
	value
		.as_object_mut()
		.unwrap()
		.remove("old_start_helper_sha256");
	value["schema"] = json!("hepta.process-retire-unobserved-result.v2");
	value["retirement_profile"] = json!(RETIREMENT_CURRENT_PROFILE);
	value["qualified_current_start_helper_sha256"] = json!(RETIREMENT_CURRENT_START_SHA256);
	value["qualified_legacy_start_helper_sha256"] = json!(RETIREMENT_LEGACY_START_SHA256);
	value["qualified_current_start_closure_sha256"] = json!(RETIREMENT_CURRENT_CLOSURE_SHA256);
	value
}

#[test]
fn retirement_requires_exact_original_operator_unknown_and_explicit_ack() {
	validate_retirement_authorization(&original(), &params()).unwrap();
	for state in [
		"pending",
		"launched",
		"launch_failed",
		"cancelled",
		"retired_unobserved",
	] {
		let mut record = original();
		record.launch_state = state.into();
		assert!(validate_retirement_authorization(&record, &params()).is_err());
	}
	let mut record = original();
	record.system_jobctl = true;
	assert!(validate_retirement_authorization(&record, &params()).is_err());
	let mut record = original();
	record.execution_mode = ExecutionMode::Isolated;
	assert!(validate_retirement_authorization(&record, &params()).is_err());
	let mut record = original();
	record.request_digest = None;
	assert!(validate_retirement_authorization(&record, &params()).is_err());
	let mut p = params();
	p.acknowledge_historical_unknown = false;
	assert!(validate_retirement_authorization(&original(), &p).is_err());
	let mut p = params();
	p.expected_request_digest = "b".repeat(64);
	assert!(validate_retirement_authorization(&original(), &p).is_err());
	let mut p = params();
	p.job_id = "another".into();
	assert!(validate_retirement_authorization(&original(), &p).is_err());
	let mut p = params();
	p.host = "another".into();
	assert!(validate_retirement_authorization(&original(), &p).is_err());
}

#[test]
fn retirement_ack_preserves_original_record_and_unknown_history() {
	let record = original();
	let before = serde_json::to_vec(&record).unwrap();
	assert_eq!(retain_retirement_outcome(&record, Ok(ack())), ack());
	for reused in [false, true] {
		let mut value = qualified_ack();
		value["reused_retirement"] = json!(reused);
		let retained = retain_retirement_outcome(&record, Ok(value.clone()));
		assert_eq!(retained, value);
		assert_eq!(retained["historical_execution_outcome"], "unknown");
		assert_eq!(retained["current_process_quiescence_verified"], false);
		assert!(retained.get("exit_code").is_none());
	}
	// Current management creates v2 only. A v1 ACK must describe re-sync of
	// an existing original fence, never a newly minted historical profile.
	let mut fresh_legacy = ack();
	fresh_legacy["reused_retirement"] = json!(false);
	assert_eq!(
		retain_retirement_outcome(&record, Ok(fresh_legacy))["state"],
		"retirement_unknown"
	);
	assert_eq!(serde_json::to_vec(&record).unwrap(), before);
}

#[test]
fn retirement_previous_v2_ack_requires_existing_fence_and_keeps_qualified_identity() {
	let record = original();
	let mut value = qualified_ack();
	value["qualified_current_start_helper_sha256"] = json!(RETIREMENT_PREVIOUS_START_SHA256);
	value["qualified_current_start_closure_sha256"] = json!(RETIREMENT_PREVIOUS_CLOSURE_SHA256);
	value["reused_retirement"] = json!(true);
	assert_eq!(retain_retirement_outcome(&record, Ok(value.clone())), value);
	value["reused_retirement"] = json!(false);
	assert_eq!(
		retain_retirement_outcome(&record, Ok(value.clone()))["state"],
		"retirement_unknown"
	);
	value["reused_retirement"] = json!(true);
	for (key, replacement) in [
		(
			"qualified_current_start_helper_sha256",
			json!(RETIREMENT_CURRENT_START_SHA256),
		),
		(
			"qualified_current_start_closure_sha256",
			json!(RETIREMENT_CURRENT_CLOSURE_SHA256),
		),
	] {
		let mut mixed = value.clone();
		mixed[key] = replacement;
		assert_eq!(
			retain_retirement_outcome(&record, Ok(mixed))["state"],
			"retirement_unknown",
			"{key}"
		);
	}
}

#[test]
fn retirement_retained_transport_v2_ack_only_resyncs_the_exact_original_fence() {
	let record = original();
	let mut value = qualified_ack();
	value["qualified_current_start_helper_sha256"] = json!(RETIREMENT_RETAINED_START_SHA256);
	value["qualified_current_start_closure_sha256"] = json!(RETIREMENT_RETAINED_CLOSURE_SHA256);
	value["reused_retirement"] = json!(true);
	assert_eq!(retain_retirement_outcome(&record, Ok(value.clone())), value);
	value["reused_retirement"] = json!(false);
	assert_eq!(
		retain_retirement_outcome(&record, Ok(value.clone()))["state"],
		"retirement_unknown"
	);
	value["reused_retirement"] = json!(true);
	value["qualified_current_start_helper_sha256"] = json!(RETIREMENT_PREVIOUS_START_SHA256);
	assert_eq!(
		retain_retirement_outcome(&record, Ok(value))["state"],
		"retirement_unknown"
	);
}

#[test]
fn retirement_pre_diagnostic_v2_ack_only_resyncs_the_exact_original_fence() {
	let record = original();
	let mut value = qualified_ack();
	value["qualified_current_start_helper_sha256"] = json!(RETIREMENT_PRE_DIAGNOSTIC_START_SHA256);
	value["qualified_current_start_closure_sha256"] =
		json!(RETIREMENT_PRE_DIAGNOSTIC_CLOSURE_SHA256);
	value["reused_retirement"] = json!(true);
	assert_eq!(retain_retirement_outcome(&record, Ok(value.clone())), value);
	value["reused_retirement"] = json!(false);
	assert_eq!(
		retain_retirement_outcome(&record, Ok(value.clone()))["state"],
		"retirement_unknown"
	);
	value["reused_retirement"] = json!(true);
	for (key, replacement) in [
		(
			"qualified_current_start_helper_sha256",
			json!(RETIREMENT_CURRENT_START_SHA256),
		),
		(
			"qualified_current_start_closure_sha256",
			json!(RETIREMENT_CURRENT_CLOSURE_SHA256),
		),
	] {
		let mut mixed = value.clone();
		mixed[key] = replacement;
		assert_eq!(
			retain_retirement_outcome(&record, Ok(mixed))["state"],
			"retirement_unknown",
			"{key}"
		);
	}
}

#[test]
fn retirement_single_compiler_v2_ack_only_resyncs_the_exact_original_fence() {
	let record = original();
	let mut value = qualified_ack();
	value["qualified_current_start_helper_sha256"] = json!(RETIREMENT_SINGLE_COMPILER_START_SHA256);
	value["qualified_current_start_closure_sha256"] =
		json!(RETIREMENT_SINGLE_COMPILER_CLOSURE_SHA256);
	value["reused_retirement"] = json!(true);
	assert_eq!(retain_retirement_outcome(&record, Ok(value.clone())), value);
	value["reused_retirement"] = json!(false);
	assert_eq!(
		retain_retirement_outcome(&record, Ok(value.clone()))["state"],
		"retirement_unknown"
	);
	value["reused_retirement"] = json!(true);
	// The current and prior terminal-v2 source tuples share START bytes.
	// Mixed pairs must use genuinely different helper/closure identities.
	for (key, replacement) in [
		(
			"qualified_current_start_helper_sha256",
			json!(RETIREMENT_PREVIOUS_START_SHA256),
		),
		(
			"qualified_current_start_closure_sha256",
			json!(RETIREMENT_PREVIOUS_CLOSURE_SHA256),
		),
	] {
		let mut mixed = value.clone();
		mixed[key] = replacement;
		assert_eq!(
			retain_retirement_outcome(&record, Ok(mixed))["state"],
			"retirement_unknown",
			"{key}"
		);
	}
}

#[test]
fn retirement_pre_installed_v2_ack_only_resyncs_the_exact_original_fence() {
	let record = original();
	let before = serde_json::to_vec(&record).unwrap();
	let mut value = qualified_ack();
	value["qualified_current_start_helper_sha256"] = json!(RETIREMENT_PRE_INSTALLED_START_SHA256);
	value["qualified_current_start_closure_sha256"] =
		json!(RETIREMENT_PRE_INSTALLED_CLOSURE_SHA256);
	value["reused_retirement"] = json!(true);
	assert_eq!(retain_retirement_outcome(&record, Ok(value.clone())), value);
	value["reused_retirement"] = json!(false);
	assert_eq!(
		retain_retirement_outcome(&record, Ok(value.clone()))["state"],
		"retirement_unknown"
	);
	value["reused_retirement"] = json!(true);
	// These generations share START bytes. A mixed pair must actually differ.
	for (key, replacement) in [
		(
			"qualified_current_start_helper_sha256",
			json!(RETIREMENT_PREVIOUS_START_SHA256),
		),
		(
			"qualified_current_start_closure_sha256",
			json!(RETIREMENT_PREVIOUS_CLOSURE_SHA256),
		),
		("request_digest", json!("c".repeat(64))),
	] {
		let mut mixed = value.clone();
		mixed[key] = replacement;
		assert_eq!(
			retain_retirement_outcome(&record, Ok(mixed))["state"],
			"retirement_unknown",
			"{key}"
		);
	}
	assert_eq!(serde_json::to_vec(&record).unwrap(), before);
}

#[test]
fn retirement_malformed_false_and_foreign_acks_never_become_closed_publication() {
	let variants = [
		("job_id", json!("foreign")),
		("job_dir", json!("/foreign/jobs/original")),
		("unit", json!("foreign")),
		("request_digest", json!("c".repeat(64))),
		("state", json!("not_launched")),
		("historical_execution_outcome", json!("not_executed")),
		("future_original_launch_fenced", json!(false)),
		("retirement_publication_confirmed", json!(false)),
		("current_process_quiescence_verified", json!(true)),
		("business_effects_reverted", json!(true)),
		("original_request_must_not_be_replayed", json!(false)),
		("fence_bytes", json!(true)),
		("fence_bytes", json!(8193)),
		("fence_bytes", json!(1.0)),
		("fence_sha256", json!("bad")),
		("old_start_helper_sha256", json!("b".repeat(64))),
		("created_unix_ms", json!(0)),
		("retirement_observed_unix_ms", json!(999)),
		("extra", json!("unrecognized")),
	];
	for (key, value) in variants {
		let mut row = ack();
		row[key] = value;
		let retained = retain_retirement_outcome(&original(), Ok(row));
		assert_eq!(retained["state"], "retirement_unknown", "{key}");
		assert_eq!(retained["future_original_launch_fenced"], Value::Null);
		assert_eq!(retained["automatic_retry"], false);
	}
	for row in [Value::Null, json!(true), json!([]), json!("invalid")] {
		assert_eq!(
			retain_retirement_outcome(&original(), Ok(row))["state"],
			"retirement_unknown"
		);
	}
	let out = retain_retirement_outcome(
		&original(),
		Err(anyhow::anyhow!("secret transport diagnostic")),
	);
	assert!(!out.to_string().contains("secret"));
	assert_eq!(out["state"], "retirement_unknown");
}

#[test]
fn retirement_parameter_schema_refuses_extra_fields_and_nonboolean_ack() {
	let value = serde_json::to_value(params()).unwrap();
	let mut row = value.clone();
	row["acknowledge_historical_unknown"] = json!(1);
	assert!(serde_json::from_value::<ProcessRetireUnobservedParams>(row).is_err());
	let mut row = value.clone();
	row["job_dir"] = json!("/caller/chosen");
	assert!(serde_json::from_value::<ProcessRetireUnobservedParams>(row).is_err());
	let mut row = value;
	row.as_object_mut()
		.unwrap()
		.remove("acknowledge_historical_unknown");
	assert!(serde_json::from_value::<ProcessRetireUnobservedParams>(row).is_err());
}

#[test]
fn retirement_current_ack_refuses_mixed_profiles_wrong_pins_and_invented_history() {
	for (key, replacement) in [
		("schema", json!("hepta.process-retire-unobserved-result.v1")),
		("retirement_profile", json!("unqualified")),
		(
			"qualified_current_start_helper_sha256",
			json!(RETIREMENT_LEGACY_START_SHA256),
		),
		(
			"qualified_legacy_start_helper_sha256",
			json!(RETIREMENT_CURRENT_START_SHA256),
		),
		(
			"qualified_current_start_closure_sha256",
			json!("a".repeat(64)),
		),
		(
			"old_start_helper_sha256",
			json!(RETIREMENT_LEGACY_START_SHA256),
		),
		(
			"historical_start_helper_sha256",
			json!(RETIREMENT_CURRENT_START_SHA256),
		),
		("historical_execution_outcome", json!("not_executed")),
		("retirement_publication_confirmed", json!(false)),
		("request_digest", json!("b".repeat(64))),
		("reused_retirement", json!(0)),
		("extra", Value::Null),
	] {
		let mut value = qualified_ack();
		value[key] = replacement;
		let retained = retain_retirement_outcome(&original(), Ok(value));
		assert_eq!(retained["state"], "retirement_unknown", "{key}");
		assert_eq!(retained["future_original_launch_fenced"], Value::Null);
		assert_eq!(retained["automatic_retry"], false);
	}
	for key in [
		"retirement_profile",
		"qualified_current_start_helper_sha256",
		"qualified_legacy_start_helper_sha256",
		"qualified_current_start_closure_sha256",
	] {
		let mut missing = qualified_ack();
		missing.as_object_mut().unwrap().remove(key);
		assert_eq!(
			retain_retirement_outcome(&original(), Ok(missing))["state"],
			"retirement_unknown",
			"{key}"
		);
		let mut mixed = ack();
		mixed[key] = Value::Null;
		assert_eq!(
			retain_retirement_outcome(&original(), Ok(mixed))["state"],
			"retirement_unknown",
			"{key}"
		);
	}
}

#[test]
fn retirement_pins_complete_current_compiled_closure_without_inventing_job_provenance() {
	let sources = retirement_compiled_sources();
	validate_retirement_compiled_sources(&sources).unwrap();
	assert_eq!(
		retirement_closure_sha256(&sources).unwrap(),
		RETIREMENT_CURRENT_CLOSURE_SHA256
	);
	assert_ne!(
		RETIREMENT_CURRENT_START_SHA256,
		RETIREMENT_LEGACY_START_SHA256
	);
	for key in sources.as_object().unwrap().keys() {
		let mut changed = sources.clone();
		changed[key] = json!(format!("{}\n", sources[key].as_str().unwrap()));
		assert!(
			validate_retirement_compiled_sources(&changed).is_err(),
			"{key}"
		);
		let mut missing = sources.clone();
		missing.as_object_mut().unwrap().remove(key);
		assert!(
			validate_retirement_compiled_sources(&missing).is_err(),
			"{key}"
		);
		let mut wrong_type = sources.clone();
		wrong_type[key] = json!([]);
		assert!(
			validate_retirement_compiled_sources(&wrong_type).is_err(),
			"{key}"
		);
	}
	let mut unknown = sources.clone();
	unknown["extra"] = json!("");
	assert!(validate_retirement_compiled_sources(&unknown).is_err());
	let mut same_size_unknown = sources;
	same_size_unknown.as_object_mut().unwrap().remove("capture");
	same_size_unknown["extra"] = json!("");
	assert!(validate_retirement_compiled_sources(&same_size_unknown).is_err());
	let record = original();
	let before = serde_json::to_value(&record).unwrap();
	assert!(before.get("start_helper_sha256").is_none());
	validate_retirement_authorization(&record, &params()).unwrap();
	assert_eq!(serde_json::to_value(record).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn retirement_recovered_real_controls_and_current_launcher_compatibility() {
	use base64::Engine;
	use std::process::{Command, Stdio};
	let archive = include_bytes!("fixtures/launch_retirement_build2_inputs.tar.xz");
	assert_eq!(
		retirement_digest_hex(&Sha256::digest(archive)),
		"65bfc0b02f7cdd9d0ca7774d3c474566132179b14713f64e7b72742b678a41f5"
	);
	let management = private_remote_code(&format!(
		"{LAUNCH_RETIREMENT_CODE}\nprint(json.dumps(retire_unobserved(json.load(sys.stdin)), sort_keys=True))\n"
	)).unwrap();
	let previous_helper = include_str!("fixtures/launch_retirement_qualified_v2.py");
	assert_eq!(
		retirement_digest_hex(&Sha256::digest(previous_helper.as_bytes())),
		"60d550719a3ce830b2e9503cb70971dbd9b51d2ff62bab7a2209b6638846aaef"
	);
	let retained_helper = include_str!("fixtures/launch_retirement_qualified_v2_b068.py");
	assert_eq!(
		retirement_digest_hex(&Sha256::digest(retained_helper.as_bytes())),
		"16f9f5dc69829c936d11643c0a9cf7dc7c75b48d1e3a304d935f793d674a0b67"
	);
	let pre_diagnostic_helper = include_str!("fixtures/launch_retirement_qualified_v2_136ec.py");
	assert_eq!(
		retirement_digest_hex(&Sha256::digest(pre_diagnostic_helper.as_bytes())),
		"e3e8d59204a61eefe0ba58bbbcd853ee5a8208ebcb3f50f00535da29933eb8fc"
	);
	let single_compiler_helper = include_str!("fixtures/launch_retirement_qualified_v2_ce4abb.py");
	assert_eq!(
		retirement_digest_hex(&Sha256::digest(single_compiler_helper.as_bytes())),
		"4472fa235843d510d8f72070e293a973a35ba878d4de1ffd804bee646f93da86"
	);
	let pre_installed_helper = include_str!("fixtures/launch_retirement_qualified_v2_97e172.py");
	assert_eq!(
		retirement_digest_hex(&Sha256::digest(pre_installed_helper.as_bytes())),
		"d6f4d550a40675c786fbb5551a60aaa26059e178510dcf5c5b1322b84d06335a"
	);
	let pre_compatibility_helper = include_str!("fixtures/launch_retirement_qualified_v2_61175.py");
	assert_eq!(
		retirement_digest_hex(&Sha256::digest(pre_compatibility_helper.as_bytes())),
		"262facb9f27121bfa38191e258f0440a0e5fa804dd288b868da2e22267300166"
	);
	let payload = json!({
		"schema":"hepta.retirement-controls-input.v2",
		"archive_base64":base64::engine::general_purpose::STANDARD.encode(archive),
		"compiled_sources":retirement_compiled_sources(),
		"helper":LAUNCH_RETIREMENT_CODE,
		"previous_qualified_v2_helper":previous_helper,
		"retained_qualified_v2_helper":retained_helper,
		"pre_diagnostic_qualified_v2_helper":pre_diagnostic_helper,
		"single_compiler_qualified_v2_helper":single_compiler_helper,
		"pre_installed_qualified_v2_helper":pre_installed_helper,
		"pre_compatibility_qualified_v2_helper":pre_compatibility_helper,
		"bound":BOUND_OBSERVATION_CODE,
		"status":STATUS_CODE,
		"read":READ_CODE,
		"cancel":CANCEL_CODE,
		"management_script":management,
		"status_script":bound_remote_code(STATUS_CODE).unwrap(),
		"read_script":bound_remote_code(READ_CODE).unwrap(),
		"start_script":private_remote_code(START_CODE).unwrap(),
	});
	let mut child = Command::new("python3")
		.args(["-B", "-c", include_str!("jobs_retirement_controls.py")])
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	{
		let input = child.stdin.take().unwrap();
		serde_json::to_writer(input, &payload).unwrap();
	}
	let output = child.wait_with_output().unwrap();
	assert!(
		output.status.success(),
		"recovered retirement controls failed:\n{}\n{}",
		String::from_utf8_lossy(&output.stdout),
		String::from_utf8_lossy(&output.stderr)
	);
	let report: Value = serde_json::from_slice(&output.stdout).unwrap();
	assert_eq!(report["all_passed"], true);
	assert_eq!(report["suites"].as_array().unwrap().len(), 4);
	for suite in &report["suites"].as_array().unwrap()[..3] {
		assert_eq!(suite["methods"], 27);
		assert_eq!(suite["skips"], 0);
	}
	assert_eq!(report["suites"][3]["methods"], 16);
	assert_eq!(report["actual_provider_or_workload_dispatches"], 0);
}

#[test]
fn retirement_pre_compatibility_ack_only_resyncs_the_exact_original_fence() {
	let record = original();
	let before = serde_json::to_vec(&record).unwrap();
	let mut value = qualified_ack();
	value["qualified_current_start_helper_sha256"] =
		json!(RETIREMENT_PRE_COMPATIBILITY_START_SHA256);
	value["qualified_current_start_closure_sha256"] =
		json!(RETIREMENT_PRE_COMPATIBILITY_CLOSURE_SHA256);
	value["reused_retirement"] = json!(true);
	assert_eq!(retain_retirement_outcome(&record, Ok(value.clone())), value);
	value["reused_retirement"] = json!(false);
	assert_eq!(
		retain_retirement_outcome(&record, Ok(value.clone()))["state"],
		"retirement_unknown"
	);
	value["reused_retirement"] = json!(true);
	for (key, replacement) in [
		(
			"qualified_current_start_helper_sha256",
			json!(RETIREMENT_PREVIOUS_START_SHA256),
		),
		(
			"qualified_current_start_closure_sha256",
			json!("f".repeat(64)),
		),
		("request_digest", json!("c".repeat(64))),
	] {
		let mut mixed = value.clone();
		mixed[key] = replacement;
		assert_eq!(
			retain_retirement_outcome(&record, Ok(mixed))["state"],
			"retirement_unknown",
			"{key}"
		);
	}
	assert_eq!(serde_json::to_vec(&record).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn retirement_diagnostic_errors_preserve_original_cleanup() {
	use base64::Engine;
	use std::process::{Command, Stdio};
	let payload = json!({
		"controls": include_str!("jobs_retirement_controls.py"),
		"archive_base64": base64::engine::general_purpose::STANDARD
			.encode(include_bytes!("fixtures/launch_retirement_build2_inputs.tar.xz")),
	});
	let mut child = Command::new("python3")
		.args([
			"-I",
			"-S",
			"-B",
			"-c",
			include_str!("jobs_retirement_diagnostics_tests.py"),
		])
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	{
		let input = child.stdin.take().unwrap();
		serde_json::to_writer(input, &payload).unwrap();
	}
	let output = child.wait_with_output().unwrap();
	assert!(
		output.status.success(),
		"retirement diagnostic isolation controls failed:\n{}\n{}",
		String::from_utf8_lossy(&output.stdout),
		String::from_utf8_lossy(&output.stderr)
	);
	let report: Value = serde_json::from_slice(&output.stdout).unwrap();
	assert_eq!(report["all_passed"], true);
	assert_eq!(report["tests_run"], 5);
	assert_eq!(report["failures"], 0);
	assert_eq!(report["errors"], 0);
	assert_eq!(report["skips"], 0);
	assert_eq!(report["fixture_processes_started"], 0);
	assert_eq!(report["frozen_tests_executed"], false);
}
