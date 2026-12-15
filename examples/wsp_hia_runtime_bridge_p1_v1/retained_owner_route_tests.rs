// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Unexecuted pure owner-route contract tests; no process, native or model calls.

use super::*;
use serde_json::json;

const REQUEST: &str = include_str!("fixtures/Q26_REQUEST.json");
const ADMISSION: &str = include_str!("fixtures/Q26_EFFECT_ADMISSION.json");

fn d(c: char) -> String {
	c.to_string().repeat(64)
}
fn pin(path: &str, raw: &str) -> Pin {
	Pin { path: path.into(), bytes: raw.len() as u64, sha256: sha(raw.as_bytes()) }
}
fn fixture() -> (OwnerProfile, Call) {
	let input: Call = serde_json::from_str(REQUEST).unwrap();
	let admission: Admission = serde_json::from_str(ADMISSION).unwrap();
	let mut registered = BTreeMap::new();
	registered.insert(input.request_id.clone(), RegisteredWire {
		request_file: pin("/fixture/request.json", REQUEST),
		request_utf8: REQUEST.into(),
		admission_file: Some(pin("/fixture/admission.json", ADMISSION)),
		admission_utf8: Some(ADMISSION.into()),
	});
	let profile = OwnerProfile {
		configured_name: "fixture_retained_owner".into(),
		engine: ENGINE.into(),
		enabled_for_new_calls: true,
		owner_generation: d('a'),
		session_id: input.session_id.clone(),
		configured_host: "fixture_host".into(),
		install_receipt_sha256: d('b'),
		source_protocol_sha256: admission.adapter_protocol_sha256,
		// This fake metadata is not a READY profile file or install qualification.
		profile_file: Pin {
			path: "/fixture/profile.json".into(), bytes: 1, sha256: admission.profile_sha256,
		},
		registry_sha256: input.params["registry_sha256"].as_str().unwrap().into(),
		process_timeout_seconds: 60,
		request_limit: 4,
		registered,
	};
	(profile, input)
}
fn query_fixture() -> (OwnerProfile, Call) {
	let (mut profile, original) = fixture();
	let input = Call {
		session_id: original.session_id,
		request_id: d('c'),
		op: Op::Query,
		params: json!({
			"schema":SCHEMA,"profile_id":PROFILE,"registry_sha256":profile.registry_sha256.clone(),
			"target_request_id":original.request_id,
			"expected_request_sha256":sha(REQUEST.as_bytes()),
		}),
	};
	let raw = String::from_utf8(parse(&input).unwrap().canonical).unwrap();
	profile.registered.insert(input.request_id.clone(), RegisteredWire {
		request_file: pin("/fixture/query.json", &raw), request_utf8: raw,
		admission_file: None, admission_utf8: None,
	});
	(profile, input)
}

#[test]
fn frozen_q26_wire_is_preserved_exactly() {
	let (profile, input) = fixture();
	let plan = prepare(&profile, &input).unwrap();
	assert_eq!(REQUEST.len(), 1236);
	assert_eq!(plan.wire_request_utf8, REQUEST);
	assert_eq!(
		plan.wire_request_sha256,
		"c36ffdcd862a9329854223d79e4cbcae0a7a24a8570566e41a9a71a58ea57137",
	);
	assert_eq!(plan.canonical_request_sha256, plan.wire_request_sha256);
	assert_eq!(plan.expected_native_cap, Cap { controller: 11, patch: 2 });
	assert!(!plan.scientific_pass && !plan.production_eligible);
}
#[test]
fn legacy_id_alias_is_rejected() {
	let mut value: Value = serde_json::from_str(REQUEST).unwrap();
	let id = value.as_object_mut().unwrap().remove("request_id").unwrap();
	value["id"] = id;
	assert!(serde_json::from_value::<Call>(value).is_err());
}
#[test]
fn timeout_never_enters_local_params() {
	let (profile, mut input) = fixture();
	input.params["timeout_ms"] = json!(60_000);
	assert!(prepare(&profile, &input).is_err());
}
#[test]
fn changed_goal_reusing_identity_is_refused() {
	let (profile, mut input) = fixture();
	input.params["expected_goal_sha256"] = json!(d('d'));
	input.params["identity"]["objective_sha256"] = json!(d('d'));
	assert!(prepare(&profile, &input).is_err());
}
#[test]
fn unregistered_request_id_is_refused() {
	let (profile, mut input) = fixture();
	input.request_id = d('e');
	assert!(prepare(&profile, &input).is_err());
}
#[test]
fn whole_catalog_is_checked_before_dispatch_preparation() {
	let (mut profile, input) = fixture();
	let mut invalid = profile.registered[&input.request_id].clone();
	invalid.request_file.sha256 = d('f');
	profile.registered.insert(d('e'), invalid);
	assert!(prepare(&profile, &input).is_err());
}
#[test]
fn registered_duplicate_json_keys_are_not_silently_collapsed() {
	let (profile, input) = fixture();
	let pairs = [
		"\"op\":\"patch\"".to_string(),
		format!(
			"\"expected_goal_sha256\":\"{}\"",
			input.params["expected_goal_sha256"].as_str().unwrap(),
		),
	];
	for pair in pairs {
		let mut candidate = profile.clone();
		let wire = candidate.registered.get_mut(&input.request_id).unwrap();
		let changed = wire.request_utf8.replacen(&pair, &format!("{pair},{pair}"), 1);
		wire.request_file = pin("/fixture/request.json", &changed);
		wire.request_utf8 = changed;
		assert!(prepare(&candidate, &input).is_err());
	}
}
#[test]
fn registered_wire_newline_is_not_trimmed() {
	let (mut profile, input) = fixture();
	let wire = profile.registered.get_mut(&input.request_id).unwrap();
	wire.request_utf8.push('\n');
	wire.request_file = pin("/fixture/request.json", &wire.request_utf8);
	assert!(prepare(&profile, &input).is_err());
}
#[test]
fn changed_admission_request_binding_is_refused() {
	let (mut profile, input) = fixture();
	let wire = profile.registered.get_mut(&input.request_id).unwrap();
	let mut admission: Admission = serde_json::from_str(ADMISSION).unwrap();
	admission.request_sha256 = d('f');
	let raw = serde_json::to_string(&admission).unwrap();
	wire.admission_file = Some(pin("/fixture/admission.json", &raw));
	wire.admission_utf8 = Some(raw);
	assert!(prepare(&profile, &input).is_err());
}
#[test]
fn query_has_zero_effect_budget_and_no_admission() {
	let (profile, input) = query_fixture();
	let plan = prepare(&profile, &input).unwrap();
	assert_eq!(plan.expected_native_cap, Cap { controller: 0, patch: 0 });
	assert!(plan.effect_admission_file.is_none());
	assert_eq!(plan.operation, Op::Query);
}
#[test]
fn query_with_admission_is_refused() {
	let (mut profile, input) = query_fixture();
	let wire = profile.registered.get_mut(&input.request_id).unwrap();
	wire.admission_file = Some(pin("/fixture/admission.json", ADMISSION));
	wire.admission_utf8 = Some(ADMISSION.into());
	assert!(prepare(&profile, &input).is_err());
}

#[test]
fn absent_call_requires_current_enabled_original_profile() {
	let (profile, input) = fixture();
	assert!(matches!(
		decide(&profile, Some(&profile), &input, PriorCall::Absent).unwrap(),
		Decision::ReserveBeforeExistingOwnerDispatch(_),
	));
	assert!(decide(&profile, None, &input, PriorCall::Absent).is_err());
	let mut disabled = profile.clone();
	disabled.enabled_for_new_calls = false;
	assert!(decide(&profile, Some(&disabled), &input, PriorCall::Absent).is_err());
}
#[test]
fn new_effect_refuses_changed_generation() {
	let (profile, input) = fixture();
	let mut changed = profile.clone();
	changed.owner_generation = d('f');
	assert!(decide(&profile, Some(&changed), &input, PriorCall::Absent).is_err());
}
#[test]
fn unknown_reservation_only_observes_original_key() {
	let (profile, input) = fixture();
	let prepared = prepare(&profile, &input).unwrap();
	let key = prepared.original_process_key.clone();
	let identity = prepared.identity().unwrap();
	let result = decide(&profile, None, &input, PriorCall::ReservedWithoutObservedJob {
		prepared_call_sha256: identity.clone(),
	}).unwrap();
	assert_eq!(result, Decision::ObserveOriginalKey {
		key, prepared_call_sha256: identity,
	});
}
#[test]
fn unknown_reservation_cannot_change_content() {
	let (profile, input) = fixture();
	assert!(decide(&profile, None, &input, PriorCall::ReservedWithoutObservedJob {
		prepared_call_sha256: d('e'),
	}).is_err());
}
#[test]
fn history_uses_original_profile_when_current_is_disabled() {
	let (profile, input) = fixture();
	let prepared = prepare(&profile, &input).unwrap();
	let job = bind_original_job(&prepared, "fixture_host", "fixture-job-1").unwrap();
	let mut disabled = profile.clone();
	disabled.enabled_for_new_calls = false;
	disabled.owner_generation = d('f');
	let result = decide(
		&profile, Some(&disabled), &input, PriorCall::OriginalJob(job.clone()),
	).unwrap();
	assert_eq!(result, Decision::ReadOriginal(job));
}
#[test]
fn original_job_host_substitution_is_refused() {
	let (profile, input) = fixture();
	let prepared = prepare(&profile, &input).unwrap();
	assert!(bind_original_job(&prepared, "different_host", "fixture-job-1").is_err());
	let mut job = bind_original_job(&prepared, "fixture_host", "fixture-job-1").unwrap();
	job.configured_host = "different_host".into();
	assert!(decide(&profile, None, &input, PriorCall::OriginalJob(job)).is_err());
}
#[test]
fn owner_timeout_is_separate_from_wire_body() {
	let (mut profile, input) = fixture();
	let before = prepare(&profile, &input).unwrap();
	profile.process_timeout_seconds = 80;
	let after = prepare(&profile, &input).unwrap();
	assert_eq!(before.wire_request_utf8, after.wire_request_utf8);
	assert_eq!(before.wire_request_sha256, after.wire_request_sha256);
	assert_ne!(before.owner_profile_sha256, after.owner_profile_sha256);
	assert_ne!(before.original_process_key, after.original_process_key);
	assert_eq!(after.process_timeout_seconds, 80);
}
#[test]
fn wrong_engine_never_falls_back_to_legacy_worker() {
	let (mut profile, input) = fixture();
	profile.engine = "torch_sequential".into();
	assert!(prepare(&profile, &input).is_err());
}
#[test]
fn unsafe_installed_path_is_refused_as_metadata() {
	let (mut profile, input) = fixture();
	profile.profile_file.path = "/fixture/../profile.json".into();
	assert!(prepare(&profile, &input).is_err());
}
#[test]
fn provider_payload_cannot_smuggle_execution_fields() {
	let (profile, mut input) = fixture();
	input.params["python_executable"] = json!("/untrusted/python");
	assert!(prepare(&profile, &input).is_err());
}

#[test]
fn oversized_caller_metadata_is_refused_before_params_clone() {
	let (profile, mut input) = fixture();
	input.params["extra"] = json!("x".repeat(MAX_WIRE + 1));
	let error = prepare(&profile, &input).unwrap_err().to_string();
	assert!(error.contains("bounded owner JSON"));
}
