// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Synthetic policy and receipt controls, not a positive native/evaluator run.

use super::*;

fn pin(digit: char) -> String {
	std::iter::repeat_n(digit, 64).collect()
}

fn word(value: f64) -> String {
	format!("{:016x}", value.to_bits())
}

fn fixture() -> (AcceptancePlanParams, CapturedCandidate, CompletedCall) {
	let policy = EvaluationPolicy {
		schema: POLICY_SCHEMA.into(),
		baseline_sha256: pin('1'),
		evaluator: EvaluatorIdentity {
			provider: "configured-evaluator".into(),
			profile_sha256: pin('2'),
			worker_sha256: pin('3'),
			worker_package_sha256: pin('4'),
			native_client_sha256: pin('5'),
		},
		domain: FrozenDomain {
			holdout_sha256: pin('6'),
			split_sha256: pin('7'),
			ordered_rows_sha256: pin('8'),
			feature_snapshot_sha256: pin('9'),
			observations: 12,
			budget: EvaluationBudget {
				maximum_queries_per_model: 2,
				maximum_cpu_nanoseconds_per_model: 100,
				maximum_wall_milliseconds_per_model: 1000,
				maximum_memory_bytes: 1024,
				cpu_threads: 1,
				accounting_definition_sha256: pin('a'),
			},
		},
		ndu_definition_sha256: pin('b'),
		ndu_units_sha256: pin('c'),
		minimum_ndu_improvement_f64_bits: word(0.0),
		no_harm: vec![NoHarmMetric {
			metric_sha256: pin('d'),
			units_sha256: pin('e'),
			direction: Direction::Higher,
			maximum_degradation_f64_bits: word(0.0),
		}],
		frozen_unix_ms: 1000,
		expires_unix_ms: 3000,
		maximum_receipt_age_ms: 1000,
	};
	let policy_sha = value_sha(&policy).unwrap();
	let artifact = format!("wc1_{}", pin('f'));
	let candidate = CapturedCandidate {
		request: PatchParams {
			request_id: pin('0'),
			path: "/synthetic-only/source.hcsnq".into(),
			expected_sha256: policy.baseline_sha256.clone(),
			identity: super::super::weight_artifact::cohort::Identity {
				code_sha256: pin('2'),
				tensor_map_sha256: pin('3'),
				data_manifest_sha256: policy_sha.clone(),
				objective_sha256: pin('4'),
				dependency_manifest_sha256: pin('5'),
			},
			members: Vec::new(),
			maximum_update_l2_norm: 1.0,
			training: TrainingContract::InferenceOnly,
		},
		candidate_sha256: pin('a'),
		intent_sha256: pin('b'),
		native_phases_sha256: pin('c'),
		records: Vec::new(),
		baseline: Vec::new(),
	};
	let request = json!({
		"id":"paired-original","op":"analyze","session_id":"ws_0123456789abcdef01234567",
		"params":{"operation":EVALUATION_OPERATION,"timeout_ms":2000,"evaluation":{
			"schema":CALL_SCHEMA,"artifact_id":artifact,
			"baseline_sha256":candidate.request.expected_sha256,
			"candidate_sha256":candidate.candidate_sha256,"policy_sha256":policy_sha,
		}},
	});
	let request_sha = original_value_sha(&request).unwrap();
	let baseline = Measurement {
		model_sha256: candidate.request.expected_sha256.clone(),
		domain: policy.domain.clone(),
		ndu_definition_sha256: policy.ndu_definition_sha256.clone(),
		ndu_units_sha256: policy.ndu_units_sha256.clone(),
		ndu_utility_f64_bits: word(1.0),
		no_harm: vec![MetricValue {
			metric_sha256: policy.no_harm[0].metric_sha256.clone(),
			units_sha256: policy.no_harm[0].units_sha256.clone(),
			value_f64_bits: word(4.0),
		}],
		usage: Usage {
			queries: 1,
			cpu_nanoseconds: 50,
			wall_milliseconds: 500,
			peak_memory_bytes: 512,
			terminal_accounting_complete: true,
		},
	};
	let mut changed = baseline.clone();
	changed.model_sha256 = candidate.candidate_sha256.clone();
	changed.ndu_utility_f64_bits = word(2.0);
	let result = PairedEvaluation {
		schema: RECEIPT_SCHEMA.into(),
		artifact_id: artifact.clone(),
		policy_sha256: policy_sha,
		original_request_sha256: request_sha.clone(),
		baseline,
		candidate: changed,
	};
	let response = json!({"id":"paired-original","ok":true,"result":result});
	let response_sha = sha(&serde_json::to_vec(&response).unwrap());
	let params = AcceptancePlanParams {
		artifact_id: artifact,
		policy: policy.clone(),
		evaluator_session_id: "ws_0123456789abcdef01234567".into(),
		evaluator_request_id: "paired-original".into(),
		evaluator_response_sha256: response_sha.clone(),
	};
	let observed = CompletedCall {
		request,
		response,
		response_sha256: response_sha,
		request_sha256: request_sha,
		profile_sha256: policy.evaluator.profile_sha256,
		worker_sha256: policy.evaluator.worker_sha256,
		worker_package_sha256: policy.evaluator.worker_package_sha256,
		native_client_sha256: policy.evaluator.native_client_sha256,
		provider: policy.evaluator.provider,
		memory_bytes: policy.domain.budget.maximum_memory_bytes,
		cpu_threads: policy.domain.budget.cpu_threads,
		job_id: "original-evaluator-job".into(),
		job_request_sha256: pin('d'),
		job_created_unix_ms: 1500,
		terminal_unix_ms: 1900,
		original_launch_state: "launch_unknown".into(),
		observation_sha256: pin('e'),
	};
	(params, candidate, observed)
}

fn reseal(params: &mut AcceptancePlanParams, observed: &mut CompletedCall) {
	observed.request_sha256 = original_value_sha(&observed.request).unwrap();
	observed.response["result"]["original_request_sha256"] = json!(observed.request_sha256);
	observed.response_sha256 = sha(&serde_json::to_vec(&observed.response).unwrap());
	params.evaluator_response_sha256 = observed.response_sha256.clone();
}

#[test]
fn complete_attestation_plans_only_and_preserves_original_unknown_launch_record() {
	let (params, candidate, observed) = fixture();
	let plan = decide(&params, &candidate, &observed, 2000).unwrap();
	assert_eq!(plan["decision"], "accept_isolated_candidate");
	assert_eq!(plan["original_evaluator_launch_state"], "launch_unknown");
	assert_eq!(plan["evaluator_job_id"], "original-evaluator-job");
	assert!(plan["restore_plan"].is_null());
	for field in [
		"incumbent_modified",
		"candidate_modified",
		"evaluator_replayed",
		"native_slot_replayed",
		"planned_operation_executed",
		"holdout_independence_verified",
		"ndu_definition_independently_verified",
		"numerical_error_margin_verified",
		"statistical_generalization_verified",
		"production_eligible",
	] {
		assert_eq!(plan[field], false, "{field}");
	}
}

#[test]
fn non_improvement_or_no_harm_failure_plans_same_exact_inverse_without_executing() {
	let (mut params, mut candidate, mut observed) = fixture();
	observed.response["result"]["candidate"]["ndu_utility_f64_bits"] = json!(word(1.0));
	reseal(&mut params, &mut observed);
	let first = decide(&params, &candidate, &observed, 2000).unwrap();
	let second = decide(&params, &candidate, &observed, 2000).unwrap();
	assert_eq!(first, second);
	assert_eq!(first["decision"], "plan_exact_inverse");
	assert_eq!(first["restore_plan"]["artifact_id"], params.artifact_id);
	assert_ne!(
		first["restore_plan"]["request_id"],
		candidate.request.request_id
	);
	assert_eq!(first["planned_operation_executed"], false);
	observed.response["result"]["candidate"]["ndu_utility_f64_bits"] = json!(word(2.0));
	observed.response["result"]["candidate"]["no_harm"][0]["value_f64_bits"] = json!(word(3.0));
	reseal(&mut params, &mut observed);
	let failed = decide(&params, &candidate, &observed, 2000).unwrap();
	assert_eq!(failed["ndu_strict_improvement"], true);
	assert_eq!(failed["no_harm"][0]["passed"], false);
	assert_eq!(failed["decision"], "plan_exact_inverse");
	params.policy.no_harm[0].direction = Direction::Lower;
	let policy_sha = value_sha(&params.policy).unwrap();
	candidate.request.identity.data_manifest_sha256 = policy_sha.clone();
	observed.request["params"]["evaluation"]["policy_sha256"] = json!(policy_sha);
	observed.response["result"]["policy_sha256"] = json!(policy_sha);
	reseal(&mut params, &mut observed);
	let lower = decide(&params, &candidate, &observed, 2000).unwrap();
	assert_eq!(lower["decision"], "accept_isolated_candidate");
}

#[test]
fn exact_binary64_comparisons_preserve_subnormals_strict_thresholds_and_large_gaps() {
	assert_eq!(finite_units("0000000000000001").unwrap(), BigInt::from(1));
	assert_eq!(finite_units("8000000000000000").unwrap(), BigInt::from(0));
	for value in ["7ff0000000000000", "fff0000000000000", "7ff8000000000000"] {
		assert!(finite_units(value).is_err(), "{value}");
	}
	assert!(finite_units("3FF0000000000000").is_err());
	assert!(nonnegative_units(&word(-1.0)).is_err());
	let (mut params, mut candidate, mut observed) = fixture();
	params.policy.minimum_ndu_improvement_f64_bits = word(1.0);
	let policy_sha = value_sha(&params.policy).unwrap();
	candidate.request.identity.data_manifest_sha256 = policy_sha.clone();
	observed.request["params"]["evaluation"]["policy_sha256"] = json!(policy_sha);
	observed.response["result"]["policy_sha256"] = json!(policy_sha);
	reseal(&mut params, &mut observed);
	let equality = decide(&params, &candidate, &observed, 2000).unwrap();
	assert_eq!(equality["decision"], "plan_exact_inverse");
	observed.response["result"]["baseline"]["ndu_utility_f64_bits"] = json!(word(-f64::MAX));
	observed.response["result"]["candidate"]["ndu_utility_f64_bits"] = json!(word(f64::MAX));
	reseal(&mut params, &mut observed);
	let large = decide(&params, &candidate, &observed, 2000).unwrap();
	assert_eq!(large["decision"], "accept_isolated_candidate");
}

#[test]
fn paired_domain_identity_inventory_units_and_full_accounting_are_mandatory() {
	let (params, candidate, observed) = fixture();
	for arm in ["baseline", "candidate"] {
		for field in [
			"holdout_sha256",
			"split_sha256",
			"ordered_rows_sha256",
			"feature_snapshot_sha256",
		] {
			let mut bad = fixture().2;
			bad.response["result"][arm]["domain"][field] = json!(pin('0'));
			assert!(
				decide(&params, &candidate, &bad, 2000).is_err(),
				"{arm}:{field}"
			);
		}
		for field in ["model_sha256", "ndu_definition_sha256", "ndu_units_sha256"] {
			let mut bad = fixture().2;
			bad.response["result"][arm][field] = json!(pin('0'));
			assert!(
				decide(&params, &candidate, &bad, 2000).is_err(),
				"{arm}:{field}"
			);
		}
		for (field, value) in [
			("terminal_accounting_complete", json!(false)),
			("queries", json!(0)),
			("queries", json!(2)),
			("queries", json!(3)),
			("cpu_nanoseconds", json!(101)),
			("wall_milliseconds", json!(1001)),
			("peak_memory_bytes", json!(1025)),
		] {
			let mut bad = fixture().2;
			bad.response["result"][arm]["usage"][field] = value;
			assert!(
				decide(&params, &candidate, &bad, 2000).is_err(),
				"{arm}:{field}"
			);
		}
		let mut bad = fixture().2;
		bad.response["result"][arm]["no_harm"] = json!([]);
		assert!(decide(&params, &candidate, &bad, 2000).is_err());
		let mut bad = fixture().2;
		bad.response["result"][arm]["domain"]["budget"]["maximum_queries_per_model"] = json!(3);
		assert!(decide(&params, &candidate, &bad, 2000).is_err());
	}
	assert!(decide(&params, &candidate, &observed, 3001).is_err());
	let mut stale = fixture().2;
	stale.terminal_unix_ms = 1999;
	assert!(decide(&params, &candidate, &stale, 3000).is_err());
	let mut future = fixture().2;
	future.terminal_unix_ms = 2001;
	assert!(decide(&params, &candidate, &future, 2000).is_err());
	let mut other = fixture().2;
	other.worker_package_sha256 = pin('0');
	assert!(decide(&params, &candidate, &other, 2000).is_err());
}

fn phases(intent: &[u8]) -> Vec<Value> {
	let hash = sha(intent);
	let operation = json!({"job_id":"synthetic","host":"synthetic","request_sha256":pin('1')});
	let lease = json!({"synthetic_lease":"only-a-metadata-fixture"});
	let context = json!({"id":"context","sha256":pin('2')});
	let acquire = json!({
		"request_key":format!("cohort-hia-acquire-{hash}"),
		"consumer_schema":"hepta.hia.slot-consumer.v1","catalog_sha256":pin('3'),
		"context":context,
	});
	let invoke = json!({
		"request_key":format!("cohort-hia-invoke-{hash}"),
		"consumer_schema":"hepta.hia.slot-consumer.v1","catalog_sha256":pin('3'),
		"lease":lease,"context":context,"function":"f0",
		"arguments":[{"bytes_hex":"00"},{"bytes_hex":"00"},{"bytes_hex":"a5".repeat(64)}],
	});
	let release = json!({
		"request_key":format!("cohort-hia-release-{hash}"),
		"consumer_schema":"hepta.hia.slot-consumer.v1","catalog_sha256":pin('3'),
		"lease":lease,
	});
	vec![
		json!({"schema":"hepta.weight.original-slot-request.v1","tool":"hia_slot_acquire","arguments":acquire}),
		json!({"scope":"original_acquisition_not_current_liveness","request":acquire,
			"owner_sha256":pin('4'),"operation":operation,"lease":lease}),
		json!({"schema":"hepta.weight.original-slot-request.v1","tool":"hia_slot_invoke","arguments":invoke}),
		json!({"schema":"hepta.weight.original-slot-invocation.v1","terminal_kind":"observed_invocation",
			"helper_result_admitted":true,"result":{"status":"returned","code":0,"buffers":[
				{"argument":0,"byte_length":1,"sha256":sha(&[0])},
				{"argument":1,"byte_length":1,"sha256":sha(&[1])},
				{"argument":2,"byte_length":64,"sha256":pin('8')},
			]},
			"acquisition_owner_sha256":pin('4'),"invocation_owner_sha256":pin('5'),
			"invocation_operation":operation,"observation_receipt_sha256":pin('6'),
			"request_arguments_sha256":original_value_sha(&invoke).unwrap()}),
		json!({"schema":"hepta.weight.original-slot-request.v1","tool":"hia_slot_release","arguments":release}),
		json!({"schema":"hepta.weight.original-slot-release.v1","acquisition_owner_sha256":pin('4'),
			"release_owner_sha256":pin('7'),"release_operation":operation,"lease":lease,
			"request_arguments_sha256":original_value_sha(&release).unwrap()}),
	]
}

#[test]
fn unknown_or_cross_invocation_native_records_cannot_produce_a_plan() {
	let intent = b"fixed original intent bytes";
	let original = phases(intent);
	verify_native_phases(intent, &original).unwrap();
	assert!(verify_native_phases(intent, &original[..5]).is_err());
	assert!(verify_native_phases(b"changed intent", &original).is_err());
	for (row, field, value) in [
		(1, "scope", json!("current_liveness")),
		(3, "terminal_kind", json!("unknown")),
		(3, "helper_result_admitted", json!(false)),
		(3, "acquisition_owner_sha256", json!(pin('0'))),
		(5, "request_arguments_sha256", json!(pin('0'))),
		(5, "lease", json!({"different":"lease"})),
	] {
		let mut bad = original.clone();
		bad[row][field] = value;
		assert!(verify_native_phases(intent, &bad).is_err(), "{row}:{field}");
	}
	let mut incomplete = original.clone();
	incomplete[3]["result"]
		.as_object_mut()
		.unwrap()
		.remove("buffers");
	assert!(verify_native_phases(intent, &incomplete).is_err());
	let mut changed_plan = original.clone();
	changed_plan[3]["result"]["buffers"][0]["sha256"] = json!(pin('0'));
	assert!(verify_native_phases(intent, &changed_plan).is_err());
	let mut bad = original;
	bad[4]["arguments"]["request_key"] = json!("fresh-replacement-key");
	assert!(verify_native_phases(intent, &bad).is_err());
}

#[test]
fn policy_schema_does_not_admit_empty_controls_negative_tolerance_or_extra_authority() {
	let (params, _, _) = fixture();
	validate_policy(&params.policy, 2000).unwrap();
	let mut empty = params.policy.clone();
	empty.no_harm.clear();
	assert!(validate_policy(&empty, 2000).is_err());
	let mut duplicate = params.policy.clone();
	duplicate.no_harm.push(duplicate.no_harm[0].clone());
	assert!(validate_policy(&duplicate, 2000).is_err());
	let mut negative = params.policy.clone();
	negative.minimum_ndu_improvement_f64_bits = word(-1.0);
	assert!(validate_policy(&negative, 2000).is_err());
	let value = json!({
		"artifact_id":params.artifact_id,"policy":params.policy,
		"evaluator_session_id":params.evaluator_session_id,
		"evaluator_request_id":params.evaluator_request_id,
		"evaluator_response_sha256":params.evaluator_response_sha256,
		"execute_restore":true,
	});
	assert!(serde_json::from_value::<AcceptancePlanParams>(value).is_err());
}

// Producer-wire regressions only; these synthetic fixtures do not qualify a
// native producer, its metric, accounting, profile or adoption authority.
fn reseal_producer_frame_only(params: &mut AcceptancePlanParams, observed: &mut CompletedCall) {
	observed.response_sha256 = sha(&serde_json::to_vec(&observed.response).unwrap());
	params.evaluator_response_sha256 = observed.response_sha256.clone();
}

#[test]
fn paired_report_rejects_standard_worker_enrichment() {
	for (name, value) in [
		("evidence", json!({"artifact_id":pin('0')})),
		("cost", json!({"worker_cpu_seconds":1})),
		("session_id", json!("ws_0123456789abcdef01234567")),
	] {
		let (mut params, candidate, mut observed) = fixture();
		observed.response["result"][name] = value;
		reseal_producer_frame_only(&mut params, &mut observed);
		assert!(
			decide(&params, &candidate, &observed, 2000).is_err(),
			"{name}"
		);
	}
}

#[test]
fn paired_report_cannot_substitute_original_request_or_pair_binding() {
	for (name, value) in [
		("schema", json!("hepta.weight.generic-analysis.v1")),
		("artifact_id", json!(format!("wc1_{}", pin('0')))),
		("policy_sha256", json!(pin('0'))),
		("original_request_sha256", json!(pin('0'))),
	] {
		let (mut params, candidate, mut observed) = fixture();
		observed.response["result"][name] = value;
		reseal_producer_frame_only(&mut params, &mut observed);
		assert!(
			decide(&params, &candidate, &observed, 2000).is_err(),
			"{name}"
		);
	}
}

#[test]
fn partial_pair_or_failed_arm_does_not_create_acceptance_or_restore_plan() {
	for arm in ["baseline", "candidate"] {
		let (mut params, candidate, mut observed) = fixture();
		observed.response["result"]
			.as_object_mut()
			.unwrap()
			.remove(arm);
		reseal_producer_frame_only(&mut params, &mut observed);
		assert!(
			decide(&params, &candidate, &observed, 2000).is_err(),
			"{arm}"
		);
		for state in ["timeout", "child_failed", "unknown"] {
			let (mut params, candidate, mut observed) = fixture();
			observed.response["result"][arm] =
				json!({"status":state,"usage":{"cpu_nanoseconds":0}});
			reseal_producer_frame_only(&mut params, &mut observed);
			assert!(
				decide(&params, &candidate, &observed, 2000).is_err(),
				"{arm}:{state}"
			);
		}
	}
}

#[test]
fn malformed_accounting_is_refused_while_complete_negative_result_only_plans_inverse() {
	let (mut params, candidate, mut observed) = fixture();
	observed.response["result"]["candidate"]["usage"]["terminal_accounting_complete"] =
		json!(false);
	reseal_producer_frame_only(&mut params, &mut observed);
	assert!(decide(&params, &candidate, &observed, 2000).is_err());
	let (mut params, candidate, mut observed) = fixture();
	observed.response["result"]["candidate"]["ndu_utility_f64_bits"] = json!(word(1.0));
	reseal_producer_frame_only(&mut params, &mut observed);
	let original_request = observed.request.clone();
	let original_response = observed.response.clone();
	let first = decide(&params, &candidate, &observed, 2000).unwrap();
	let repeated = decide(&params, &candidate, &observed, 2000).unwrap();
	assert_eq!(first, repeated);
	assert_eq!(first["decision"], "plan_exact_inverse");
	assert_eq!(first["restore_target_tool"], "weight_hcsn_restore_owned");
	assert_eq!(first["restore_requires_separate_current_acquisition"], true);
	assert_eq!(first["planned_operation_executed"], false);
	assert_eq!(first["incumbent_modified"], false);
	assert_eq!(first["candidate_modified"], false);
	assert_eq!(observed.request, original_request);
	assert_eq!(observed.response, original_response);
}
