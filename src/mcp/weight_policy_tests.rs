// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Full-network admission, compensated information gathering and exact recovery controls.

use super::*;

fn model_and_public() -> (Value, Value, Value) {
	let envelope = weight_semantic::weight_semantic_tests::fixture();
	let request: weight_semantic::core::ReplayParams =
		serde_json::from_str(&envelope.request_json).unwrap();
	let mut original: Value = serde_json::from_str(&request.checkpoint_json).unwrap();
	let matrix: Vec<Vec<f64>> = (0..33)
		.map(|i| (0..33).map(|j| if i == j { 1. } else { 0. }).collect())
		.collect();
	original["core"]["tables"] = json!([{"dt":1.,"drive":0,"matrix":matrix}]);
	original["confusion"] = json!([[0.75, 0.25], [0.25, 0.75]]);
	original["network"] = json!({"w1":vec![vec![0.;85];48],"b1":vec![0.;48],
		"w2":vec![vec![0.;48];4],"b2":[-1.,-1.,-1.,0.]});
	let mut candidate = original.clone();
	// The first body cell identifies tick zero. The second consumes the native
	// endpoint posterior; only the candidate's actual body/head forward uses it.
	candidate["network"]["w1"][0][0] = json!(6.);
	candidate["network"]["w1"][1][83] = json!(2.);
	candidate["network"]["b1"][1] = json!(-1.);
	candidate["network"]["w2"][1][0] = json!(-1.);
	candidate["network"]["b2"][1] = json!(0.1);
	candidate["network"]["w2"][3][1] = json!(1.);
	let mut public: Value = serde_json::from_str(&request.public_json).unwrap();
	public["duration"] = json!(vec![1.; 6]);
	public["drive"] = json!(vec![0; 6]);
	public["reliability"] = json!(vec![1.; 6]);
	public["read_delay"] = json!(vec![1; 6]);
	public["read_price"] = json!(vec![0.125; 6]);
	public["latency_price"] = json!(0.);
	public["repair_price"] = json!(0.125);
	public["failure_probability"] = json!(0.);
	public["prior_distance"] = json!(0.375);
	(original, candidate, public)
}

fn params(root: &Path, original: Value, candidate: Value, public: Value) -> Params {
	let checkpoint_json = original.to_string();
	let candidate_checkpoint_json = candidate.to_string();
	let program = policy::admit(original, candidate).unwrap();
	let body = payload(&program.before);
	let mut header = serde_json::to_vec(&json!({"__metadata__":{
		"schema":"hepta.fit53.lossless-network-overlay.v1","original_checkpoint_json":checkpoint_json,
		"original_checkpoint_sha256":sha(checkpoint_json.as_bytes())},
		TENSOR:{"dtype":"F64","shape":[4324],"data_offsets":[0,body.len()]}}))
	.unwrap();
	while !header.len().is_multiple_of(8) {
		header.push(b' ');
	}
	let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
	bytes.extend(header);
	bytes.extend(body);
	let path = root.join("network.safetensors");
	std::fs::write(&path, &bytes).unwrap();
	let public_json = public.to_string();
	Params {
		operation: Operation::Roundtrip,
		profile: policy::PROFILE.into(),
		expected_implementation_sha256: implementation_sha256(),
		path: path.display().to_string(),
		expected_sha256: sha(&bytes),
		expected_checkpoint_sha256: sha(checkpoint_json.as_bytes()),
		checkpoint_json,
		expected_candidate_checkpoint_sha256: sha(candidate_checkpoint_json.as_bytes()),
		candidate_checkpoint_json,
		worlds: vec![PublicSchedule {
			expected_public_sha256: sha(public_json.as_bytes()),
			public_json,
		}],
		maximum_update_l2_norm: 8.,
		declared_edit_cost: 0.,
		minimum_net_gain: 0.,
	}
}

fn fixture(root: &Path) -> Params {
	let (a, b, p) = model_and_public();
	params(root, a, b, p)
}

fn change_candidate(params: &mut Params, update: impl FnOnce(&mut Value)) {
	let mut candidate: Value = serde_json::from_str(&params.candidate_checkpoint_json).unwrap();
	update(&mut candidate);
	params.candidate_checkpoint_json = candidate.to_string();
	params.expected_candidate_checkpoint_sha256 = sha(params.candidate_checkpoint_json.as_bytes());
}

#[test]
fn exact_full_network_budget_admits_body_and_protects_physics() {
	let temp = tempfile::tempdir().unwrap();
	let (original, _, public) = model_and_public();
	let mut candidate = original.clone();
	candidate["network"]["w1"][0][0] = json!(0.125);
	let mut request = params(temp.path(), original, candidate, public);
	request.maximum_update_l2_norm = 0.125;
	let (_, edits, budget) = prepare(&request).unwrap();
	assert_eq!(edits.len(), 1);
	assert_eq!(edits[0].index, 0);
	assert_eq!(budget["elements_checked"], 4324);
	request.maximum_update_l2_norm = 0.125_f64.next_down();
	assert!(prepare(&request)
		.err()
		.unwrap()
		.to_string()
		.contains("exceeds radius"));
	request.maximum_update_l2_norm = 8.;
	change_candidate(&mut request, |v| {
		v["core"]["tables"][0]["matrix"][0][0] = json!(0.9)
	});
	assert!(prepare(&request)
		.err()
		.unwrap()
		.to_string()
		.contains("outside the fixed network"));
	request.expected_implementation_sha256 = "0".repeat(64);
	assert!(prepare(&request)
		.err()
		.unwrap()
		.to_string()
		.contains("implementation identity"));
}

#[tokio::test]
async fn negative_one_step_advantage_is_compensated_by_full_policy_value_and_restored() {
	let temp = tempfile::tempdir().unwrap();
	let request = fixture(temp.path());
	let original = std::fs::read(&request.path).unwrap();
	let result = run_with_roots(
		request,
		&[temp.path().to_path_buf()],
		&temp.path().join("state"),
	)
	.await
	.unwrap();
	assert_eq!(result["accepted"], true, "{result}");
	let world = &result["quality"]["worlds"][0];
	assert!(world["root_one_step_advantage"]["hi"].as_f64().unwrap() < -0.124999);
	assert!(world["root_gross_gain"]["lo"].as_f64().unwrap() > 0.374999999);
	assert!(world["root_gross_gain"]["hi"].as_f64().unwrap() < 0.375000001);
	assert!(
		world["certified_negative_one_step_advantage_compensated_states"]
			.as_u64()
			.unwrap() >= 1
	);
	assert!(
		world["changed_stop_or_continuation_actions"]
			.as_u64()
			.unwrap() >= 1
	);
	assert!(world["states_enumerated"].as_u64().unwrap() > 100);
	assert_eq!(result["restored_original_bytes"], true);
	assert_eq!(result["candidate"]["reused"], false);
	assert_eq!(result["restoration"]["reused"], false);
	assert_eq!(
		tokio::fs::read(result["restoration"]["artifact_path"].as_str().unwrap())
			.await
			.unwrap(),
		original
	);
	assert_eq!(
		tokio::fs::read(temp.path().join("network.safetensors"))
			.await
			.unwrap(),
		original
	);
}

#[tokio::test]
async fn wrong_terminal_control_or_excessive_edit_cost_refuses_and_restores() {
	for wrong_sign in [true, false] {
		let temp = tempfile::tempdir().unwrap();
		let mut request = fixture(temp.path());
		if wrong_sign {
			change_candidate(&mut request, |v| v["network"]["w2"][3][1] = json!(-1.));
		} else {
			request.declared_edit_cost = 1.;
		}
		let original = std::fs::read(&request.path).unwrap();
		let result = run_with_roots(
			request,
			&[temp.path().to_path_buf()],
			&temp.path().join("state"),
		)
		.await
		.unwrap();
		assert_eq!(result["accepted"], false, "{result}");
		assert_eq!(result["restored_original_bytes"], true);
		assert_eq!(
			result["quality"]["verdict"],
			if wrong_sign {
				"POLICY_VALUE_NOT_QUALIFIED"
			} else {
				"NO_STRICT_VALUE_GAIN"
			}
		);
		if wrong_sign {
			assert_eq!(
				result["quality"]["worlds"][0]["reason"],
				"CERTIFIED_NEGATIVE_POLICY_VALUE"
			);
			assert!(
				result["quality"]["worlds"][0]["root_gross_gain"]["hi"]
					.as_f64()
					.unwrap() < 0.
			);
		}
		assert_eq!(
			tokio::fs::read(result["restoration"]["artifact_path"].as_str().unwrap())
				.await
				.unwrap(),
			original
		);
	}
}

#[tokio::test]
async fn exact_zero_but_unresolved_terminal_change_is_not_clamped_to_acceptance() {
	let temp = tempfile::tempdir().unwrap();
	let (mut original, _, public) = model_and_public();
	original["confusion"] = json!([[0.5, 0.5], [0.5, 0.5]]);
	let mut candidate = original.clone();
	candidate["network"]["b2"][3] = json!(1e-13);
	let request = params(temp.path(), original, candidate, public);
	let source = std::fs::read(&request.path).unwrap();
	let result = run_with_roots(
		request,
		&[temp.path().to_path_buf()],
		&temp.path().join("state"),
	)
	.await
	.unwrap();
	assert_eq!(result["accepted"], false, "{result}");
	assert_eq!(
		result["quality"]["worlds"][0]["reason"],
		"UNRESOLVED_POLICY_VALUE"
	);
	assert_eq!(
		result["quality"]["worlds"][0]["certified_negative_states"],
		0
	);
	assert!(
		result["quality"]["worlds"][0]["unresolved_states"]
			.as_u64()
			.unwrap() > 0
	);
	assert_eq!(result["restored_original_bytes"], true);
	assert_eq!(
		tokio::fs::read(result["restoration"]["artifact_path"].as_str().unwrap())
			.await
			.unwrap(),
		source
	);
}

#[tokio::test]
async fn read_only_plan_and_forged_words_preserve_artifact_boundary() {
	let temp = tempfile::tempdir().unwrap();
	let mut request = fixture(temp.path());
	request.operation = Operation::Plan;
	let state = temp.path().join("state");
	let result = run_with_roots(request.clone(), &[temp.path().to_path_buf()], &state)
		.await
		.unwrap();
	assert_eq!(result["accepted"], true);
	assert_eq!(result["artifacts_published"], false);
	assert!(!state.exists());
	let mut bytes = std::fs::read(&request.path).unwrap();
	let end = bytes.len();
	bytes[end - 8..].copy_from_slice(&1_f64.to_le_bytes());
	std::fs::write(&request.path, &bytes).unwrap();
	request.expected_sha256 = sha(&bytes);
	assert!(
		run_with_roots(request, &[temp.path().to_path_buf()], &state)
			.await
			.err()
			.unwrap()
			.to_string()
			.contains("network payload differs")
	);
	assert!(!state.exists());
}

#[tokio::test]
async fn incomplete_numerical_admission_still_recovers_published_candidate() {
	let temp = tempfile::tempdir().unwrap();
	let (mut original, mut candidate, public) = model_and_public();
	original["confusion"] = json!([[0.999, 0.001], [0.001, 0.999]]);
	candidate["confusion"] = original["confusion"].clone();
	let request = params(temp.path(), original, candidate, public);
	let source = std::fs::read(&request.path).unwrap();
	let result = run_with_roots(
		request,
		&[temp.path().to_path_buf()],
		&temp.path().join("state"),
	)
	.await
	.unwrap();
	assert_eq!(result["accepted"], false);
	assert_eq!(
		result["quality"]["verdict"],
		"INCOMPLETE_OR_INVALID_EVALUATION"
	);
	assert_eq!(result["restored_original_bytes"], true);
	assert_eq!(
		tokio::fs::read(result["restoration"]["artifact_path"].as_str().unwrap())
			.await
			.unwrap(),
		source
	);
}

#[tokio::test]
async fn dense_parameter_program_has_bounded_preview_and_no_false_gain() {
	let temp = tempfile::tempdir().unwrap();
	let (original, _, public) = model_and_public();
	let mut candidate = original.clone();
	candidate["network"]["w1"] = json!(vec![vec![1e-20; 85]; 48]);
	candidate["network"]["b1"] = json!(vec![1e-20; 48]);
	candidate["network"]["w2"] = json!(vec![vec![1e-20; 48]; 4]);
	let mut request = params(temp.path(), original, candidate, public);
	request.operation = Operation::Plan;
	let result = run_with_roots(
		request,
		&[temp.path().to_path_buf()],
		&temp.path().join("state"),
	)
	.await
	.unwrap();
	assert_eq!(result["accepted"], false);
	assert_eq!(result["quality"]["all_state_gross_noninferiority"], true);
	assert_eq!(result["quality"]["verdict"], "NO_STRICT_VALUE_GAIN");
	assert!(result["derived_patch"]["changed_words"].as_u64().unwrap() > 4000);
	assert_eq!(
		result["derived_patch"]["exact_edit_preview"]
			.as_array()
			.unwrap()
			.len(),
		16
	);
	assert_eq!(result["derived_patch"]["preview_truncated"], true);
	assert!(weight_semantic::encode_result(&result).unwrap().len() < 65536);
}
