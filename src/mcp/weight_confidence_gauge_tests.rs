// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Immutable-prefix, full-policy, canonical-inverse and admission controls.

use super::*;

pub(in crate::mcp) fn source(positive_probability: f64) -> (Value, Value, Value) {
	let envelope = weight_semantic::weight_semantic_tests::fixture();
	let request: weight_semantic::core::ReplayParams =
		serde_json::from_str(&envelope.request_json).unwrap();
	let mut original: Value = serde_json::from_str(&request.checkpoint_json).unwrap();
	let matrix: Vec<Vec<f64>> = (0..33)
		.map(|i| {
			let mut row = vec![0.; 33];
			if i >= 31 {
				row[i] = 1.;
			} else {
				row[7] = 1. - positive_probability;
				row[23] = positive_probability;
			}
			row
		})
		.collect();
	original["core"]["tables"] = json!([{"dt":1.,"drive":0,"matrix":matrix}]);
	original["confusion"] = json!([[0.5, 0.5], [0.5, 0.5]]);
	original["network"] = json!({"w1":vec![vec![0.;85];48],"b1":vec![0.;48],
		"w2":vec![vec![0.;48];4],"b2":[-1.,-1.,-1.,0.1]});
	let mut candidate = original.clone();
	candidate["network"]["b2"][3] = json!(-0.1);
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

pub(in crate::mcp) fn request(
	root: &Path,
	original: Value,
	candidate: Value,
	public: Value,
) -> Params {
	let checkpoint_json = original.to_string();
	let candidate_checkpoint_json = candidate.to_string();
	let program = policy::admit_confidence_gauge(original, candidate).unwrap();
	let body: Vec<_> = program.before[..policy::NETWORK_WORDS]
		.iter()
		.flat_map(|v| v.to_le_bytes())
		.collect();
	let mut header = serde_json::to_vec(&json!({"__metadata__":{
		"schema":"hepta.fit53.lossless-network-overlay.v1",
		"original_checkpoint_json":checkpoint_json,
		"original_checkpoint_sha256":sha(checkpoint_json.as_bytes())},
		"network.f64":{"dtype":"F64","shape":[4324],"data_offsets":[0,body.len()]}}))
	.unwrap();
	while !header.len().is_multiple_of(8) {
		header.push(b' ');
	}
	let mut base = (header.len() as u64).to_le_bytes().to_vec();
	base.extend(header);
	base.extend(body);
	let expected_base_sha256 = sha(&base);
	let base_path = root.join("base.safetensors");
	std::fs::write(&base_path, base).unwrap();
	let neutral = container(&checkpoint_json, &expected_base_sha256, &program.before).unwrap();
	let path = root.join("neutral.safetensors");
	std::fs::write(&path, &neutral).unwrap();
	let public_json = public.to_string();
	Params {
		operation: Operation::Roundtrip,
		profile: gauge::PROFILE.into(),
		expected_implementation_sha256: implementation_sha256(),
		base_path: base_path.display().to_string(),
		expected_base_sha256,
		path: path.display().to_string(),
		expected_sha256: sha(&neutral),
		expected_checkpoint_sha256: sha(checkpoint_json.as_bytes()),
		checkpoint_json,
		expected_candidate_checkpoint_sha256: sha(candidate_checkpoint_json.as_bytes()),
		candidate_checkpoint_json,
		worlds: vec![PublicSchedule {
			expected_public_sha256: sha(public_json.as_bytes()),
			public_json,
		}],
		maximum_update_l2_norm: 0.2,
		declared_edit_cost: 0.,
		minimum_net_gain: 0.,
	}
}

pub(in crate::mcp) fn fixture(root: &Path, p: f64) -> Params {
	let (a, b, w) = source(p);
	request(root, a, b, w)
}

fn change_candidate(params: &mut Params, update: impl FnOnce(&mut Value)) {
	let mut candidate: Value = serde_json::from_str(&params.candidate_checkpoint_json).unwrap();
	update(&mut candidate);
	params.candidate_checkpoint_json = candidate.to_string();
	params.expected_candidate_checkpoint_sha256 = sha(params.candidate_checkpoint_json.as_bytes());
}

#[test]
fn gauge_admission_limits_changes_to_tail_and_checks_exact_norm() {
	let temp = tempfile::tempdir().unwrap();
	let mut params = fixture(temp.path(), 0.25);
	let (program, edits, budget) = prepare(&params).unwrap();
	assert_eq!(program.before.len(), 4373);
	assert_eq!(program.after.len(), 4373);
	assert!(program.before[..4324]
		.iter()
		.zip(&program.after[..4324])
		.all(|(a, b)| a.to_bits() == b.to_bits()));
	assert_eq!(edits.len(), 1);
	assert_eq!(edits[0].index, 4372);
	assert_eq!(budget["actual_changed_words"], 1);
	assert_eq!(budget["artifact_patch_scope"], "standard");
	assert_eq!(budget["generic_edit_limit_unchanged"], 1024);
	params.maximum_update_l2_norm = 0.2_f64.next_down();
	assert!(prepare(&params)
		.err()
		.unwrap()
		.to_string()
		.contains("exceeds radius"));
	params.maximum_update_l2_norm = 1.;
	change_candidate(&mut params, |v| v["network"]["w1"][0][0] = json!(0.1));
	assert!(prepare(&params)
		.err()
		.unwrap()
		.to_string()
		.contains("protected base word"));
}

#[tokio::test]
async fn gauge_positive_negative_and_declared_cost_all_restore_neutral() {
	for (probability, cost, accepted) in [(0.25, 0., true), (0.75, 0., false), (0.25, 2., false)] {
		let temp = tempfile::tempdir().unwrap();
		let mut params = fixture(temp.path(), probability);
		params.declared_edit_cost = cost;
		let neutral = std::fs::read(&params.path).unwrap();
		let base = std::fs::read(&params.base_path).unwrap();
		let result = run_with_roots(
			params.clone(),
			&[temp.path().to_path_buf()],
			&temp.path().join("state"),
		)
		.await
		.unwrap();
		assert_eq!(result["accepted"], accepted, "{result}");
		assert_eq!(result["restored_neutral_bytes"], true);
		assert_eq!(result["original_base_preserved"], true);
		assert_eq!(result["candidate"]["reused"], false);
		assert_eq!(result["restoration"]["reused"], false);
		assert_eq!(result["budget"]["actual_changed_words"], 1);
		assert_eq!(result["native_neutral_file_creation_claimed"], false);
		assert_eq!(result["all_state_net_noninferiority_claimed"], false);
		assert_eq!(result["inference_cost_independently_calibrated"], false);
		let restored = tokio::fs::read(result["restoration"]["artifact_path"].as_str().unwrap())
			.await
			.unwrap();
		assert_eq!(restored, neutral);
		assert_eq!(tokio::fs::read(&params.path).await.unwrap(), neutral);
		assert_eq!(tokio::fs::read(&params.base_path).await.unwrap(), base);
		let candidate = tokio::fs::read(result["candidate"]["artifact_path"].as_str().unwrap())
			.await
			.unwrap();
		let offset = neutral.len() - 4373 * 8;
		assert_eq!(
			&candidate[..offset + 4324 * 8],
			&neutral[..offset + 4324 * 8]
		);
		assert_ne!(
			&candidate[offset + 4372 * 8..],
			&neutral[offset + 4372 * 8..]
		);
		let world = &result["quality"]["worlds"][0];
		assert!(world["states_enumerated"].as_u64().unwrap() > 100);
		if probability < 0.5 {
			assert!(world["root_gross_gain"]["lo"].as_f64().unwrap() > 0.999999999);
			assert_eq!(result["quality"]["all_state_gross_noninferiority"], true);
		} else {
			assert!(world["root_gross_gain"]["hi"].as_f64().unwrap() < -0.999999999);
			assert!(world["certified_negative_states"].as_u64().unwrap() > 0);
		}
	}
}

#[tokio::test]
async fn neutral_gauge_plan_has_zero_edits_and_no_publication() {
	let temp = tempfile::tempdir().unwrap();
	let (a, _, w) = source(0.25);
	let mut params = request(temp.path(), a.clone(), a, w);
	params.operation = Operation::Plan;
	params.maximum_update_l2_norm = 0.;
	let state = temp.path().join("state");
	let result = run_with_roots(params.clone(), &[temp.path().to_path_buf()], &state)
		.await
		.unwrap();
	assert_eq!(result["accepted"], false);
	assert_eq!(result["quality"]["all_state_gross_noninferiority"], true);
	assert_eq!(result["quality"]["verdict"], "NO_STRICT_VALUE_GAIN");
	assert_eq!(result["budget"]["actual_changed_words"], 0);
	assert_eq!(result["artifacts_published"], false);
	assert!(!state.exists());
	params.operation = Operation::Roundtrip;
	assert!(prepare(&params)
		.err()
		.unwrap()
		.to_string()
		.contains("requires a changed tail word"));
}

#[tokio::test]
async fn forged_neutral_prefix_tail_or_metadata_is_refused_before_publication() {
	for kind in 0..3 {
		let temp = tempfile::tempdir().unwrap();
		let mut params = fixture(temp.path(), 0.25);
		let mut bytes = std::fs::read(&params.path).unwrap();
		if kind < 2 {
			let offset = bytes.len() - 4373 * 8;
			let index = if kind == 0 { 0 } else { 4372 };
			bytes[offset + index * 8..offset + (index + 1) * 8]
				.copy_from_slice(&0.25_f64.to_le_bytes());
		} else {
			let position = bytes
				.windows(SCHEMA.len())
				.position(|w| w == SCHEMA.as_bytes())
				.unwrap();
			bytes[position] = b'x';
		}
		std::fs::write(&params.path, &bytes).unwrap();
		params.expected_sha256 = sha(&bytes);
		let state = temp.path().join("state");
		let error = run_with_roots(params, &[temp.path().to_path_buf()], &state)
			.await
			.unwrap_err();
		assert!(error.to_string().contains("canonical metadata or payload"));
		assert!(!state.exists());
	}
}

#[tokio::test]
async fn gauge_numerical_failure_after_publication_still_inverts_all_bytes() {
	let temp = tempfile::tempdir().unwrap();
	let (mut a, mut b, w) = source(0.25);
	a["confusion"] = json!([[0.8, 0.5], [0.5, 0.5]]);
	b["confusion"] = a["confusion"].clone();
	let params = request(temp.path(), a, b, w);
	let neutral = std::fs::read(&params.path).unwrap();
	let result = run_with_roots(
		params,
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
	assert_eq!(result["restored_neutral_bytes"], true);
	assert_eq!(
		tokio::fs::read(result["restoration"]["artifact_path"].as_str().unwrap())
			.await
			.unwrap(),
		neutral
	);
}

#[test]
fn gauge_replay_reports_actual_arithmetic_and_actual_body_calls() {
	let (a, b, w) = source(0.25);
	let program = policy::admit_confidence_gauge(a, b).unwrap();
	let public = w.to_string();
	let rows = policy::replay_gauge(
		&program,
		&public,
		&sha(public.as_bytes()),
		Instant::now() + Duration::from_secs(30),
	)
	.unwrap();
	assert!(rows.len() > 100);
	for row in rows {
		assert_eq!(row.hidden_f64_le_hex.len(), 49 * 16);
		assert_eq!(row.baseline_scores_f64_le_hex.len(), 6 * 16);
		assert_eq!(row.candidate_scores_f64_le_hex.len(), 6 * 16);
		assert_eq!(row.native_body_call_indicator, 1);
		assert_eq!(row.native_appended_head_call_indicator, 1);
		assert_eq!(row.baseline_action, 5);
		assert_eq!(row.candidate_action, 4);
		// +/-0.1 sigmoid confidences are read from native words, not assumed equal.
		assert_eq!(row.confidences_and_shift_f64_le_hex.len(), 3 * 16);
		assert!(!row.state.terminal);
	}
}

#[test]
fn gauge_caller_cannot_inject_hidden_scores_or_unknown_arithmetic() {
	let temp = tempfile::tempdir().unwrap();
	let params = fixture(temp.path(), 0.25);
	for key in [
		"hidden",
		"candidate_scores",
		"branch_absolute_error_bound",
		"control_expression",
	] {
		let mut value = serde_json::to_value(&params).unwrap();
		value[key] = json!(0);
		assert!(serde_json::from_value::<Params>(value).is_err());
	}
}
