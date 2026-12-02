// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Original-domain, explicit architecture and native semantic-inverse controls.

use super::*;

fn fixture(root: &Path, probability: f64) -> Params {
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
				row[7] = 1. - probability;
				row[23] = probability;
			}
			row
		})
		.collect();
	original["core"]["tables"] = json!([{"dt":1.,"drive":0,"matrix":matrix}]);
	original["confusion"] = json!([[0.5, 0.5], [0.5, 0.5]]);
	original["network"] = json!({"w1":vec![vec![0.;85];48],"b1":vec![0.;48],
		"w2":vec![vec![0.;48];4],"b2":[-1.,-1.,-1.,0.1]});
	// This unused direction gives the synthetic radius a nontrivial scale while
	// leaving every original hidden/score word independent of the proposed edit.
	original["network"]["w2"][0][0] = json!(8.);
	let checkpoint_json = original.to_string();
	let program = policy::admit_analytic_terminal(original.clone(), original).unwrap();
	let body: Vec<_> = program.before[..policy::NETWORK_WORDS]
		.iter()
		.flat_map(|v| v.to_le_bytes())
		.collect();
	let mut header = serde_json::to_vec(&json!({"__metadata__":{
		"schema":"hepta.fit53.lossless-network-overlay.v1","original_checkpoint_json":checkpoint_json,
		"original_checkpoint_sha256":sha(checkpoint_json.as_bytes())},
		"network.f64":{"dtype":"F64","shape":[4324],"data_offsets":[0,body.len()]}}))
	.unwrap();
	while !header.len().is_multiple_of(8) {
		header.push(b' ');
	}
	let mut base = (header.len() as u64).to_le_bytes().to_vec();
	base.extend(header);
	base.extend(body);
	let base_sha = sha(&base);
	let base_path = root.join("base.safetensors");
	std::fs::write(&base_path, &base).unwrap();
	let neutral = container(&checkpoint_json, &base_sha, &program.before).unwrap();
	let path = root.join("neutral.safetensors");
	std::fs::write(&path, &neutral).unwrap();
	let mut public: Value = serde_json::from_str(&request.public_json).unwrap();
	public["duration"] = json!(vec![1.; 6]);
	public["drive"] = json!(vec![0; 6]);
	public["reliability"] = json!(vec![1.; 6]);
	public["read_delay"] = json!(vec![1; 6]);
	public["read_price"] = json!(vec![0.125; 6]);
	public["latency_price"] = json!(0.25);
	public["repair_price"] = json!(0.125);
	public["failure_probability"] = json!(0.);
	public["prior_distance"] = json!(0.375);
	let public_json = public.to_string();
	Params {
		operation: Operation::Roundtrip,
		profile: analytic::RAW_PROFILE.into(),
		expected_implementation_sha256: implementation_sha256(),
		base_path: base_path.display().to_string(),
		expected_base_sha256: base_sha,
		path: path.display().to_string(),
		expected_sha256: sha(&neutral),
		expected_checkpoint_sha256: sha(checkpoint_json.as_bytes()),
		expected_candidate_checkpoint_sha256: sha(checkpoint_json.as_bytes()),
		candidate_checkpoint_json: checkpoint_json.clone(),
		checkpoint_json,
		worlds: vec![PublicSchedule {
			expected_public_sha256: sha(public_json.as_bytes()),
			public_json,
		}],
		declared_q_edit_cost: 0.,
		declared_program_change_cost: 0.,
		minimum_net_gain: 0.,
	}
}

fn change_candidate(params: &mut Params, update: impl FnOnce(&mut Value)) {
	let mut candidate: Value = serde_json::from_str(&params.candidate_checkpoint_json).unwrap();
	update(&mut candidate);
	params.candidate_checkpoint_json = candidate.to_string();
	params.expected_candidate_checkpoint_sha256 = sha(params.candidate_checkpoint_json.as_bytes());
}

#[test]
fn analytic_terminal_original_q_domain_and_every_non_q_word_are_protected() {
	let root = tempfile::tempdir().unwrap();
	let request = fixture(root.path(), 0.25);
	let (program, edits, budget) = prepare(&request).unwrap();
	assert_eq!(program.before.len(), 4472);
	assert_eq!(program.after.len(), 4472);
	assert_eq!(edits.len(), 1);
	assert_eq!(edits[0].index, 4471);
	assert_eq!(budget["selector_transition"]["included_in_Q_radius"], false);
	assert_eq!(budget["same_architecture_weight_edit_claimed"], false);
	assert!(program.before[..4324]
		.iter()
		.zip(&program.after[..4324])
		.all(|(a, b)| a.to_bits() == b.to_bits()));
	let mut out = request.clone();
	change_candidate(&mut out, |v| v["network"]["b2"][0] = json!(4.));
	assert!(prepare(&out)
		.err()
		.unwrap()
		.to_string()
		.contains("original R0"));
	for which in 0..3 {
		let mut invalid = request.clone();
		change_candidate(&mut invalid, |v| match which {
			0 => v["network"]["w1"][0][0] = json!(0.125),
			1 => v["network"]["b2"][3] = json!(0.2),
			_ => v["core"]["tables"][0]["matrix"][0][0] = json!(0.9),
		});
		assert!(prepare(&invalid).is_err());
	}
	let mut injected = serde_json::to_value(&request).unwrap();
	injected["posterior"] = json!([0.25]);
	assert!(serde_json::from_value::<Params>(injected).is_err());
}

#[tokio::test]
async fn analytic_terminal_native_gain_cost_and_no_gain_restore_original_score_program() {
	for (probability, cost, accepted) in [(0.25, 0., true), (0.25, 2., false), (0.5, 0., false)] {
		let root = tempfile::tempdir().unwrap();
		let mut request = fixture(root.path(), probability);
		request.declared_program_change_cost = cost;
		let neutral = tokio::fs::read(&request.path).await.unwrap();
		let base = tokio::fs::read(&request.base_path).await.unwrap();
		let result = run_with_roots(
			request.clone(),
			&[root.path().into()],
			&root.path().join("state"),
		)
		.await
		.unwrap();
		assert_eq!(result["accepted"], accepted, "{result}");
		assert_eq!(result["restored_neutral_bytes"], true, "{result}");
		assert_eq!(result["original_base_preserved"], true);
		assert_eq!(
			result["restored_original_score_program_verified"], true,
			"{result}"
		);
		assert_eq!(
			result["restoration_semantics"]["worlds"][0]["changed_actions"],
			0
		);
		let candidate = tokio::fs::read(result["candidate"]["artifact_path"].as_str().unwrap())
			.await
			.unwrap();
		assert_eq!(&candidate[candidate.len() - 8..], &1_f64.to_le_bytes());
		let restored = tokio::fs::read(result["restoration"]["artifact_path"].as_str().unwrap())
			.await
			.unwrap();
		assert_eq!(restored, neutral);
		assert_eq!(&restored[restored.len() - 8..], &0_f64.to_le_bytes());
		assert_eq!(tokio::fs::read(&request.path).await.unwrap(), neutral);
		assert_eq!(tokio::fs::read(&request.base_path).await.unwrap(), base);
	}
}

#[tokio::test]
async fn analytic_terminal_negative_q_policy_finishes_fixed_cohort_and_reverses_selector() {
	let root = tempfile::tempdir().unwrap();
	let mut request = fixture(root.path(), 0.25);
	change_candidate(&mut request, |v| v["network"]["b2"][0] = json!(1.));
	let mut second: Value = serde_json::from_str(&request.worlds[0].public_json).unwrap();
	second["id"] = json!("second-fixed-negative-world");
	let public_json = second.to_string();
	request.worlds.push(PublicSchedule {
		expected_public_sha256: sha(public_json.as_bytes()),
		public_json,
	});
	let result = run_with_roots(request, &[root.path().into()], &root.path().join("state"))
		.await
		.unwrap();
	assert_eq!(result["accepted"], false, "{result}");
	assert_eq!(result["quality"]["worlds_checked"], 2);
	assert_eq!(
		result["quality"]["complete_requested_cohort_evaluated"],
		true
	);
	assert!(result["quality"]["worlds"]
		.as_array()
		.unwrap()
		.iter()
		.all(|v| v["accepted"] == false));
	assert_eq!(result["restored_neutral_bytes"], true);
	assert_eq!(result["restored_original_score_program_verified"], true);
	assert_eq!(result["restoration_semantics"]["worlds_checked"], 2);
}

#[tokio::test]
async fn analytic_terminal_invalid_selector_and_canonical_identity_publish_nothing() {
	let root = tempfile::tempdir().unwrap();
	let mut request = fixture(root.path(), 0.25);
	let mut bytes = tokio::fs::read(&request.path).await.unwrap();
	let offset = bytes.len() - 8;
	bytes[offset..].copy_from_slice(&2_f64.to_le_bytes());
	tokio::fs::write(&request.path, &bytes).await.unwrap();
	request.expected_sha256 = sha(&bytes);
	let state = root.path().join("state");
	let error = run_with_roots(request, &[root.path().into()], &state)
		.await
		.unwrap_err();
	assert!(error.to_string().contains("canonical metadata or payload"));
	assert!(!state.exists());
}

#[test]
fn analytic_terminal_separate_costs_use_a_conservative_finite_sum() {
	let root = tempfile::tempdir().unwrap();
	let mut request = fixture(root.path(), 0.25);
	request.declared_q_edit_cost = 1.;
	request.declared_program_change_cost = f64::EPSILON / 4.;
	assert!(total_cost_upper(&request).unwrap() > 1.);
	request.declared_q_edit_cost = f64::MAX;
	request.declared_program_change_cost = f64::MAX;
	assert!(total_cost_upper(&request).is_err());
}

#[test]
fn analytic_terminal_native_audit_reports_full_internal_edges_and_neutral_words() {
	let root = tempfile::tempdir().unwrap();
	let request = fixture(root.path(), 0.25);
	let (program, _, _) = prepare(&request).unwrap();
	let neutral = policy::neutral_analytic_terminal(&program).unwrap();
	let w = &request.worlds[0];
	let deadline = Instant::now() + Duration::from_secs(10);
	for model in [&program, &neutral] {
		let rows = policy::replay_analytic_terminal(
			model,
			&w.public_json,
			&w.expected_public_sha256,
			deadline,
			false,
		)
		.unwrap();
		assert!(!rows.is_empty());
		for (index, row) in rows.iter().enumerate() {
			assert_eq!(row.native_state_index, index);
			assert_eq!(row.endpoint_interval_f64_le_hex.len(), 32);
			assert_eq!(row.positive_reward_interval_f64_le_hex.len(), 32);
			for (action, edges) in row.continuation_edges.iter().enumerate() {
				assert_eq!(!edges.is_empty(), row.legal[action + 1]);
				for edge in edges {
					assert!(edge.next_state_index < rows.len());
					assert!(rows[edge.next_state_index].state.tick > row.state.tick);
					assert_eq!(
						&edge.mass_interval_f64_le_hex[..16],
						&edge.mass_interval_f64_le_hex[16..]
					);
					assert_eq!(edge.fee_f64_le_hex.len(), 16);
				}
			}
			if row.native_appended_q_head_call_indicator == 0 {
				assert_eq!(
					row.baseline_scores_f64_le_hex,
					row.candidate_scores_f64_le_hex
				);
			} else {
				// With unchanged Q, the new program preserves the original Q reduction words.
				assert_eq!(
					&row.baseline_scores_f64_le_hex[16..64],
					&row.candidate_scores_f64_le_hex[16..64]
				);
			}
		}
	}
}
