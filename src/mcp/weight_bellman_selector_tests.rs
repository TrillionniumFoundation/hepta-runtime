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
	let mut program = policy::admit_analytic_terminal(original.clone(), original).unwrap();
	selector::bind_reference(&mut program).unwrap();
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
	let neutral = container(
		&checkpoint_json,
		&checkpoint_json,
		&base_sha,
		&program.before,
	)
	.unwrap();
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
		profile: selector::PROFILE.into(),
		expected_implementation_sha256: implementation_sha256(),
		base_path: base_path.display().to_string(),
		expected_base_sha256: base_sha,
		path: path.display().to_string(),
		expected_sha256: sha(&neutral),
		expected_checkpoint_sha256: sha(checkpoint_json.as_bytes()),
		expected_reference_checkpoint_sha256: sha(checkpoint_json.as_bytes()),
		reference_checkpoint_json: checkpoint_json.clone(),
		checkpoint_json,
		worlds: vec![PublicSchedule {
			expected_public_sha256: sha(public_json.as_bytes()),
			public_json,
		}],
		declared_reference_import_cost: 0.,
		declared_program_change_cost: 0.,
		minimum_net_gain: 0.,
	}
}

fn change_reference(params: &mut Params, update: impl FnOnce(&mut Value)) {
	let mut candidate: Value = serde_json::from_str(&params.reference_checkpoint_json).unwrap();
	update(&mut candidate);
	params.reference_checkpoint_json = candidate.to_string();
	params.expected_reference_checkpoint_sha256 = sha(params.reference_checkpoint_json.as_bytes());
}

fn bind_neutral(params: &mut Params) {
	let (program, _, _) = prepare(params).unwrap();
	let bytes = container(
		&params.checkpoint_json,
		&params.reference_checkpoint_json,
		&params.expected_base_sha256,
		&program.before,
	)
	.unwrap();
	std::fs::write(&params.path, &bytes).unwrap();
	params.expected_sha256 = sha(&bytes);
}

#[test]
fn bellman_selector_protects_reference_and_admits_only_original_q_domain() {
	let root = tempfile::tempdir().unwrap();
	let request = fixture(root.path(), 0.25);
	let mut changed = request.clone();
	change_reference(&mut changed, |v| v["network"]["b2"][0] = json!(-0.875));
	let (program, edits, budget) = prepare(&changed).unwrap();
	assert_eq!(edits.len(), 1);
	assert_eq!(edits[0].index, 4471);
	assert_eq!(budget["mutable_Q_words"], 0);
	assert_eq!(budget["reference_changed_Q_words_from_original"], 1);
	assert_eq!(budget["reference_Q_words_modified_in_transaction"], false);
	assert!(program.before[..4471]
		.iter()
		.zip(&program.after[..4471])
		.all(|(a, b)| a.to_bits() == b.to_bits()));
	assert_eq!(program.before[4471].to_bits(), 0);
	assert_eq!(program.after[4471], 1.);
	let mut out = request.clone();
	change_reference(&mut out, |v| v["network"]["b2"][0] = json!(4.));
	assert!(prepare(&out)
		.err()
		.unwrap()
		.to_string()
		.contains("original R0"));
	for which in 0..3 {
		let mut invalid = request.clone();
		change_reference(&mut invalid, |v| match which {
			0 => v["network"]["w1"][0][0] = json!(0.125),
			1 => v["network"]["b2"][3] = json!(0.2),
			_ => v["core"]["tables"][0]["matrix"][0][0] = json!(0.9),
		});
		assert!(prepare(&invalid).is_err());
	}
	for field in [
		"state_graph",
		"hidden",
		"posterior",
		"actions",
		"scores",
		"certificate",
	] {
		let mut injected = serde_json::to_value(&request).unwrap();
		injected[field] = json!([]);
		assert!(serde_json::from_value::<Params>(injected).is_err());
	}
}

#[tokio::test]
async fn bellman_selector_reference_requires_noninferiority_not_strict_gain() {
	for (probability, cost, accepted) in [(0.25, 0., true), (0.25, 2., false), (0.5, 0., false)] {
		let root = tempfile::tempdir().unwrap();
		let mut request = fixture(root.path(), probability);
		request.declared_program_change_cost = cost;
		let old = std::fs::read(&request.path).unwrap();
		let base = std::fs::read(&request.base_path).unwrap();
		let result = run_with_roots(
			request.clone(),
			&[root.path().into()],
			&root.path().join("state"),
		)
		.await
		.unwrap();
		assert_eq!(result["accepted"], accepted, "{result}");
		assert_eq!(result["reference_strict_gain_required"], false);
		assert_eq!(result["derived_patch"]["changed_words"], 1);
		assert_eq!(result["restored_neutral_bytes"], true, "{result}");
		assert_eq!(
			result["restored_original_score_program_verified"], true,
			"{result}"
		);
		assert_eq!(result["original_base_preserved"], true);
		assert_eq!(
			result["restoration_semantics"]["native_reference_head_calls"],
			0
		);
		let w = &result["quality"]["worlds"][0];
		assert_eq!(
			w["exact_envelope"]["all_state_point_dominance_of_both_references"],
			true
		);
		if accepted {
			assert_eq!(
				w["reference_guard"]["root_gross_gain"],
				json!({"lo":0.,"hi":0.})
			);
			assert_eq!(w["reference_guard"]["accepted"], true);
		}
		if probability == 0.5 {
			assert!(
				w["unresolved_states"].as_u64().unwrap() > 0,
				"point zero must not clamp the interval guard"
			);
		}
		let candidate =
			std::fs::read(result["candidate"]["artifact_path"].as_str().unwrap()).unwrap();
		let restored =
			std::fs::read(result["restoration"]["artifact_path"].as_str().unwrap()).unwrap();
		assert_eq!(candidate[..candidate.len() - 8], old[..old.len() - 8]);
		assert_eq!(&candidate[candidate.len() - 8..], &1_f64.to_le_bytes());
		assert_eq!(restored, old);
		assert_eq!(std::fs::read(&request.path).unwrap(), old);
		assert_eq!(std::fs::read(&request.base_path).unwrap(), base);
	}
}

#[tokio::test]
async fn bellman_selector_fixes_unsafe_reference_actions_and_finishes_both_worlds() {
	let root = tempfile::tempdir().unwrap();
	let mut request = fixture(root.path(), 0.25);
	change_reference(&mut request, |v| v["network"]["b2"][0] = json!(1.));
	bind_neutral(&mut request);
	let mut second: Value = serde_json::from_str(&request.worlds[0].public_json).unwrap();
	second["id"] = json!("second-fixed-selector-world");
	let public_json = second.to_string();
	request.worlds.push(PublicSchedule {
		expected_public_sha256: sha(public_json.as_bytes()),
		public_json,
	});
	let result = run_with_roots(request, &[root.path().into()], &root.path().join("state"))
		.await
		.unwrap();
	assert_eq!(result["quality"]["worlds_checked"], 2);
	assert_eq!(
		result["quality"]["complete_requested_cohort_evaluated"],
		true
	);
	for world in result["quality"]["worlds"].as_array().unwrap() {
		assert_eq!(
			world["exact_envelope"]["selected_actions_satisfy_fixed_envelope"],
			true
		);
		assert!(
			world["exact_envelope"]["changed_actions_from_reference"]
				.as_u64()
				.unwrap() > 0
		);
	}
	assert_eq!(result["restored_neutral_bytes"], true);
	assert_eq!(result["restored_original_score_program_verified"], true);
	assert_eq!(result["restoration_semantics"]["worlds_checked"], 2);
}

#[tokio::test]
async fn bellman_selector_invalid_neutral_flag_or_reference_program_publishes_nothing() {
	for metadata in [false, true] {
		let root = tempfile::tempdir().unwrap();
		let mut request = fixture(root.path(), 0.25);
		let mut bytes = std::fs::read(&request.path).unwrap();
		if metadata {
			let mut reference: Value =
				serde_json::from_str(&request.reference_checkpoint_json).unwrap();
			reference["network"]["b2"][0] = json!(-0.875);
			let (program, _, _) = prepare(&request).unwrap();
			bytes = container(
				&request.checkpoint_json,
				&reference.to_string(),
				&request.expected_base_sha256,
				&program.before,
			)
			.unwrap();
		} else {
			let offset = bytes.len() - 8;
			bytes[offset..].copy_from_slice(&2_f64.to_le_bytes());
		}
		std::fs::write(&request.path, &bytes).unwrap();
		request.expected_sha256 = sha(&bytes);
		let state = root.path().join("state");
		assert!(run_with_roots(request, &[root.path().into()], &state)
			.await
			.unwrap_err()
			.to_string()
			.contains("canonical metadata or payload"));
		assert!(!state.exists());
	}
}

#[test]
fn bellman_selector_audit_retains_exact_topology_reference_and_neutral_semantics() {
	let root = tempfile::tempdir().unwrap();
	let request = fixture(root.path(), 0.25);
	let (program, _, _) = prepare(&request).unwrap();
	let neutral = selector::neutral(&program).unwrap();
	let w = &request.worlds[0];
	let deadline = Instant::now() + Duration::from_secs(10);
	let active = selector::audit(
		&program,
		&w.public_json,
		&w.expected_public_sha256,
		deadline,
	)
	.unwrap();
	for row in active["rows"].as_array().unwrap() {
		let exact = &row["exact_envelope"];
		let selected = exact["selected_action"].as_u64().unwrap();
		assert_ne!(
			exact["safe_action_mask"].as_u64().unwrap() & (1 << selected),
			0
		);
		assert_eq!(
			row["native_reference"]["native_state_index"],
			exact["native_state_index"]
		);
		assert!(
			row["native_reference"]["state_key_hex"]
				.as_str()
				.unwrap()
				.len() > 2
		);
	}
	let restored = selector::audit(
		&neutral,
		&w.public_json,
		&w.expected_public_sha256,
		deadline,
	)
	.unwrap();
	for row in restored["rows"].as_array().unwrap() {
		assert_eq!(
			row["baseline_scores_f64_le_hex"],
			row["candidate_scores_f64_le_hex"]
		);
		assert_eq!(row["native_appended_q_head_call_indicator"], 0);
	}
}

#[test]
fn bellman_selector_cost_and_resource_domains_cannot_be_widened_by_a_request() {
	let root = tempfile::tempdir().unwrap();
	let mut request = fixture(root.path(), 0.25);
	request.declared_reference_import_cost = 1.;
	request.declared_program_change_cost = f64::EPSILON / 4.;
	assert!(total_cost_upper(&request).unwrap() > 1.);
	request.declared_reference_import_cost = f64::MAX;
	request.declared_program_change_cost = f64::MAX;
	assert!(total_cost_upper(&request).is_err());
	let mut request = fixture(root.path(), 0.25);
	request
		.worlds
		.extend([request.worlds[0].clone(), request.worlds[0].clone()]);
	assert!(prepare(&request).is_err());
}
