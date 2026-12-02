// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Independent scope, exact-word, value and compensation controls for B49.

use super::*;

fn model_and_public() -> (Value, Value) {
	let envelope = weight_semantic::weight_semantic_tests::fixture();
	let request: weight_semantic::core::ReplayParams =
		serde_json::from_str(&envelope.request_json).unwrap();
	let mut model: Value = serde_json::from_str(&request.checkpoint_json).unwrap();
	// Every transition has the same 3/4 negative, 1/4 positive distribution.
	// The decoder is uninformative, so arbitrary causal histories do not change it.
	let mut row = vec![0.; 33];
	row[0] = 0.75;
	row[30] = 0.25;
	model["core"]["tables"][0]["matrix"] = json!(vec![row; 33]);
	model["confusion"] = json!([[0.5, 0.5], [0.5, 0.5]]);
	model["network"]["b2"] = json!([0.6, 0.0, 0.0, 1.0]);
	let mut public: Value = serde_json::from_str(&request.public_json).unwrap();
	public["latency_price"] = json!(0.017);
	public["read_price"] = json!([0.11, 0.17, 0.13, 0.07, 0.19, 0.03]);
	public["repair_price"] = json!(0.05);
	(model, public)
}

fn fixture(root: &Path) -> Params {
	let (original, public) = model_and_public();
	let mut candidate = original.clone();
	candidate["network"]["b2"][3] = json!(-1.0);
	let checkpoint_json = original.to_string();
	let candidate_checkpoint_json = candidate.to_string();
	let program = b49::admit(original, candidate).unwrap();
	let bytes = payload(&program.before);
	let mut header = serde_json::to_vec(&json!({
		"__metadata__":{"schema":"hepta.fit53.lossless-network-overlay.v1",
			"original_checkpoint_sha256":sha(checkpoint_json.as_bytes()),"original_checkpoint_json":checkpoint_json},
		TENSOR:{"dtype":"F64","shape":[4324],"data_offsets":[0,bytes.len()]}
	})).unwrap();
	while !header.len().is_multiple_of(8) {
		header.push(b' ');
	}
	let mut source = (header.len() as u64).to_le_bytes().to_vec();
	source.extend(header);
	source.extend(bytes);
	let path = root.join("actual-layout.safetensors");
	std::fs::write(&path, &source).unwrap();
	let public_json = public.to_string();
	Params {
		operation: Operation::Roundtrip,
		profile: b49::PROFILE.into(),
		expected_implementation_sha256: implementation_sha256(),
		path: path.display().to_string(),
		expected_sha256: sha(&source),
		expected_checkpoint_sha256: sha(checkpoint_json.as_bytes()),
		checkpoint_json,
		expected_candidate_checkpoint_sha256: sha(candidate_checkpoint_json.as_bytes()),
		candidate_checkpoint_json,
		worlds: vec![PublicSchedule {
			expected_public_sha256: sha(public_json.as_bytes()),
			public_json,
		}],
		maximum_update_l2_norm: 3.,
		declared_edit_cost: 0.,
		minimum_net_gain: 0.,
	}
}

fn change_candidate(params: &mut Params, change: impl FnOnce(&mut Value)) {
	let mut value: Value = serde_json::from_str(&params.candidate_checkpoint_json).unwrap();
	change(&mut value);
	params.candidate_checkpoint_json = value.to_string();
	params.expected_candidate_checkpoint_sha256 = sha(params.candidate_checkpoint_json.as_bytes());
}

#[test]
fn f64_budget_uses_exact_words_and_protects_body_q_and_physics() {
	let temp = tempfile::tempdir().unwrap();
	let mut params = fixture(temp.path());
	params.maximum_update_l2_norm = 2.;
	let (_, edits, budget) = prepare(&params).unwrap();
	assert_eq!(edits.len(), 1);
	assert_eq!(edits[0].index, 4323);
	assert_eq!(edits[0].expected_hex, "000000000000f03f");
	assert_eq!(edits[0].replacement_hex, "000000000000f0bf");
	assert_eq!(budget["within_budget"], true);
	params.maximum_update_l2_norm = 2.0_f64.next_down();
	assert!(prepare(&params)
		.err()
		.unwrap()
		.to_string()
		.contains("exceeds radius"));
	for pointer in [
		"/network/w1/0/3",
		"/network/w2/0/0",
		"/core/tables/0/matrix/0/0",
	] {
		let mut modified = fixture(temp.path());
		change_candidate(&mut modified, |value| {
			*value.pointer_mut(pointer).unwrap() = json!(0.125)
		});
		assert!(prepare(&modified)
			.err()
			.unwrap()
			.to_string()
			.contains("outside the 49"));
	}
	let mut wrong = fixture(temp.path());
	wrong.expected_implementation_sha256 = "0".repeat(64);
	assert!(prepare(&wrong)
		.err()
		.unwrap()
		.to_string()
		.contains("implementation identity"));
}

#[tokio::test]
async fn beneficial_full_policy_f64_candidate_and_inverse_are_authenticated() {
	let temp = tempfile::tempdir().unwrap();
	let params = fixture(temp.path());
	let original = std::fs::read(&params.path).unwrap();
	let source = params.expected_sha256.clone();
	let result = run_with_roots(
		params,
		&[temp.path().to_path_buf()],
		&temp.path().join("state"),
	)
	.await
	.unwrap();
	assert_eq!(result["accepted"], true, "{result}");
	assert_eq!(result["restored_original_bytes"], true);
	assert_eq!(result["restoration"]["sha256"], source);
	assert_eq!(result["quality"]["all_state_gross_noninferiority"], true);
	assert!(
		result["quality"]["uniform_cohort_mean_gross_gain_lower"]
			.as_f64()
			.unwrap() > 0.99
	);
	assert!(result["quality"]["states_enumerated"].as_u64().unwrap() > 100);
	let restored = result["restoration"]["artifact_path"].as_str().unwrap();
	assert_eq!(tokio::fs::read(restored).await.unwrap(), original);
	assert_eq!(
		tokio::fs::read(temp.path().join("actual-layout.safetensors"))
			.await
			.unwrap(),
		original
	);
}

#[tokio::test]
async fn changed_continuation_or_excessive_cost_refuses_and_restores() {
	for change_stop in [false, true] {
		let temp = tempfile::tempdir().unwrap();
		let mut params = fixture(temp.path());
		if change_stop {
			change_candidate(&mut params, |value| {
				value["network"]["b2"][3] = json!(-100.)
			});
			params.maximum_update_l2_norm = 200.;
		} else {
			params.declared_edit_cost = 2.;
		}
		let original = std::fs::read(&params.path).unwrap();
		let result = run_with_roots(
			params,
			&[temp.path().to_path_buf()],
			&temp.path().join("state"),
		)
		.await
		.unwrap();
		assert_eq!(result["accepted"], false, "{result}");
		assert_eq!(result["restored_original_bytes"], true);
		if change_stop {
			assert_eq!(result["quality"]["verdict"], "COUNTEREXAMPLE_REFUSED");
			assert_eq!(
				result["quality"]["worlds"][0]["reason"],
				"STOP_OR_CONTINUATION_ACTION_CHANGED"
			);
		} else {
			assert_eq!(result["quality"]["verdict"], "NO_STRICT_VALUE_GAIN");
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
async fn incomplete_numerical_certificate_refuses_after_publication_and_restores() {
	let temp = tempfile::tempdir().unwrap();
	let mut params = fixture(temp.path());
	// This is a valid original endpoint decoder, but outside the new stronger
	// numerical theorem. Rebuild the bound immutable container, not a loose claim.
	let mut original: Value = serde_json::from_str(&params.checkpoint_json).unwrap();
	original["confusion"] = json!([[0.999, 0.001], [0.001, 0.999]]);
	let old_json = params.checkpoint_json.clone();
	params.checkpoint_json = original.to_string();
	params.expected_checkpoint_sha256 = sha(params.checkpoint_json.as_bytes());
	let mut candidate = original;
	candidate["network"]["b2"][3] = json!(-1.);
	params.candidate_checkpoint_json = candidate.to_string();
	params.expected_candidate_checkpoint_sha256 = sha(params.candidate_checkpoint_json.as_bytes());
	let bytes = std::fs::read(&params.path).unwrap();
	let size = u64::from_le_bytes(bytes[..8].try_into().unwrap()) as usize;
	let mut header: Value = serde_json::from_slice(&bytes[8..8 + size]).unwrap();
	assert_eq!(header["__metadata__"]["original_checkpoint_json"], old_json);
	header["__metadata__"]["original_checkpoint_json"] = json!(params.checkpoint_json);
	header["__metadata__"]["original_checkpoint_sha256"] = json!(params.expected_checkpoint_sha256);
	let mut encoded = serde_json::to_vec(&header).unwrap();
	while !encoded.len().is_multiple_of(8) {
		encoded.push(b' ');
	}
	let mut new_file = (encoded.len() as u64).to_le_bytes().to_vec();
	new_file.extend(encoded);
	new_file.extend(&bytes[8 + size..]);
	std::fs::write(&params.path, &new_file).unwrap();
	params.expected_sha256 = sha(&new_file);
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
	assert_eq!(result["restored_original_bytes"], true);
	assert!(result["quality"]["error"]
		.as_str()
		.unwrap()
		.contains("posterior-error certificate"));
	assert_eq!(
		tokio::fs::read(result["restoration"]["artifact_path"].as_str().unwrap())
			.await
			.unwrap(),
		new_file
	);
}

#[tokio::test]
async fn read_only_plan_publishes_nothing_and_rejects_a_forged_parameter_payload() {
	let temp = tempfile::tempdir().unwrap();
	let mut params = fixture(temp.path());
	params.operation = Operation::Plan;
	let state = temp.path().join("state");
	let result = run_with_roots(params.clone(), &[temp.path().to_path_buf()], &state)
		.await
		.unwrap();
	assert_eq!(result["accepted"], true);
	assert_eq!(result["artifacts_published"], false);
	assert!(!state.exists());
	let mut bytes = std::fs::read(&params.path).unwrap();
	let length = bytes.len();
	bytes[length - 8..].copy_from_slice(&0.5_f64.to_le_bytes());
	std::fs::write(&params.path, &bytes).unwrap();
	params.expected_sha256 = sha(&bytes);
	assert!(run_with_roots(params, &[temp.path().to_path_buf()], &state)
		.await
		.err()
		.unwrap()
		.to_string()
		.contains("network payload differs"));
	assert!(!state.exists());
}
