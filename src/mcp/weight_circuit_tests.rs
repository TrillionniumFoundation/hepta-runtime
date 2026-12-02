// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact layout and immutable authenticated inspection controls.

use super::*;

pub(in crate::mcp) fn request(policy: &weight_policy::Params) -> Params {
	Params {
		profile: circuit::PROFILE.into(),
		expected_implementation_sha256: implementation_sha256(),
		path: policy.path.clone(),
		expected_sha256: policy.expected_sha256.clone(),
		checkpoint_json: policy.checkpoint_json.clone(),
		expected_checkpoint_sha256: policy.expected_checkpoint_sha256.clone(),
	}
}

#[tokio::test]
async fn exact_ir_covers_every_word_once_and_preserves_real_input_semantics() {
	let temp = tempfile::tempdir().unwrap();
	let policy = weight_policy::tests::fixture(temp.path());
	let original = tokio::fs::read(&policy.path).await.unwrap();
	let source = inspect_with_roots(&request(&policy), &[temp.path().to_path_buf()])
		.await
		.unwrap();
	assert_eq!(source.source_bytes, original);
	assert_eq!(source.ir.inputs.len(), 85);
	assert_eq!(source.ir.inputs[3].name, "sunk_charges");
	assert_eq!(source.ir.inputs[83].name, "bank_7");
	assert!(source.ir.inputs[83].meaning.contains("X at deadline6 > 0"));
	let mut owners = [0_u8; 4324];
	for node in &source.ir.nodes {
		for span in &node.parameters {
			for index in 0..span.word_count {
				owners[span.first_word + index * span.stride_words] += 1;
			}
		}
	}
	assert!(owners.iter().all(|count| *count == 1));
	let belief = source
		.ir
		.nodes
		.iter()
		.find(|node| node.id == "BeliefLogit")
		.unwrap();
	assert_eq!(
		(
			belief.parameters[0].first_word,
			belief.parameters[0].word_count
		),
		(4272, 48)
	);
	assert_eq!(
		(
			belief.parameters[1].first_word,
			belief.parameters[1].word_count
		),
		(4323, 1)
	);
	assert_eq!(
		source.ir.sunk_charge_weight_words,
		(0..48).map(|row| 85 * row + 3).collect::<Vec<_>>()
	);
	assert!(source
		.ir
		.hidden_signed_permutation_scope
		.starts_with("AlgebraicOnly"));
	assert!(!source.ir.first_passage_operator_present);
	assert!(!source.ir.reset_hit_operator_present);
	assert!(!source.ir.native_forward_executed);
	assert!(!source.ir.transition_law_qualified);
	assert_eq!(tokio::fs::read(&policy.path).await.unwrap(), original);
	let repeat = inspect_with_roots(&request(&policy), &[temp.path().to_path_buf()])
		.await
		.unwrap();
	assert_eq!(repeat.ir_sha256, source.ir_sha256);
	assert!(
		serde_json::to_vec(&receipt(&request(&policy), &source))
			.unwrap()
			.len() < 65536
	);
}

#[tokio::test]
async fn inspection_rejects_forged_complete_payload_and_wrong_checkpoint_contract() {
	let temp = tempfile::tempdir().unwrap();
	let policy = weight_policy::tests::fixture(temp.path());
	let mut input = request(&policy);
	let mut bytes = tokio::fs::read(&policy.path).await.unwrap();
	let end = bytes.len();
	bytes[end - 8..].copy_from_slice(&1_f64.to_le_bytes());
	tokio::fs::write(&policy.path, &bytes).await.unwrap();
	input.expected_sha256 = sha(&bytes);
	assert!(inspect_with_roots(&input, &[temp.path().to_path_buf()])
		.await
		.is_err());
	let mut value: Value = serde_json::from_str(&input.checkpoint_json).unwrap();
	value["target"] = json!("first passage");
	assert!(circuit::describe(&value.to_string()).is_err());
}
