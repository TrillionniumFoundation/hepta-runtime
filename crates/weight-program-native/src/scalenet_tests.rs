// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Manufactured controls only; no user checkpoint or measured DEV arrays are embedded.
use super::*;
use serde_json::json;

fn layout_bytes() -> Vec<u8> {
	serde_json::to_vec(&json!({
		"schema":"hepta.scalenet.complete-f32-layout.v1","storage":"F32_LE",
		"total_words":layout::WORDS,"editable_names":layout::EDIT_NAMES,
		"tensors":layout::SPECS.iter().map(|s|json!({
			"name":s.name,"shape":s.shape,"word_offset":s.offset,"count":s.count
		})).collect::<Vec<_>>()
	}))
	.unwrap()
}
fn checkpoint() -> Checkpoint {
	let mut bytes = vec![0u8; layout::BYTES];
	bytes[..4].copy_from_slice(&1.0f32.to_bits().to_le_bytes());
	let last = bytes.len() - 4;
	bytes[last..].copy_from_slice(&(-0.0f32).to_bits().to_le_bytes());
	let layout = layout_bytes();
	Checkpoint {
		sha256: encoding::sha(&bytes),
		bytes_hex: encoding::hex(&bytes),
		layout_sha256: encoding::sha(&layout),
		layout_hex: encoding::hex(&layout),
	}
}
fn set_center_half(c: &Checkpoint) -> Image {
	let parent = c.admit().unwrap();
	let mut raw = parent.bytes.clone();
	raw[layout::EDIT_START * 4..layout::EDIT_START * 4 + 4]
		.copy_from_slice(&0.5f32.to_bits().to_le_bytes());
	let sha = encoding::sha(&raw);
	Image::admit(raw, &sha, parent.layout, &parent.layout_sha).unwrap()
}
fn instructions(values: Value) -> Vec<Instruction> {
	serde_json::from_value(values).unwrap()
}
fn add_half() -> Vec<Instruction> {
	instructions(json!([{"target":"center","rect":[0,1,0,1],
        "operation":{"opcode":"add","alpha_word":"3ff0000000000000","delta_words":["3fe0000000000000"]}}]))
}
fn artifact(name: Option<&str>, bytes: usize, sha: &str) -> Value {
	let mut value = json!({"bytes":bytes,"sha256":sha});
	if let Some(name) = name {
		value["name"] = json!(name);
	}
	value
}
fn metric(r10: f64, r10_hex: &str) -> Value {
	let hash = "1".repeat(64);
	let mut arrays = serde_json::Map::new();
	for name in [
		"direction_ai",
		"direction_at",
		"direction_ia",
		"direction_it",
		"direction_ta",
		"direction_ti",
	] {
		arrays.insert(
			name.into(),
			json!({"bytes":32000,"dtype":"<f8","shape":[1000,4],"sha256":hash}),
		);
	}
	for name in ["embedding_view0", "embedding_view1", "embedding_view2"] {
		arrays.insert(
			name.into(),
			json!({"bytes":64000,"dtype":"<f4","shape":[1000,16],"sha256":hash}),
		);
	}
	json!({"mean_r10":r10,"mean_r10_hex":r10_hex,"mean_mrr":0.5,"mean_mrr_hex":"0x1.0000000000000p-1",
        "no_new_neural_or_rank_evaluation":true,
        "original_array_archive":{"bytes":386344,"name":"dev-evaluation.npz","sha256":hash,"arrays":arrays},
        "original_evaluation_receipt":artifact(Some("dev-EVALUATION.json"),1000,&hash)})
}
fn receipt(c: &Checkpoint, candidate: &Image, improving: bool) -> Value {
	let hash = "1".repeat(64);
	json!({
		"schema":"hepta.scalenet.external-readonly-DEV-binding.v1",
		"baseline":metric(0.25,"0x1.0000000000000p-2"),
		"candidate":if improving {metric(0.5,"0x1.0000000000000p-1")} else {metric(0.125,"0x1.0000000000000p-3")},
		"candidate_state":artifact(Some("STATE.f32"),layout::BYTES,&candidate.sha),
		"parent_state":artifact(Some("STATE.f32"),layout::BYTES,&c.sha256),
		"layout":artifact(Some("LAYOUT.json"),candidate.layout.len(),&c.layout_sha256),
		"original_checkpoint":artifact(None,4200045,&hash),
		"original_direct_result":artifact(None,47683,&hash),
		"original_evaluator_sha256":hash,
		"criterion":"strict meanR10 gain AND nondecreasing meanMRR",
		"decision":if improving {"ACCEPT"}else{"REJECT"},
		"external_evaluation_truth_requires_trusted_source_owner":true,"production_adoption":false
	})
}
fn gate(raw: Vec<u8>) -> ExternalDevGate {
	ExternalDevGate {
		receipt_sha256: encoding::sha(&raw),
		receipt_hex: encoding::hex(&raw),
		expected_evaluator_sha256: "1".repeat(64),
		expected_original_checkpoint_sha256: "1".repeat(64),
		expected_direct_result_sha256: "1".repeat(64),
	}
}
fn receipt_gate(c: &Checkpoint, candidate: &Image, improving: bool) -> ExternalDevGate {
	gate(serde_json::to_vec(&receipt(c, candidate, improving)).unwrap())
}
fn assert_restored(report: &Value, c: &Checkpoint) {
	assert_eq!(report["accepted"], false);
	assert_eq!(report["outcome"], "rejected_and_restored");
	assert_eq!(report["rollback_words_verified"], true);
	assert_eq!(report["rollback_complete_source_bytes_verified"], true);
	assert_eq!(report["final_sha256"], c.sha256);
	assert_eq!(report["final_checkpoint_hex"], c.bytes_hex);
}
#[test]
fn complete_canonical_admission_and_only_four_owned_views() {
	let c = checkpoint();
	let image = c.admit().unwrap();
	assert_eq!(image.parameters.len(), 4);
	assert_eq!(
		image
			.parameters
			.iter()
			.map(|p| p.words().len())
			.sum::<usize>(),
		3264
	);
	let report = inspect(c).unwrap();
	assert_eq!(report["complete_model_numeric_leaves"], 1047612);
	assert_eq!(report["protected_model_numeric_leaves"], 1044348);
	assert_eq!(report["all_canonical_words_finite"], true);
	assert_eq!(report["original_pt_decode_verified_here"], false);
}
#[test]
fn protected_nan_and_truncated_state_are_rejected() {
	let c = checkpoint();
	let mut bytes = encoding::unhex(&c.bytes_hex, layout::BYTES).unwrap();
	bytes[..4].copy_from_slice(&f32::NAN.to_bits().to_le_bytes());
	let sha = encoding::sha(&bytes);
	assert!(Image::admit(bytes, &sha, layout_bytes(), &encoding::sha(&layout_bytes())).is_err());
	let mut truncated = c.clone();
	truncated.bytes_hex.truncate(truncated.bytes_hex.len() - 8);
	assert!(truncated.admit().is_err());
}
#[test]
fn layout_overlap_order_unknown_and_duplicate_members_are_rejected() {
	let raw = layout_bytes();
	let original: Value = serde_json::from_slice(&raw).unwrap();
	for mode in 0..4 {
		let mut value = original.clone();
		match mode {
			0 => value["tensors"][1]["word_offset"] = json!(0),
			1 => value["tensors"].as_array_mut().unwrap().swap(18, 19),
			2 => value["storage"] = json!("F64_LE"),
			_ => value["extra"] = json!(true),
		}
		let raw = serde_json::to_vec(&value).unwrap();
		assert!(layout::validate(&raw, &encoding::sha(&raw)).is_err());
	}
	let mut duplicate = raw.clone();
	duplicate.pop();
	duplicate.extend_from_slice(b",\"storage\":\"F32_LE\"}");
	assert!(layout::validate(&duplicate, &encoding::sha(&duplicate)).is_err());
}
#[test]
fn exact_quarter_edit_cost_and_all_protected_bytes_survive_materialization() {
	let c = checkpoint();
	let parent = c.admit().unwrap();
	let candidate = set_center_half(&c);
	let rebuilt = parent.materialize(&candidate.parameters).unwrap();
	assert_eq!(rebuilt.bytes, candidate.bytes);
	assert_eq!(rebuilt.protected_sha, parent.protected_sha);
	let cost = exact::squared_distance(&parent.parameters, &candidate.parameters).unwrap();
	assert_eq!(
		exact::scalar(&cost, 2148).unwrap(),
		json!({"coefficient_hex":"1","exponent":-2})
	);
	assert_eq!(
		&rebuilt.bytes[..layout::EDIT_START * 4],
		&parent.bytes[..layout::EDIT_START * 4]
	);
	assert_eq!(
		&rebuilt.bytes[layout::EDIT_END * 4..],
		&parent.bytes[layout::EDIT_END * 4..]
	);
}
#[test]
fn declared_external_failure_restores_every_canonical_byte() {
	let c = checkpoint();
	let candidate = set_center_half(&c);
	let report = transact(c.clone(), add_half(), receipt_gate(&c, &candidate, false)).unwrap();
	assert_restored(&report, &c);
	assert_eq!(report["candidate_sha256"], candidate.sha);
	assert_eq!(report["gate"]["strict_r10_gain"], false);
	assert_eq!(report["gate"]["evaluation_recomputed_here"], false);
}
#[test]
fn manufactured_acceptance_has_no_neural_or_producer_truth_claim() {
	let c = checkpoint();
	let candidate = set_center_half(&c);
	let report = transact(c.clone(), add_half(), receipt_gate(&c, &candidate, true)).unwrap();
	assert_eq!(report["accepted"], true);
	assert_eq!(report["final_sha256"], candidate.sha);
	assert_eq!(
		encoding::unhex(
			report["final_checkpoint_hex"].as_str().unwrap(),
			layout::BYTES
		)
		.unwrap(),
		candidate.bytes
	);
	assert_eq!(report["anchor_budget_pass"], Value::Null);
	assert_eq!(
		report["gate"]["evaluation_producer_authenticated_here"],
		false
	);
	assert_eq!(report["gate"]["evaluation_truth_verified_here"], false);
	assert_eq!(report["rocm_forward_equivalence_verified_here"], false);
	assert_eq!(report["neural_forwards"], 0);
}
#[test]
fn post_edit_candidate_identity_mismatch_rejects_with_full_restore() {
	let c = checkpoint();
	let candidate = set_center_half(&c);
	let mut value = receipt(&c, &candidate, true);
	value["candidate_state"]["sha256"] = json!("2".repeat(64));
	let report = transact(
		c.clone(),
		add_half(),
		gate(serde_json::to_vec(&value).unwrap()),
	)
	.unwrap();
	assert_restored(&report, &c);
	assert!(report["error"]
		.as_str()
		.unwrap()
		.contains("actual admitted bytes"));
}
#[test]
fn aggregate_hex_decision_and_source_identity_are_required() {
	let c = checkpoint();
	let candidate = set_center_half(&c);
	let value = receipt(&c, &candidate, true);
	for mode in 0..4 {
		let mut bad = value.clone();
		match mode {
			0 => bad["candidate"]["mean_r10_hex"] = json!("0x1.0000000000001p-1"),
			1 => bad["decision"] = json!("REJECT"),
			2 => bad["original_evaluator_sha256"] = json!("2".repeat(64)),
			_ => {
				bad["candidate"]["original_array_archive"]["arrays"]["direction_ai"]["shape"] =
					json!([1000, 5])
			}
		}
		assert!(external::verify(
			&gate(serde_json::to_vec(&bad).unwrap()),
			&c.sha256,
			&candidate.sha,
			&c.layout_sha256,
			candidate.layout.len()
		)
		.is_err());
	}
}
#[test]
fn failing_second_instruction_restores_the_first_instruction_too() {
	let mut c = checkpoint();
	let mut bytes = encoding::unhex(&c.bytes_hex, layout::BYTES).unwrap();
	bytes[layout::EDIT_START * 4..layout::EDIT_START * 4 + 4]
		.copy_from_slice(&1.0f32.to_bits().to_le_bytes());
	c.sha256 = encoding::sha(&bytes);
	c.bytes_hex = encoding::hex(&bytes);
	let candidate = c.admit().unwrap();
	let program = instructions(json!([
		{"target":"head.0.weight","rect":[0,1,0,1],"operation":{"opcode":"add","alpha_word":"3ff0000000000000","delta_words":["3fe0000000000000"]}},
		{"target":"center","rect":[0,1,0,1],"operation":{"opcode":"scale","factor_word":"7fefffffffffffff"}}
	]));
	let report = transact(c.clone(), program, receipt_gate(&c, &candidate, false)).unwrap();
	assert_restored(&report, &c);
	assert_eq!(report["failed_instruction"], 1);
	assert_eq!(report["completed_instructions_before_failure"], 1);
	assert!(report["candidate_sha256"].is_null());
}
#[test]
fn protected_target_and_unsupported_opcode_are_prewrite_refusals() {
	let c = checkpoint();
	let candidate = set_center_half(&c);
	let program = instructions(json!([{"target":"proj","rect":[0,1,0,1],
        "operation":{"opcode":"scale","factor_word":"0000000000000000"}}]));
	assert!(transact(c.clone(), program, receipt_gate(&c, &candidate, true)).is_err());
	let unsupported =
		json!({"target":"center","rect":[0,1,0,1],"operation":{"opcode":"set","word":"3f800000"}});
	assert!(serde_json::from_value::<Instruction>(unsupported).is_err());
	assert_eq!(c.admit().unwrap().sha, c.sha256);
}
#[test]
fn smallest_subnormal_and_negative_zero_external_hex_are_exactly_checked() {
	let c = checkpoint();
	let candidate = set_center_half(&c);
	let mut value = receipt(&c, &candidate, true);
	value["baseline"]["mean_r10"] = json!(-0.0);
	value["baseline"]["mean_r10_hex"] = json!("-0x0.0p+0");
	value["candidate"]["mean_r10"] = json!(f64::from_bits(1));
	value["candidate"]["mean_r10_hex"] = json!("0x0.0000000000001p-1022");
	let result = external::verify(
		&gate(serde_json::to_vec(&value).unwrap()),
		&c.sha256,
		&candidate.sha,
		&c.layout_sha256,
		candidate.layout.len(),
	)
	.unwrap();
	assert_eq!(
		result["mean_r10_gain_exact"],
		json!({"coefficient_hex":"1","exponent":-1074})
	);
}
