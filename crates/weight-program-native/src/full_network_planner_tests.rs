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

//! Manufactured admission, exact-storage and proposal controls, with no real model.
use super::*;

fn anchor_bytes() -> Vec<u8> {
	let mut w1 = vec![vec![0.; 85]; 48];
	w1[0][3] = 1.;
	w1[0][2] = -0.;
	let mut w2 = vec![vec![0.; 48]; 4];
	w2[0][0] = 4.;
	serde_json::to_vec(&json!({
		"schema":"joint-policy-v1","family":"renewal","n_grid":31,
		"public_dimensions":43,"head_dimensions":[85,48,4],
		"parameter_count":4332,"fit":11,
		"network":{"w1":w1,"b1":vec![0.;48],"w2":w2,"b2":vec![0.;4]},
		"physics":{"negative_zero":-0.0,"subnormal":f64::from_bits(1)},
		"metadata":{"revision":u64::MAX,"label":"manufactured planning control"}
	}))
	.unwrap()
}
fn checkpoint(bytes: &[u8]) -> FullCheckpoint {
	FullCheckpoint {
		sha256: encoding::sha(bytes),
		bytes_hex: encoding::hex(bytes),
	}
}
fn fixture(rhs: f64) -> (FullCheckpoint, ConditionalQ147) {
	let bytes = anchor_bytes();
	let anchor = FullImage::admit(&checkpoint(&bytes)).unwrap();
	let mut packet = b"HNPLAN01".to_vec();
	packet.extend(147u32.to_le_bytes());
	packet.extend(1u32.to_le_bytes());
	packet.extend(rhs.to_le_bytes());
	for column in 0..147 {
		packet.extend((if column == 0 { 1f64 } else { 0f64 }).to_le_bytes());
	}
	let mut summary = ConditionalQ147 {
		fixed_b_words: vec![word(0.); 49],
		problem_wire_hex: encoding::hex(&packet),
		problem_sha256: encoding::sha(&packet),
		sources: vec![SourceReference {
			name: "manufactured".into(),
			bytes: 1,
			sha256: encoding::sha(b"x"),
		}],
		summary_binding_sha256: String::new(),
	};
	rebind(&anchor, &mut summary);
	(checkpoint(&bytes), summary)
}
fn rebind(anchor: &FullImage, summary: &mut ConditionalQ147) {
	let raw = encoding::unhex(&summary.problem_wire_hex, MAX_SUMMARY_BYTES).unwrap();
	let problem = wire::decode(&raw).unwrap();
	let fixed: Vec<u8> = summary
		.fixed_b_words
		.iter()
		.flat_map(|x| encoding::f64_word(x).unwrap().to_bits().to_le_bytes())
		.collect();
	summary.summary_binding_sha256 = encoding::framed_sha(
		"hepta.weight.conditional-q147-summary.v1",
		&[
			ZERO_CHARGE_PROFILE.as_bytes(),
			anchor.model.sha().as_bytes(),
			anchor.fixed_identity.as_bytes(),
			summary.problem_sha256.as_bytes(),
			encoding::sha(&fixed).as_bytes(),
			sources_binding(&summary.sources).unwrap().as_bytes(),
			&(problem.rows as u64).to_le_bytes(),
			&(problem.dimensions as u64).to_le_bytes(),
		],
	);
}
#[test]
fn positive_proposal_has_typed_program_exact_costs_and_no_quality_claim() {
	let (anchor, summary) = fixture(0.5);
	let original = anchor.bytes_hex.clone();
	let result = plan(anchor.clone(), summary).unwrap();
	assert_eq!(result["status"], "NUMERICAL_PROPOSAL");
	assert_eq!(result["program"].as_array().unwrap().len(), 5);
	assert_eq!(
		result["candidate_budget"]["head_anchor_squared_distance"],
		json!({"coefficient_hex":"1","exponent":-2})
	);
	assert_eq!(
		result["candidate_budget"]["structure_anchor_squared_distance"],
		json!({"coefficient_hex":"1","exponent":0})
	);
	assert_eq!(
		result["stored_candidate_halfspaces"]["negative_row_count"],
		0
	);
	assert_eq!(result["private_parameters_restored"], true);
	assert_eq!(result["policy_quality_verified"], false);
	assert_eq!(result["program_accepted"], false);
	assert_eq!(result["neural_forwards"], 0);
	assert_eq!(anchor.bytes_hex, original);
	assert_eq!(
		result["program_sha256"],
		encoding::sha(&serde_json::to_vec(&result["program"]).unwrap())
	);
}
#[test]
fn numerical_success_does_not_conceal_an_exact_negative_slack() {
	let (anchor, summary) = fixture(2f64.powi(-35));
	let result = plan(anchor, summary).unwrap();
	assert_eq!(result["proposal_ready"], true);
	assert_eq!(result["solver"]["numerical_kkt_met"], true);
	assert_eq!(
		result["stored_candidate_halfspaces"]["negative_row_count"],
		1
	);
	assert_eq!(
		result["stored_candidate_halfspaces"]
			["exact_stored_candidate_satisfies_supplied_halfspaces"],
		false
	);
	assert_eq!(
		result["stored_candidate_halfspaces"]["minimum_slack"],
		json!({"coefficient_hex":"-1","exponent":-35})
	);
	assert_eq!(result["requires_full_network_transaction"], true);
}
#[test]
fn stored_delta_is_not_a_rounded_f64_subtraction() {
	let mut anchor = vec![0; 196];
	anchor[0] = 1f64.to_bits();
	let mut candidate = vec![0; 196];
	candidate[0] = 1;
	let mut matrix = vec![0.; 147];
	matrix[0] = 1.;
	let problem = solver::Problem {
		rows: 1,
		dimensions: 147,
		matrix,
		rhs: vec![-1.],
	};
	let result = exact_slacks(&problem, &anchor, &candidate).unwrap();
	assert_eq!(
		result["minimum_slack"],
		json!({"coefficient_hex":"1","exponent":-1074})
	);
	assert_eq!(result["zero_row_count"], 0);
}
#[test]
fn actual_head_and_fixed_b_costs_cannot_escape_original_joint_ball() {
	for use_b in [false, true] {
		let (anchor, mut summary) = fixture(if use_b { 0.5 } else { 4. });
		if use_b {
			summary.fixed_b_words[48] = word(3.);
			rebind(&FullImage::admit(&anchor).unwrap(), &mut summary);
		}
		let result = plan(anchor, summary).unwrap();
		assert_eq!(result["status"], "ABSTAINED");
		assert!(result["program"].is_null());
		assert_eq!(result["candidate_budget"]["head_budget_pass"], false);
		assert_eq!(result["private_parameters_restored"], true);
	}
}
#[test]
fn summary_and_fixed_condition_bindings_are_not_interchangeable() {
	let (anchor, mut summary) = fixture(0.5);
	summary.fixed_b_words[48] = word(0.25);
	assert!(plan(anchor, summary)
		.unwrap_err()
		.to_string()
		.contains("binding"));
	let (anchor, mut summary) = fixture(0.5);
	summary.sources[0].sha256 = encoding::sha(b"other");
	assert!(plan(anchor, summary)
		.unwrap_err()
		.to_string()
		.contains("binding"));
}
#[test]
fn duplicate_named_sources_are_rejected_before_planning() {
	let (anchor, mut summary) = fixture(0.5);
	summary.sources.push(summary.sources[0].clone());
	assert!(plan(anchor, summary)
		.unwrap_err()
		.to_string()
		.contains("unique"));
}
#[test]
fn unrepresentable_negative_zero_fixed_b_abstains_and_restores() {
	let (anchor, mut summary) = fixture(0.5);
	summary.fixed_b_words[0] = word(-0.);
	rebind(&FullImage::admit(&anchor).unwrap(), &mut summary);
	let result = plan(anchor, summary).unwrap();
	assert_eq!(result["status"], "ABSTAINED");
	assert!(result["program"].is_null());
	assert_eq!(result["private_parameters_restored"], true);
	assert!(result["abstention"].as_str().unwrap().contains("fixed B"));
}
#[test]
fn bounded_summary_rejects_wrong_dimension_and_trailing_bytes() {
	let (anchor, mut summary) = fixture(0.5);
	let mut raw = encoding::unhex(&summary.problem_wire_hex, MAX_SUMMARY_BYTES).unwrap();
	raw.push(0);
	summary.problem_wire_hex = encoding::hex(&raw);
	summary.problem_sha256 = encoding::sha(&raw);
	assert!(plan(anchor, summary).is_err());
	let (anchor, mut summary) = fixture(0.5);
	let mut raw = b"HNPLAN01".to_vec();
	raw.extend(1u32.to_le_bytes());
	raw.extend(1u32.to_le_bytes());
	raw.extend(0.5f64.to_le_bytes());
	raw.extend(1f64.to_le_bytes());
	summary.problem_wire_hex = encoding::hex(&raw);
	summary.problem_sha256 = encoding::sha(&raw);
	assert!(plan(anchor, summary)
		.unwrap_err()
		.to_string()
		.contains("dimensions"));
}

#[test]
fn semantic_and_numerical_problems_have_distinct_exact_stored_acceptance() {
	let mut raw = b"HNPLAN01".to_vec();
	raw.extend(147u32.to_le_bytes());
	raw.extend(1u32.to_le_bytes());
	raw.extend(0f64.to_le_bytes());
	for i in 0..147 {
		raw.extend((if i == 0 { 1f64 } else { 0. }).to_le_bytes());
	}
	let semantic = wire::decode(&raw).unwrap();
	let strengthened = super::super::clearance::prepare(
		&raw,
		&encoding::sha(b"anchor"),
		&encoding::sha(b"goal"),
		&encoding::sha(b"rows"),
	)
	.unwrap();
	let token = strengthened.problem.unwrap();
	let numerical = token.for_semantic(&encoding::sha(&raw)).unwrap();
	let anchor = vec![0; 196];
	let mut stored = anchor.clone();
	stored[0] = 2f64.powi(-31).to_bits();
	let p = exact_slacks(&semantic, &anchor, &stored).unwrap();
	let plus = exact_slacks(numerical, &anchor, &stored).unwrap();
	assert_eq!(
		p["exact_stored_candidate_satisfies_supplied_halfspaces"],
		true
	);
	assert_eq!(
		plus["exact_stored_candidate_satisfies_supplied_halfspaces"],
		false
	);
	assert_eq!(
		p["minimum_slack"],
		json!({"coefficient_hex":"1","exponent":-31})
	);
	assert_eq!(
		plus["minimum_slack"],
		json!({"coefficient_hex":"-1","exponent":-31})
	);
}
