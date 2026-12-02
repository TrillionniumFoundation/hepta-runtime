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

//! Admission counterexamples and independent small exact-arithmetic proof cases.
use crate::{input, math, proof};
use hepta_exact_core::integer::Integer;
use hepta_weight_program_native::json;
use serde_json::{json, Value};
use std::cmp::Ordering;

fn file(header: Value, data: &[u8]) -> Vec<u8> {
	let encoded = serde_json::to_vec(&header).unwrap();
	let mut bytes = (encoded.len() as u64).to_le_bytes().to_vec();
	bytes.extend(encoded);
	bytes.extend(data);
	bytes
}

#[test]
fn finite_word_decoding_is_exact_including_subnormals_and_signed_zero() {
	assert_eq!(math::Word::f16(0x3e00).unwrap().fixed(1).unwrap(), 3);
	assert_eq!(math::Word::f16(0x8001).unwrap().fixed(24).unwrap(), -1);
	assert_eq!(
		math::Word::f32(1).unwrap().large_fixed(149).unwrap(),
		Integer::from_u64(1)
	);
	assert_eq!(math::Word::f32(0x8000_0000).unwrap().fixed(0).unwrap(), 0);
	assert_eq!(math::Word::f32(0x3d00_0000).unwrap().denominator_power(), 5);
	for b in [0x7c00, 0xfc00, 0x7fff] {
		assert!(math::Word::f16(b).is_err());
	}
	for b in [0x7f80_0000, 0xff80_0000, 0x7fc0_0001] {
		assert!(math::Word::f32(b).is_err());
	}
	assert!(math::Word::f32(1).unwrap().fixed(24).is_err());
	assert!(math::shift(i128::MAX, 1).is_err());
	assert!(math::shift(1, 127).is_err());
}

#[test]
fn exact_norm_cap_is_tight_on_grid_and_includes_equality() {
	let square = math::Ratio::small(16, 25).unwrap();
	assert_eq!(math::sqrt_upper(&square, 10).unwrap(), 8);
	assert_eq!(
		math::sqrt_upper(&math::Ratio::small(17, 25).unwrap(), 10).unwrap(),
		9
	);
	assert_eq!(
		math::sqrt_upper(&math::Ratio::small(0, 1).unwrap(), 10).unwrap(),
		0
	);
	assert!(math::sqrt_upper(&square, 0).is_err());
	let sum = square.add(&math::Ratio::small(9, 25).unwrap()).unwrap();
	assert_eq!(
		sum.cmp(&math::Ratio::small(1, 1).unwrap()).unwrap(),
		Ordering::Equal
	);
	let negative = square.sub(&math::Ratio::small(1, 1).unwrap()).unwrap();
	assert!(!negative.positive());
	assert!(math::sqrt_upper(&negative, 10).is_err());
	assert!(square.div(&math::Ratio::small(0, 1).unwrap()).is_err());
}

#[test]
fn complete_safetensors_accepts_f16_and_f32_without_rounding() {
	let bytes = file(
		json!({"h":{"dtype":"F16","shape":[1],"data_offsets":[0,2]},
		"f":{"dtype":"F32","shape":[1],"data_offsets":[2,6]}}),
		&[1, 0, 1, 0, 0, 0],
	);
	let table = input::safetensors(&bytes).unwrap();
	assert_eq!(table["h"].words().unwrap()[0].fixed(24).unwrap(), 1);
	assert_eq!(
		table["f"].words().unwrap()[0].large_fixed(149).unwrap(),
		Integer::from_u64(1)
	);
}

#[test]
fn safetensors_refuses_overlap_gaps_truncation_nonfinite_and_extra_fields() {
	let overlap = json!({"a":{"dtype":"F16","shape":[1],"data_offsets":[0,2]},
		"b":{"dtype":"F16","shape":[1],"data_offsets":[0,2]}});
	assert!(input::safetensors(&file(overlap, &[0, 0])).is_err());
	let gap = json!({"a":{"dtype":"F16","shape":[1],"data_offsets":[1,3]}});
	assert!(input::safetensors(&file(gap, &[0, 0, 0])).is_err());
	let valid = json!({"a":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}});
	assert!(input::safetensors(&file(valid.clone(), &[0, 0, 0])).is_err());
	assert!(input::safetensors(&file(valid.clone(), &[0, 0, 0, 0, 0])).is_err());
	assert!(input::safetensors(&file(valid.clone(), &0x7fc0_0000u32.to_le_bytes())).is_err());
	let mut extra = valid;
	extra["a"]["caller_margin"] = json!(9999);
	assert!(input::safetensors(&file(extra, &[0, 0, 0, 0])).is_err());
	let mask = json!({"m":{"dtype":"BOOL","shape":[1],"data_offsets":[0,1]}});
	assert!(input::safetensors(&file(mask, &[2])).is_err());
}

#[test]
fn request_refuses_forged_sha_and_caller_proof_values() {
	let dummy = json!({"sha256": "00".repeat(32), "bytes_hex":"00"});
	let mut req = json!({"schema":"hepta.laya.act.exact-real-request.v1", "head":dummy,
		"adapter":dummy,"parent_adapter":dummy,"resident_source":dummy,
		"original_model_source":dummy,"features":[],"base_norm":0.001});
	assert!(input::admit(&serde_json::to_vec(&req).unwrap()).is_err());
	req.as_object_mut().unwrap().remove("base_norm");
	assert!(input::admit(&serde_json::to_vec(&req).unwrap()).is_err());
	assert!(json::bind(&[0], &"00".repeat(32)).is_err());
	assert!(json::parse(br#"{"a":1,"a":2}"#).is_err());
}

fn small_head(current_nonzero: bool, output_bias: i64) -> input::Admitted {
	let zero = math::Word {
		mantissa: 0,
		exponent: 0,
	};
	let mut b1 = vec![zero; 256];
	b1[0] = math::Word {
		mantissa: 2,
		exponent: 0,
	};
	let mut w2 = vec![zero; 512];
	w2[0] = math::Word {
		mantissa: 1,
		exponent: 0,
	};
	let mut a = vec![zero; 64];
	a[0] = math::Word {
		mantissa: 1,
		exponent: 0,
	};
	let b = vec![
		math::Word {
			mantissa: if current_nonzero { -1 } else { 0 },
			exponent: 0,
		},
		zero,
	];
	input::Admitted {
		w1: vec![zero; 256 * 772],
		b1,
		w2,
		b2: vec![
			math::Word {
				mantissa: output_bias,
				exponent: 0,
			},
			zero,
		],
		a,
		b,
		inputs: vec![vec![zero; 772]],
		input_power: 0,
		identities: json!({"ordered_feature_sha256":["unit-case-no-production-data"]}),
	}
}

#[test]
fn original_and_current_centres_are_not_conflated() {
	let original = proof::run(small_head(false, 0)).unwrap();
	assert_eq!(original["outcome"], "PROVED_BOTH_DECLARED_REAL_BALLS");
	assert_eq!(original["rows"][0]["editable_hidden_norm_integer_cap"], 5);
	assert_eq!(
		original["rows"][0]["parent_margin_lower"],
		json!({
		"coefficient_hex":"3","denominator_hex":"1","exponent":-1})
	);
	let changed = proof::run(small_head(true, 0)).unwrap();
	assert_eq!(changed["outcome"], "ABSTAIN");
	assert_eq!(changed["original_ball_all_rows_proved"], true);
	assert_eq!(changed["current_ball_all_rows_proved"], false);
	assert_eq!(changed["work"]["candidate_edits"], 0);
}

#[test]
fn negative_margin_abstains_instead_of_asserting_a_reachable_edit() {
	let result = proof::run(small_head(false, -2)).unwrap();
	assert_eq!(result["outcome"], "ABSTAIN");
	assert_eq!(result["original_ball_all_rows_proved"], false);
	assert_eq!(result["current_ball_all_rows_proved"], false);
	assert_eq!(result["source_modified"], false);
}

#[test]
fn zero_norm_ball_does_not_divide_by_zero_or_claim_a_finite_ratio() {
	let mut head = small_head(false, 1);
	head.w2.fill(math::Word {
		mantissa: 0,
		exponent: 0,
	});
	let result = proof::run(head).unwrap();
	assert_eq!(result["outcome"], "PROVED_BOTH_DECLARED_REAL_BALLS");
	assert!(result["rows"][0]["required_to_original_radius_ratio_lower"].is_null());
	assert!(result["minimum_required_to_current_total_radius_ratio_lower"].is_null());
}
