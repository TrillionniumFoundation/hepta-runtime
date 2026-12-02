// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0

use super::*;

fn word(value: i64) -> Word {
	Word {
		mantissa: value,
		exponent: 0,
	}
}

fn head() -> Admitted {
	let zero = word(0);
	let mut w2 = vec![zero; 512];
	w2[0] = word(1);
	let mut a = vec![zero; 64];
	a[0] = word(1);
	Admitted {
		w1: vec![zero; 256 * 772],
		b1: vec![zero; 256],
		w2,
		b2: vec![zero; 2],
		a,
		b: vec![zero; 2],
		inputs: vec![vec![zero; 772]],
		input_power: 0,
		identities: json!({"synthetic_case_only":true}),
	}
}

fn hidden() -> Vec<Vec<Word>> {
	let mut h = vec![word(0); 256];
	h[0] = word(1);
	vec![h]
}

fn assert_exact_zero(value: &Value) {
	// A zero rational may retain its denominator/scale; compare its value.
	assert_eq!(value.as_object().unwrap().len(), 3);
	assert_eq!(value["coefficient_hex"], "0");
	let denominator = value["denominator_hex"].as_str().unwrap();
	assert!(!denominator.is_empty() && !denominator.starts_with('0'));
	assert!(denominator
		.bytes()
		.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
	assert!(value["exponent"].as_i64().is_some());
}

#[test]
fn two_centers_keep_their_own_margin_and_matrix_radius() {
	let mut model = head();
	model.b[0] = word(-1);
	let result = run(&model, &hidden()).unwrap();
	assert_eq!(result["outcome"], "INCONCLUSIVE");
	assert_eq!(result["original_family_all_rows_proved"], true);
	assert_eq!(result["current_family_all_rows_proved"], false);
	assert_eq!(
		result["rows"][0]["original_center_real_margin"],
		Ratio::small(1, 1).unwrap().json().unwrap()
	);
	assert_exact_zero(&result["rows"][0]["current_center_real_margin"]);
	assert_exact_zero(&result["current_radius_upper"]);
}

#[test]
fn small_product_does_not_admit_unbounded_factorization() {
	let mut model = head();
	model.a[0] = word(2); // BA is still zero; A alone violates the necessary new cap.
	assert!(run(&model, &hidden())
		.unwrap_err()
		.to_string()
		.contains("factor norm cap"));
	model.a[0] = word(1);
	model.b = vec![word(1), word(1)]; // Each coordinate is <=1, but the vector norm is not.
	assert!(run(&model, &hidden()).is_err());
}

#[test]
fn positive_arithmetic_never_upgrades_backend_or_producer_authority() {
	let result = run(&head(), &hidden()).unwrap();
	assert_eq!(
		result["outcome"],
		"CONDITIONALLY_PROVED_BOTH_FIXED_H_FAMILIES"
	);
	for flag in [
		"backend_expression_conformance_formally_proved",
		"capture_execution_authenticated_by_native",
		"hidden_origin_independently_recomputed_by_native",
		"deployed_f64_norm_report_filter_equivalence_proved",
		"stored_f32_effective_matrix_ball_certified",
		"joint_scorer_or_representation_edits_covered",
		"full_321m_model_inference_or_universal_no_go",
		"production_eligible",
	] {
		assert_eq!(result[flag], false, "{flag}");
	}
	assert_eq!(result["work"]["new_neural_forward_calls"], 0);
}

#[test]
fn p64_does_not_use_hidden_coordinates_outside_the_editable_columns() {
	let mut model = head();
	model.w2[0] = word(0);
	model.w2[64] = word(1);
	model.b[0] = word(-1);
	let mut h = hidden();
	h[0][0] = word(0);
	h[0][64] = word(1);
	let result = run(&model, &h).unwrap();
	assert_eq!(
		result["outcome"],
		"CONDITIONALLY_PROVED_BOTH_FIXED_H_FAMILIES"
	);
	assert_eq!(result["rows"][0]["editable_hidden_norm_cap_numerator"], 0);
	assert_eq!(
		result["rows"][0]["original_center_real_margin"],
		result["rows"][0]["current_center_real_margin"]
	);
}

#[test]
fn zero_radius_and_nonpositive_margin_remain_well_defined() {
	let mut model = head();
	model.w2.fill(word(0));
	let zero = run(&model, &hidden()).unwrap();
	assert_eq!(zero["outcome"], "INCONCLUSIVE");
	assert_exact_zero(&zero["original_radius_upper"]);
	model.b2[0] = word(1);
	assert_eq!(
		run(&model, &hidden()).unwrap()["outcome"],
		"CONDITIONALLY_PROVED_BOTH_FIXED_H_FAMILIES"
	);
	model.b2[0] = word(-1);
	assert_eq!(run(&model, &hidden()).unwrap()["outcome"], "INCONCLUSIVE");
}

#[test]
fn hidden_admission_keeps_word_identity_and_accepts_gradual_subnormals() {
	let positive = vec![0u8; 256 * 4];
	let mut negative = positive.clone();
	negative[..4].copy_from_slice(&0x8000_0000u32.to_le_bytes());
	assert_ne!(json::sha(&positive), json::sha(&negative));
	assert_eq!(exact_hidden(&positive, 1).unwrap()[0][0].mantissa, 0);
	assert_eq!(exact_hidden(&negative, 1).unwrap()[0][0].mantissa, 0);
	negative[..4].copy_from_slice(&1u32.to_le_bytes());
	assert_eq!(
		exact_hidden(&negative, 1).unwrap()[0][0]
			.large_fixed(149)
			.unwrap(),
		Integer::from_u64(1)
	);
}

#[test]
fn hidden_rejects_wrong_extent_nonfinite_and_domain_excess() {
	assert!(exact_hidden(&[], 0).is_err());
	assert!(exact_hidden(&vec![0; 256 * 4], 42).is_err());
	assert!(exact_hidden(&vec![0; 43 * 256 * 4], 43).is_err());
	for bits in [0x7fc0_0000u32, 0x7f80_0000, 0xff80_0000, 0x4f80_0001] {
		let mut raw = vec![0; 256 * 4];
		raw[..4].copy_from_slice(&bits.to_le_bytes());
		assert!(exact_hidden(&raw, 1).is_err());
	}
	let mut raw = vec![0; 256 * 4];
	raw[..4].copy_from_slice(&0x4f80_0000u32.to_le_bytes());
	assert!(exact_hidden(&raw, 1).is_ok());
}

#[test]
fn checked_integer_capacity_covers_the_declared_coordinate_and_base_extremes() {
	let mut model = head();
	model.w2.fill(Word::f16(0x7bff).unwrap());
	model.b2.fill(Word::f16(0x7bff).unwrap());
	let h = vec![vec![Word::f32(0x4f80_0000).unwrap(); 256]];
	let result = run(&model, &h).unwrap();
	assert_eq!(result["outcome"], "INCONCLUSIVE");
	assert_eq!(
		result["rows"][0]["editable_hidden_norm_cap_numerator"],
		34_359_738_368_000_000u64
	);
}

#[test]
fn caller_margins_and_malformed_blobs_cannot_enter_the_typed_request() {
	let bogus = json!({"sha256":"00".repeat(32),"bytes_hex":"00"});
	let request = json!({"schema":"hepta.laya.act.factor-f32-fixed-h-request.v1",
		"model_request":bogus,"capture_report":bogus,"hidden_f32":bogus,"caller_margin":999999});
	assert!(evaluate(&serde_json::to_vec(&request).unwrap())
		.unwrap_err()
		.to_string()
		.contains("unknown field"));
	assert!(expect(
		&json!({"production_eligible":true}),
		"production_eligible",
		json!(false)
	)
	.is_err());
	assert!(expect(&json!({}), "protocol_sha256", json!(CAPTURE_PROTOCOL_SHA)).is_err());
}
