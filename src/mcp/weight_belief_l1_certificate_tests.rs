// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Adversarial exact-arithmetic, bounded-input, and scope checks for the LP verifier.

use super::*;

fn hex_words(values: &[f64]) -> String {
	values
		.iter()
		.flat_map(|x| x.to_le_bytes())
		.map(|x| format!("{x:02x}"))
		.collect()
}

fn toy() -> Value {
	let mut matrix = [0.0; COLUMNS];
	matrix[0] = -1.0;
	let mut candidate = [0.0; COLUMNS];
	candidate[0] = 0.5;
	let zero = "0".repeat(64);
	json!({
		"schema": PROFILE,
		"row_count": 1,
		"matrix_f64_le_hex": hex_words(&matrix),
		"anchor_f64_le_hex": hex_words(&[0.0; COLUMNS]),
		"candidate_f64_le_hex": hex_words(&candidate),
		"dual_f64_le_hex": hex_words(&[1.0]),
		"final_rhs": [{"numerator_hex": "-1", "denominator_hex": "2"}],
		"declared_sources": {
			"matrix_npz_sha256": zero, "constraints_gzip_sha256": zero,
			"constraints_raw_sha256": zero, "original_checkpoint_sha256": zero,
			"candidate_checkpoint_sha256": zero, "optimizer_sha256": zero,
			"fit_seal_sha256": zero, "original_manifest_sha256": zero
		}
	})
}

fn run(value: &Value) -> Result<Value> {
	let raw = serde_json::to_vec(value)?;
	verify(&raw, &request_sha256(&raw))
}

fn rejected(value: Value, expected: &str) {
	let error = run(&value).unwrap_err().to_string();
	assert!(error.contains(expected), "{error}");
}

fn assert_ratio(value: &Value, expected_numerator: BigInt, expected_denominator: BigInt) {
	let mut numerator =
		BigInt::parse_bytes(value["numerator_hex"].as_str().unwrap().as_bytes(), 16).unwrap();
	let mut denominator =
		BigInt::parse_bytes(value["denominator_hex"].as_str().unwrap().as_bytes(), 16).unwrap();
	let exponent = value["binary_exponent"].as_i64().unwrap();
	if exponent >= 0 {
		numerator <<= exponent as usize;
	} else {
		denominator <<= (-exponent) as usize;
	}
	assert_eq!(
		numerator * expected_denominator,
		expected_numerator * denominator
	);
}

#[test]
fn copied_units_subnormal_sign_extreme_and_nonfinite() {
	assert_eq!(units(0).unwrap(), BigInt::from(0));
	assert_eq!(units(1_u64 << 63).unwrap(), BigInt::from(0));
	assert_eq!(units(1).unwrap(), BigInt::from(1));
	assert_eq!(units((1_u64 << 63) | 1).unwrap(), BigInt::from(-1));
	assert_eq!(
		units(0x000f_ffff_ffff_ffff).unwrap(),
		(BigInt::from(1_u8) << 52_usize) - 1_u8
	);
	assert_eq!(
		units(0x0010_0000_0000_0000).unwrap(),
		BigInt::from(1_u8) << 52_usize
	);
	assert_eq!(
		units(1.0_f64.to_bits()).unwrap(),
		BigInt::from(1_u8) << 1074_usize
	);
	let maximum = ((BigInt::from(1_u8) << 53_usize) - 1_u8) << 2045_usize;
	assert_eq!(units(0x7fef_ffff_ffff_ffff).unwrap(), maximum);
	assert_eq!(units(0xffef_ffff_ffff_ffff).unwrap(), -maximum);
	for bad in [
		0x7ff0_0000_0000_0000,
		0xfff0_0000_0000_0000,
		0x7ff8_0000_0000_0001,
	] {
		assert!(units(bad).is_err());
	}
}

#[test]
fn exact_zero_gap_is_a_supplied_lp_certificate_only() {
	let result = run(&toy()).unwrap();
	assert_ratio(&result["candidate_L1_upper"], 1.into(), 2.into());
	assert_ratio(&result["certified_lower"], 1.into(), 2.into());
	assert_ratio(&result["candidate_suboptimality_upper"], 0.into(), 1.into());
	for key in [
		"source_authenticated",
		"admission",
		"quality_verified",
		"uniqueness_claimed",
		"minimum_L0_claimed",
		"neural_NDU_optimality_claimed",
		"heldout_generalization_claimed",
	] {
		assert_eq!(result[key], false);
	}
	assert_eq!(result["constraints_checked"], 1);
	assert_eq!(result["writes_performed"], 0);
}

#[test]
fn raw_dual_above_one_is_exactly_scaled() {
	let mut request = toy();
	request["dual_f64_le_hex"] = hex_words(&[2.0]).into();
	let result = run(&request).unwrap();
	assert_ratio(&result["dual_scaling"], 2.into(), 1.into());
	assert_ratio(&result["scaled_dual_infinity_norm"], 1.into(), 1.into());
	assert_ratio(&result["certified_lower"], 1.into(), 2.into());
}

#[test]
fn negative_rhs_ceiling_is_toward_positive_infinity() {
	let mut request = toy();
	request["final_rhs"][0]["denominator_hex"] = "3".into();
	let result = run(&request).unwrap();
	let power = BigInt::from(1_u8) << 128_usize;
	assert_ratio(&result["certified_lower"], &power - 1_u8, &power * 3_u8);
}

#[test]
fn zero_dual_and_negative_lower_are_valid_bounds() {
	let mut request = toy();
	request["dual_f64_le_hex"] = hex_words(&[-0.0]).into();
	let result = run(&request).unwrap();
	assert_eq!(result["nonzero_retained_dual_multipliers"], 0);
	assert_ratio(&result["certified_lower"], 0.into(), 1.into());
	assert_ratio(&result["candidate_suboptimality_upper"], 1.into(), 2.into());
	request["matrix_f64_le_hex"] = hex_words(&[0.0; COLUMNS]).into();
	request["candidate_f64_le_hex"] = hex_words(&[0.0; COLUMNS]).into();
	request["dual_f64_le_hex"] = hex_words(&[1.0]).into();
	request["final_rhs"][0] = json!({"numerator_hex": "1", "denominator_hex": "3"});
	let result = run(&request).unwrap();
	let power = BigInt::from(1_u8) << 128_usize;
	assert_ratio(&result["certified_lower"], -(&power + 2_u8), &power * 3_u8);
}

#[test]
fn original_rhs_not_its_upper_envelope_gates_primal() {
	let mut request = toy();
	let mut matrix = [0.0; COLUMNS];
	matrix[0] = 1.0;
	request["matrix_f64_le_hex"] = hex_words(&matrix).into();
	request["final_rhs"][0] = json!({
		"numerator_hex": ((BigInt::from(1_u8) << 199_usize) - 1_u8).to_str_radix(16),
		"denominator_hex": (BigInt::from(1_u8) << 200_usize).to_str_radix(16)
	});
	// A*d=1/2 equals ceil_128(b), but b=1/2-2^-200 is strictly smaller.
	rejected(request, "original final constraint row 0");
}

#[test]
fn exact_candidate_minus_anchor_retains_a_subnormal() {
	let mut request = toy();
	let mut matrix = [0.0; COLUMNS];
	let mut anchor = [0.0; COLUMNS];
	let mut candidate = [0.0; COLUMNS];
	matrix[0] = 1.0;
	anchor[0] = -1.0;
	candidate[0] = f64::from_bits(1);
	request["matrix_f64_le_hex"] = hex_words(&matrix).into();
	request["anchor_f64_le_hex"] = hex_words(&anchor).into();
	request["candidate_f64_le_hex"] = hex_words(&candidate).into();
	request["final_rhs"][0] = json!({"numerator_hex": "1", "denominator_hex": "1"});
	rejected(request, "original final constraint row 0");
}

#[test]
fn a_zero_multiplier_does_not_skip_primal_constraints() {
	let mut request = toy();
	let row = request["matrix_f64_le_hex"].as_str().unwrap().to_owned();
	request["row_count"] = 2.into();
	request["matrix_f64_le_hex"] = format!("{row}{row}").into();
	request["dual_f64_le_hex"] = hex_words(&[1.0, 0.0]).into();
	request["final_rhs"] = json!([
		{"numerator_hex": "-1", "denominator_hex": "2"},
		{"numerator_hex": "-1", "denominator_hex": "1"}
	]);
	rejected(request, "original final constraint row 1");
}

#[test]
fn negative_dual_including_smallest_subnormal_is_rejected() {
	for multiplier in [-1.0, -f64::from_bits(1)] {
		let mut request = toy();
		request["dual_f64_le_hex"] = hex_words(&[multiplier]).into();
		rejected(request, "negative dual multiplier");
	}
}

#[test]
fn every_f64_input_domain_rejects_nan_and_infinity() {
	for field in [
		"matrix_f64_le_hex",
		"anchor_f64_le_hex",
		"candidate_f64_le_hex",
		"dual_f64_le_hex",
	] {
		for value in [f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
			let mut request = toy();
			let original = request[field].as_str().unwrap().to_owned();
			request[field] = format!("{}{}", hex_words(&[value]), &original[16..]).into();
			rejected(request, "finite F64");
		}
	}
}

#[test]
fn both_displacement_budgets_are_checked() {
	let mut request = toy();
	let mut candidate = [0.0; COLUMNS];
	candidate[0] = 17.0;
	request["candidate_f64_le_hex"] = hex_words(&candidate).into();
	rejected(request, "Linf displacement budget");
	let mut request = toy();
	request["candidate_f64_le_hex"] = hex_words(&[3.0; COLUMNS]).into();
	rejected(request, "L1 displacement budget");
}

#[test]
fn matrix_and_candidate_domain_caps_are_enforced() {
	let mut request = toy();
	let mut matrix = [0.0; COLUMNS];
	matrix[0] = f64::from_bits(1.0_f64.to_bits() + 1);
	request["matrix_f64_le_hex"] = hex_words(&matrix).into();
	rejected(request, "tanh-plus-bias coefficient domain");
	let mut request = toy();
	request["anchor_f64_le_hex"] = hex_words(&[1_000_001.0; COLUMNS]).into();
	rejected(request, "native coefficient box");
}

#[test]
fn rational_syntax_size_and_denominator_are_bounded() {
	for text in ["0", "-1", "+1", "01", "A", ""] {
		let mut request = toy();
		request["final_rhs"][0]["denominator_hex"] = text.into();
		rejected(request, "canonical RHS integer");
	}
	let mut request = toy();
	request["final_rhs"][0]["numerator_hex"] = format!("1{}", "0".repeat(1024)).into();
	rejected(request, "canonical RHS integer");
	let mut request = toy();
	request["final_rhs"][0]["numerator_hex"] = "-0".into();
	rejected(request, "canonical RHS integer");
	let mut request = toy();
	request["final_rhs"][0] = json!({"numerator_hex": "f4241", "denominator_hex": "1"});
	rejected(request, "RHS magnitude");
}

#[test]
fn shape_unknown_fields_digest_and_byte_caps_are_enforced() {
	let mut request = toy();
	request["row_count"] = (MAX_ROWS + 1).into();
	rejected(request, "row extent");
	let mut request = toy();
	request["matrix_f64_le_hex"] = "00".into();
	rejected(request, "word extent");
	let mut request = toy();
	request["ignored_authority"] = true.into();
	rejected(request, "JSON schema");
	let mut request = toy();
	request["final_rhs"][0]["ignored"] = 0.into();
	rejected(request, "JSON schema");
	let raw = serde_json::to_vec(&toy()).unwrap();
	assert!(verify(&raw, &"0".repeat(64))
		.unwrap_err()
		.to_string()
		.contains("SHA-256 mismatch"));
	let too_many = vec![b' '; MAX_INPUT_BYTES + 1];
	assert!(verify(&too_many, &"0".repeat(64))
		.unwrap_err()
		.to_string()
		.contains("byte limit"));
	let expired = Deadline(Instant::now() - Duration::from_secs(11));
	assert!(expired.check().is_err());
}

#[test]
fn finite_extreme_dual_needs_no_float_lower_bound() {
	let mut request = toy();
	request["matrix_f64_le_hex"] = hex_words(&[0.0; COLUMNS]).into();
	request["candidate_f64_le_hex"] = hex_words(&[0.0; COLUMNS]).into();
	request["dual_f64_le_hex"] = hex_words(&[f64::MAX]).into();
	request["final_rhs"][0] = json!({"numerator_hex": "1", "denominator_hex": "1"});
	let result = run(&request).unwrap();
	let maximum = ((BigInt::from(1_u8) << 53_usize) - 1_u8) << 971_usize;
	assert_ratio(&result["certified_lower"], -maximum, 1.into());
}

#[test]
fn row_permutation_preserves_math_when_all_fields_move_together() {
	let mut request = toy();
	let first = request["matrix_f64_le_hex"].as_str().unwrap().to_owned();
	let second = hex_words(&[0.0; COLUMNS]);
	request["row_count"] = 2.into();
	request["matrix_f64_le_hex"] = format!("{first}{second}").into();
	request["dual_f64_le_hex"] = hex_words(&[1.0, 0.0]).into();
	request["final_rhs"] = json!([
		{"numerator_hex": "-1", "denominator_hex": "2"},
		{"numerator_hex": "1", "denominator_hex": "1"}
	]);
	let original = run(&request).unwrap();
	request["matrix_f64_le_hex"] = format!("{second}{first}").into();
	request["dual_f64_le_hex"] = hex_words(&[0.0, 1.0]).into();
	request["final_rhs"].as_array_mut().unwrap().reverse();
	let reordered = run(&request).unwrap();
	for key in [
		"candidate_L1_upper",
		"certified_lower",
		"candidate_suboptimality_upper",
		"dual_scaling",
	] {
		assert_eq!(original[key], reordered[key]);
	}
}

#[test]
fn maximum_row_extent_is_a_bounded_valid_instance() {
	let mut request = toy();
	request["row_count"] = MAX_ROWS.into();
	request["matrix_f64_le_hex"] = hex_words(&vec![0.0; MAX_ROWS * COLUMNS]).into();
	request["candidate_f64_le_hex"] = hex_words(&[0.0; COLUMNS]).into();
	request["dual_f64_le_hex"] = hex_words(&vec![0.0; MAX_ROWS]).into();
	request["final_rhs"] = (0..MAX_ROWS)
		.map(|_| json!({"numerator_hex": "1", "denominator_hex": "1"}))
		.collect::<Vec<_>>()
		.into();
	let result = run(&request).unwrap();
	assert_eq!(result["constraints_checked"], MAX_ROWS);
	assert_ratio(&result["candidate_suboptimality_upper"], 0.into(), 1.into());
}
