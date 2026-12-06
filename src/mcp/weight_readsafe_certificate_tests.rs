// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Literal READ witness and serialization controls; no solver or model calls.

use super::*;
use num_bigint::BigInt;

fn integer(value: i64) -> Value {
	json!({"numerator_hex":BigInt::from(value).to_str_radix(16), "denominator_hex":"1"})
}

fn ratio(numerator: BigInt, denominator: BigInt) -> Value {
	json!({"numerator_hex":numerator.to_str_radix(16), "denominator_hex":denominator.to_str_radix(16)})
}

fn encoded_words(values: &[f64]) -> String {
	values
		.iter()
		.flat_map(|x| x.to_le_bytes())
		.map(|x| format!("{x:02x}"))
		.collect()
}

fn fixture() -> Value {
	let rows = 99;
	let mut matrix = vec![0_f64; rows * COLUMNS];
	matrix[0] = 1.;
	for j in 0..COLUMNS {
		matrix[(1 + 2 * j) * COLUMNS + j] = 1.;
		matrix[(2 + 2 * j) * COLUMNS + j] = -1.;
	}
	// The zero-anchor guard radius is exactly 2^-52 + 2^-1075. These
	// common-denominator integers do not call the verifier's guard builder.
	let denominator = BigInt::from(1_u8) << 1075_usize;
	let radius_numerator = (BigInt::from(1_u8) << 1023_usize) + BigInt::from(1_u8);
	let guarded_point = (BigInt::from(1_u8) << 1073_usize) + &radius_numerator;
	let guard_admission = BigInt::from(-1_000_000) * &denominator + &radius_numerator;
	let mut original_rhs = vec![integer(-1_000_000); rows];
	original_rhs[0] = ratio(BigInt::from(1_u8), BigInt::from(4_u8));
	let mut guard_rhs = vec![ratio(guard_admission, denominator.clone()); rows];
	guard_rhs[0] = ratio(guarded_point.clone(), denominator.clone());
	let mut primal = vec![integer(0); COLUMNS];
	primal[0] = original_rhs[0].clone();
	let mut guarded = vec![integer(0); COLUMNS];
	guarded[0] = ratio(guarded_point, denominator);
	let mut dual = vec![integer(0); rows];
	dual[0] = integer(1);
	let mut candidate = vec![0_f64; COLUMNS];
	candidate[0] = f64::from_bits(0.25_f64.to_bits() + 4);
	let pin = "0".repeat(64);
	json!({"schema":PROFILE,"row_count":rows,"matrix_f64_le_hex":encoded_words(&matrix),
		"anchor_f64_le_hex":encoded_words(&[0_f64; COLUMNS]),"candidate_f64_le_hex":encoded_words(&candidate),
		"original_rhs":original_rhs,"guard_rhs":guard_rhs,
		"original_witness":{"primal_delta":primal,"dual_lambda":dual},
		"guard_witness":{"primal_delta":guarded,"dual_lambda":dual},
		"declared_sources":{"original_checkpoint_sha256":pin,"candidate_checkpoint_sha256":pin,
			"constraints_sha256":pin,"original_witness_sha256":pin,"guard_witness_sha256":pin,
			"native_capture_sha256":pin,"ndu_graph_sha256":[pin,pin]}})
}

fn run(request: &Value) -> Result<Value> {
	let raw = serde_json::to_vec(request)?;
	serde_json::from_str(&verify(&raw, &request_sha256(&raw))?).map_err(Into::into)
}

fn set_candidate(request: &mut Value, index: usize, value: f64) {
	let mut words = request["candidate_f64_le_hex"].as_str().unwrap().to_owned();
	words.replace_range(index * 16..(index + 1) * 16, &encoded_words(&[value]));
	request["candidate_f64_le_hex"] = json!(words);
}

#[test]
fn continuous_zero_gaps_and_serialized_original_feasibility_are_distinct() {
	let result = run(&fixture()).unwrap();
	assert_eq!(
		result["original_continuous"]["exact_continuous_L1_optimality_certified"],
		true
	);
	assert_eq!(
		result["guard_continuous"]["exact_continuous_L1_optimality_certified"],
		true
	);
	assert_eq!(result["serialization_guard_rhs_reconstructed"], true);
	assert_eq!(
		result["serialized_original_system"]["all_halfspaces_passed"],
		true
	);
	assert_eq!(
		result["serialized_guard_system"]["all_halfspaces_passed"],
		false
	);
	assert_eq!(
		result["serialized_guard_system"]["violated_rows"],
		json!([0])
	);
	assert_eq!(
		result["supplied_witnesses_and_serialized_candidate_verified"],
		true
	);
	assert_eq!(
		result["serialized_original_system_certified_gap_exact"],
		ratio(BigInt::from(1_u8), BigInt::from(1_u8) << 52)
	);
	assert_eq!(result["changed_READ_word_coordinates"], json!([0]));
	for field in [
		"source_authenticated",
		"admitted",
		"production_eligible",
		"serialized_exact_optimality_claimed",
		"native_value_retention_verified",
	] {
		assert_eq!(result[field], false, "{field}");
	}
	for field in [
		"solver_calls",
		"optimizer_steps",
		"neural_forwards",
		"file_writes",
	] {
		assert_eq!(result[field], 0, "{field}");
	}
}

#[test]
fn negative_or_oversized_dual_does_not_become_a_lower_bound() {
	for value in [-1, 2] {
		let mut request = fixture();
		request["original_witness"]["dual_lambda"][0] = integer(value);
		let result = run(&request).unwrap();
		assert_eq!(result["original_continuous"]["dual_feasible"], false);
		assert!(result["original_continuous"]["certified_lower_bound_exact"].is_null());
		assert_eq!(
			result["supplied_witnesses_and_serialized_candidate_verified"],
			false
		);
	}
}

#[test]
fn infeasible_and_nonoptimal_primals_remain_uncertified() {
	for value in [integer(0), ratio(BigInt::from(1_u8), BigInt::from(2_u8))] {
		let mut request = fixture();
		request["original_witness"]["primal_delta"][0] = value;
		let result = run(&request).unwrap();
		assert_eq!(
			result["original_continuous"]["exact_continuous_L1_optimality_certified"],
			false
		);
		assert_eq!(
			result["supplied_witnesses_and_serialized_candidate_verified"],
			false
		);
	}
}

#[test]
fn a_changed_guard_is_not_silently_accepted_as_the_frozen_constructor() {
	let mut request = fixture();
	request["guard_rhs"][0] = request["original_rhs"][0].clone();
	let result = run(&request).unwrap();
	assert_eq!(result["serialization_guard_rhs_reconstructed"], false);
	assert_eq!(
		result["supplied_witnesses_and_serialized_candidate_verified"],
		false
	);
}

#[test]
fn serialized_feasibility_budget_and_parameter_failures_are_retained() {
	for value in [0., 3., 1_000_001.] {
		let mut request = fixture();
		set_candidate(&mut request, 0, value);
		let result = run(&request).unwrap();
		assert_eq!(result["serialized_candidate_arithmetic_gate_passed"], false);
		assert_eq!(
			result["supplied_witnesses_and_serialized_candidate_verified"],
			false
		);
	}
}

#[test]
fn a_different_feasible_rounding_is_not_the_guard_point_serialization() {
	let mut request = fixture();
	set_candidate(&mut request, 0, f64::from_bits(0.25_f64.to_bits() + 5));
	let result = run(&request).unwrap();
	assert_eq!(result["serialized_candidate_arithmetic_gate_passed"], true);
	assert_eq!(
		result["serialized_nearest_even_guard_point_mismatches"],
		json!([0])
	);
	assert_eq!(
		result["supplied_witnesses_and_serialized_candidate_verified"],
		false
	);
}

#[test]
fn signed_zero_word_identity_is_preserved_separately_from_numeric_delta() {
	let mut request = fixture();
	set_candidate(&mut request, 1, -0.);
	let result = run(&request).unwrap();
	assert_eq!(result["changed_READ_word_coordinates"], json!([0, 1]));
	assert_eq!(
		result["serialized_nearest_even_guard_point_mismatches"],
		json!([1])
	);
	assert_eq!(result["serialized_candidate_arithmetic_gate_passed"], true);
}

#[test]
fn admission_rows_and_word_domains_are_not_caller_selected() {
	let mut request = fixture();
	request["original_rhs"][1] = integer(0);
	assert!(run(&request).is_err());
	let mut request = fixture();
	let mut matrix = request["matrix_f64_le_hex"].as_str().unwrap().to_owned();
	matrix.replace_range(0..16, &encoded_words(&[2.]));
	request["matrix_f64_le_hex"] = json!(matrix);
	assert!(run(&request).is_err());
	let mut request = fixture();
	set_candidate(&mut request, 0, f64::INFINITY);
	assert!(run(&request).is_err());
}

#[test]
fn exact_midpoint_parity_and_underflow_signs_are_checked() {
	let mut b = Budget::new(INTERMEDIATE_BITS, MAX_WORK, Duration::from_secs(5));
	let midpoint = Rational::integer(1)
		.add(&Rational::power_of_two(-53, &mut b).unwrap(), &mut b)
		.unwrap();
	assert!(nearest_even(&midpoint, 1_f64.to_bits(), &mut b).unwrap());
	assert!(!nearest_even(&midpoint, 1_f64.to_bits() + 1, &mut b).unwrap());
	let half_subnormal = Rational::power_of_two(-1075, &mut b).unwrap();
	assert!(nearest_even(&half_subnormal, 0, &mut b).unwrap());
	assert!(nearest_even(&half_subnormal.negative(), 1_u64 << 63, &mut b).unwrap());
	assert!(!nearest_even(&half_subnormal, 1, &mut b).unwrap());
	assert!(!nearest_even(&Rational::integer(0), 1_u64 << 63, &mut b).unwrap());
}

#[test]
fn input_hash_shape_reduction_and_error_echo_are_bounded() {
	let raw = serde_json::to_vec(&fixture()).unwrap();
	assert!(verify(&raw, &"f".repeat(64)).is_err());
	let mut request = fixture();
	request["original_witness"]["primal_delta"][0] = ratio(BigInt::from(2_u8), BigInt::from(8_u8));
	assert!(run(&request).is_err());
	let mut request = fixture();
	request["private-canary".repeat(10000)] = json!(1);
	let error = run(&request).unwrap_err().to_string();
	assert!(error.len() < 256 && !error.contains("private-canary"));
	let raw = vec![b' '; MAX_INPUT_BYTES + 1];
	assert!(verify(&raw, &request_sha256(&raw)).is_err());
}
