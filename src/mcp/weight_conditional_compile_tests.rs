// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Native input, deadline and exact-budget boundary controls.

use super::*;
use crate::mcp::weight_conditional_compile::exact::{Budget, Rational};
use num_bigint::BigInt;

const REQUEST: &[u8] = br#"{"schema":"hepta.ndu.conditional_compile_input.v1","probabilities":["1/3","1/3","1/3"],"increments":[[0],[1],[2]],"next_utilities":[[7],[10],[13]],"next_observation_cells":[0,1,2]}"#;

#[test]
fn exact_coefficient_does_not_claim_universal_representation() {
	let result = run_bytes(REQUEST).unwrap();
	assert_eq!(result["status"], "COMPILED_FORMAL_CONDITIONAL_COEFFICIENTS");
	assert_eq!(result["coefficient_driver_by_utility"], json!([["3"]]));
	assert_eq!(
		result["atom_by_utility_residual"],
		json!([["0"], ["0"], ["0"]])
	);
	assert_eq!(result["target_complete"], true);
	assert_eq!(result["universal_atomic_complete"], false);
	assert!(result.get("mathematical_residual_basis").is_none());
	assert_eq!(result["checkpoint_edit_authorized"], false);
}

#[test]
fn eighty_bit_integer_lexemes_are_not_rounded_through_f64() {
	let origin = BigInt::from(1) << 79usize;
	let first = origin.to_string();
	let second = (&origin + 1u8).to_string();
	let third = (&origin + 2u8).to_string();
	let request = std::str::from_utf8(REQUEST).unwrap().replace(
		"[[0],[1],[2]]",
		&format!("[[{first}],[{second}],[{third}]]"),
	);
	let result = run_bytes(request.as_bytes()).unwrap();
	assert_eq!(result["conditional_driver_mean"], json!([second]));
	assert_eq!(result["coefficient_driver_by_utility"], json!([["3"]]));
	assert_eq!(result["target_residual_rank"], 0);
}

#[test]
fn typed_and_byte_entrypoints_share_the_complete_analysis() {
	let input: ConditionalCompileInput = serde_json::from_slice(REQUEST).unwrap();
	let typed = analyze(&input).unwrap();
	let mut bytes = run_bytes(REQUEST).unwrap();
	let object = bytes.as_object_mut().unwrap();
	assert_eq!(object.remove("input_bytes"), Some(json!(REQUEST.len())));
	assert_eq!(
		object
			.remove("input_sha256")
			.unwrap()
			.as_str()
			.unwrap()
			.len(),
		64
	);
	assert_eq!(typed, bytes);
}

#[test]
fn duplicate_keys_and_noninteger_scalar_tokens_fail_closed() {
	let original = std::str::from_utf8(REQUEST).unwrap();
	let duplicate = original.replacen(
		"\"probabilities\":",
		"\"schema\":\"hepta.ndu.conditional_compile_input.v1\",\"probabilities\":",
		1,
	);
	let denied = [
		duplicate,
		original.replace("[[0],[1],[2]]", "[[0],[1.0],[2]]"),
		original.replace("[[0],[1],[2]]", "[[0],[1e0],[2]]"),
		original.replace("[[0],[1],[2]]", "[[0],[true],[2]]"),
		original.replace("[[0],[1],[2]]", "[[0],[{\"x\":1,\"x\":1}],[2]]"),
		original.replace("\"1/3\",\"1/3\",\"1/3\"", "\"2/6\",\"1/3\",\"1/3\""),
	];
	for request in denied {
		let result: Value =
			serde_json::from_slice(&evaluate_bytes(request.as_bytes()).unwrap()).unwrap();
		assert_eq!(result["status"], "DENY");
		assert_eq!(result["checkpoint_mutation_count"], 0);
		assert!(result.get("coefficient_driver_by_utility").is_none());
	}
}

#[test]
fn numeric_negative_zero_and_string_negative_zero_have_distinct_domains() {
	let original = std::str::from_utf8(REQUEST).unwrap();
	let numeric = original.replace("[[0],[1],[2]]", "[[-0],[1],[2]]");
	assert_eq!(
		run_bytes(numeric.as_bytes()).unwrap()["coefficient_driver_by_utility"],
		json!([["3"]])
	);
	let string = original.replace("[[0],[1],[2]]", "[[\"-0\"],[1],[2]]");
	assert_eq!(
		run_bytes(string.as_bytes()).unwrap_err().to_string(),
		"NONCANONICAL_RATIONAL"
	);
}

#[test]
fn input_and_cooperative_deadline_budgets_apply_before_analysis() {
	assert_eq!(
		run_bytes(&vec![b' '; MAX_INPUT_BYTES + 1])
			.unwrap_err()
			.to_string(),
		"INPUT_BYTE_BUDGET"
	);
	let elapsed = Instant::now() - Duration::from_secs(1);
	assert_eq!(
		run_bytes_with_deadline(REQUEST, elapsed)
			.unwrap_err()
			.to_string(),
		"UNAVAILABLE_NATIVE_DEADLINE"
	);
	let input: ConditionalCompileInput = serde_json::from_slice(REQUEST).unwrap();
	assert_eq!(
		analyze_with_deadline(&input, elapsed)
			.unwrap_err()
			.to_string(),
		"UNAVAILABLE_NATIVE_DEADLINE"
	);
	let result: Value =
		serde_json::from_slice(&evaluate_bytes_with_deadline(REQUEST, elapsed).unwrap()).unwrap();
	assert_eq!(result["status"], "DENY");
}

#[test]
fn arithmetic_limit_counts_the_refused_next_operation() {
	let mut budget = Budget::new(Instant::now() + MAX_TIME);
	budget.operations = MAX_OPERATIONS;
	assert_eq!(
		budget
			.add(&Rational::zero(), &Rational::one())
			.unwrap_err()
			.to_string(),
		"UNAVAILABLE_ARITHMETIC_BUDGET"
	);
	assert_eq!(budget.operations, MAX_OPERATIONS + 1);
}

#[test]
fn precision_limit_applies_after_exact_fraction_normalization() {
	let mut budget = Budget::new(Instant::now() + MAX_TIME);
	let large = BigInt::from(1) << MAX_INTERMEDIATE_BITS as usize;
	let reduced = Rational::new(large.clone(), large.clone(), &budget).unwrap();
	assert_eq!(
		budget.add(&reduced, &Rational::zero()).unwrap(),
		Rational::one()
	);
	let over = Rational::new(large, BigInt::from(1), &budget).unwrap();
	assert_eq!(
		budget
			.add(&over, &Rational::zero())
			.unwrap_err()
			.to_string(),
		"UNAVAILABLE_INTERMEDIATE_PRECISION_PROFILE"
	);
	let operations = budget.operations;
	assert_eq!(
		budget
			.div(&Rational::one(), &Rational::zero())
			.unwrap_err()
			.to_string(),
		"ZERO_DIVISOR"
	);
	assert_eq!(budget.operations, operations);
}
