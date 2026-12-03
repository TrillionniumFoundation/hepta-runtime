// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::math::Word;

fn word(value: i64) -> Word {
	Word {
		mantissa: value,
		exponent: 0,
	}
}

fn head() -> (Admitted, ParameterWords) {
	let zero = word(0);
	let mut w2 = vec![zero; 512];
	w2[0] = word(1);
	let mut raw_w2 = vec![0; 512];
	raw_w2[0] = 0x3f80_0000;
	let mut b1 = vec![zero; 256];
	b1[0] = word(2);
	(
		Admitted {
			w1: vec![zero; 256 * 772],
			b1,
			w2,
			b2: vec![word(4), zero],
			a: vec![zero; 64],
			b: vec![zero; 2],
			inputs: vec![vec![zero; 772]],
			input_power: 0,
			identities: json!({"synthetic_case_only":true}),
		},
		ParameterWords {
			w2: raw_w2,
			a: vec![0; 64],
			b: vec![0; 2],
		},
	)
}

#[test]
fn complete_confidence_cube_extrema_include_both_beta_signs() {
	let unit = Affine {
		alpha: 2 << 24,
		absolute_fixed: 2 << 24,
		beta: [-(1 << 24), 3 << 24, 0],
	};
	let d = Integer::from_u64((1 << 24) - K1).checked_shl(126).unwrap();
	let first = preactivation(&unit, 1, 0).unwrap();
	assert_eq!(first.lower.checked_add(&first.error).unwrap(), d);
	assert_eq!(
		first.upper.checked_sub(&first.error).unwrap(),
		d.checked_mul_u64(5).unwrap()
	);
	let second = preactivation(&unit, 2, 0).unwrap();
	assert_eq!(
		second.lower.checked_add(&second.error).unwrap(),
		Integer::zero()
	);
	assert_eq!(
		second.upper.checked_sub(&second.error).unwrap(),
		d.checked_mul_u64(8).unwrap()
	);
	assert!(second.error > first.error && first.finite && second.finite);
}

#[test]
fn activation_boxes_allow_gate_changes_and_expand_with_epsilon() {
	let d = Integer::from_u64((1 << 24) - K1).checked_shl(126).unwrap();
	let interval = Interval {
		lower: d.negated(),
		upper: d.checked_mul_u64(2).unwrap(),
		error: Integer::zero(),
		finite: true,
	};
	let (lo0, hi0) = hidden_box(&interval, 0, &d).unwrap();
	let (lo1, hi1) = hidden_box(&interval, 1, &d).unwrap();
	assert_eq!(lo0.checked_mul_u64(2).unwrap(), d.negated());
	assert_eq!(hi0, d.checked_mul_u64(2).unwrap());
	assert_eq!(lo1, lo0.checked_sub(&d).unwrap());
	assert_eq!(hi1, hi0.checked_add(&d).unwrap());
	assert!(hidden_box(&interval, 2, &d).is_err());
}

#[test]
fn checked_i128_domain_has_a_uniform_bound_and_rejects_excess() {
	// At B=2 and q=88: 769 fixed products + bias + 3*B coefficients.
	// (769*8192+7)<2^23 and 65504<2^16, hence S_num<2^127.
	let bound = (769i128 * 8192 + 7) * 65504;
	assert!(bound < 1i128 << 39);
	assert!(shift(bound, 88).unwrap() < i128::MAX);
	let (mut model, _) = head();
	model.input_power = 65;
	assert!(reconstruct_affine(&model).is_err());
	model.input_power = 0;
	model.inputs[0][0] = word(8193);
	assert!(reconstruct_affine(&model)
		.unwrap_err()
		.to_string()
		.contains("coordinate cap"));
}

#[test]
fn all_four_profiles_are_retained_without_backend_authority() {
	let (model, raw) = head();
	let result = run(&model, &raw).unwrap();
	assert_eq!(result["profiles"].as_array().unwrap().len(), 4);
	assert_eq!(
		result["outcome"],
		"CONDITIONALLY_PROVED_ALL_FOUR_CUBE_FAMILIES"
	);
	for profile in result["profiles"].as_array().unwrap() {
		assert_eq!(profile["rows"].as_array().unwrap().len(), 2);
		assert_eq!(
			profile["activation_condition_proved_for_opaque_backend"],
			false
		);
	}
	for flag in [
		"opaque_backend_conformance_proved",
		"activation_global_error_proved",
		"deployed_F64_norm_filter_equivalence_proved",
		"PRICE_quality_improvement_proved",
		"upstream_execution_authenticated_by_native",
		"pooled_or_W1_edits_covered",
		"full_321m_model_inference_or_universal_no_go",
		"production_eligible",
		"PR304_claims_expanded",
	] {
		assert_eq!(result[flag], false, "{flag}");
	}
	assert_eq!(
		result["work"]["exact_fixed_W1_input_multiplications"],
		256 * 769
	);
	assert_eq!(result["work"]["new_neural_graph_executions"], 0);
}

#[test]
fn distinct_stored_centers_do_not_require_individual_factor_caps() {
	let (mut model, mut raw) = head();
	model.a[0] = word(2);
	raw.a[0] = 0x4000_0000;
	model.b[0] = Word::f32(0x3f00_0000).unwrap();
	raw.b[0] = 0x3f00_0000;
	let result = run(&model, &raw).unwrap();
	assert_ne!(
		result["centers"][0]["stored_reference_words_sha256"],
		result["centers"][1]["stored_reference_words_sha256"]
	);
	assert_eq!(
		result["parameter_rounding_trace"][0]["product_word"],
		"3f800000"
	);
	assert_eq!(
		result["parameter_rounding_trace"][0]["sum_word"],
		"40000000"
	);
	assert_eq!(result["all_four_profiles_proved_conditionally"], true);
	// Changing raw words without changing the admitted decoded parameter is refused.
	raw.a[0] = 0x3f80_0000;
	assert!(run(&model, &raw).is_err());
}

#[test]
fn negative_margins_are_inconclusive_and_keep_all_results() {
	let (mut model, mut raw) = head();
	model.w2.fill(word(0));
	raw.w2.fill(0);
	model.b2[0] = word(-4);
	let result = run(&model, &raw).unwrap();
	assert_eq!(result["outcome"], "INCONCLUSIVE");
	for profile in result["profiles"].as_array().unwrap() {
		assert_eq!(profile["rows"].as_array().unwrap().len(), 2);
		assert_eq!(profile["all_rows_two_centers_proved"], false);
	}
}

#[test]
fn nonfinite_stored_reference_and_caller_proof_fields_are_refused() {
	let (mut model, mut raw) = head();
	model.a[0] = Word::f32(0x7f7f_ffff).unwrap();
	raw.a[0] = 0x7f7f_ffff;
	model.b[0] = Word::f32(0x7f7f_ffff).unwrap();
	raw.b[0] = 0x7f7f_ffff;
	assert!(run(&model, &raw)
		.unwrap_err()
		.to_string()
		.contains("nonfinite"));
	let bogus = json!({"sha256":"00".repeat(32),"bytes_hex":"00"});
	let request = json!({"schema":"hepta.laya.act.confidence-cube-stored-f32-request.v1",
		"model_request":bogus,"upstream_source":bogus,"caller_margin":999999});
	assert!(evaluate(&serde_json::to_vec(&request).unwrap())
		.unwrap_err()
		.to_string()
		.contains("unknown field"));
	let request = json!({"schema":"hepta.laya.act.confidence-cube-stored-f32-request.v1",
		"model_request":bogus,"upstream_source":bogus});
	assert!(evaluate(&serde_json::to_vec(&request).unwrap())
		.unwrap_err()
		.to_string()
		.contains("unreviewed"));
}
