// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact-sign and refusal regressions for the conditional arithmetic checker.

use super::*;

fn fraction(n: &str, d: &str) -> Value {
	json!({"numerator":n,"denominator":d})
}

fn fixture() -> Value {
	json!({
		"schema":SCHEMA, "scope":SCOPE,
		"external_evidence_sha256":"12".repeat(32),
		"external_binding_record_sha256":"34".repeat(32),
		"witnesses":[{
			"row_index_1based":1,"true_class":1,"competitor":0,
			"old_native_true_margin_upper":fraction("-1","2"),
			"u_radius_upper":fraction("1","10"),
			"w_radius_upper":fraction("1","100"),
			"editable_w_norm_upper":fraction("1","20"),
			"u_true_norm_upper":fraction("1","1"),
			"u_competitor_norm_upper":fraction("1","1"),
			"phi_difference_norm_upper":fraction("1","1"),
			"old_true_logit_error_upper":fraction("1","1000"),
			"old_comp_logit_error_upper":fraction("1","1000"),
			"new_true_logit_error_upper":fraction("1","1000"),
			"new_comp_logit_error_upper":fraction("1","1000"),
		}]
	})
}

fn envelope(certificate: &Value) -> Value {
	let text = serde_json::to_string(certificate).unwrap();
	json!({
		"expected_certificate_sha256":hash(text.as_bytes()),
		"expected_checker_source_sha256":checker_source_hash(),
		"certificate_json":text,
	})
}

fn check(certificate: &Value) -> Result<Value> {
	Ok(serde_json::from_str(&verify_json(
		&envelope(certificate).to_string(),
	)?)?)
}

#[test]
fn independent_fraction_fixture_is_strictly_negative_without_authority() {
	let report = check(&fixture()).unwrap();
	assert_eq!(report["rows"][0]["exact_upper"], fraction("-231", "500"));
	assert_eq!(report["conditional_exclusions"], 1);
	for key in [
		"planning_hard_reject",
		"effect_authority",
		"production_admission",
	] {
		assert_eq!(report[key], false);
	}
	assert_eq!(
		report["binding_checks"]["floating_point_envelope_verified"],
		false
	);
}

#[test]
fn positive_and_exact_zero_are_indeterminate_not_feasibility_claims() {
	let mut value = fixture();
	value["witnesses"][0]["old_native_true_margin_upper"] = fraction("-1", "50");
	let report = check(&value).unwrap();
	assert_eq!(report["rows"][0]["exact_upper"], fraction("9", "500"));
	assert_eq!(report["rows"][0]["status"], "indeterminate");
	value["witnesses"][0]["old_native_true_margin_upper"] = fraction("-19", "500");
	let report = check(&value).unwrap();
	assert_eq!(report["rows"][0]["exact_upper"], fraction("0", "1"));
	assert_eq!(report["conditional_exclusions"], 0);
}

#[test]
fn cancellation_below_binary64_precision_keeps_the_exact_sign() {
	let mut value = fixture();
	let denominator = BigUint::from(10_u8).pow(200);
	let numerator = -(BigInt::from(&denominator * 19_u8 / 500_u16) + 1_u8);
	value["witnesses"][0]["old_native_true_margin_upper"] =
		fraction(&numerator.to_string(), &denominator.to_string());
	let report = check(&value).unwrap();
	assert_eq!(
		report["rows"][0]["exact_upper"],
		fraction("-1", &denominator.to_string())
	);
	assert_eq!(report["conditional_exclusions"], 1);
}

#[test]
fn negative_error_radius_and_noncanonical_scalars_refuse() {
	for field in [
		"u_radius_upper",
		"w_radius_upper",
		"new_true_logit_error_upper",
	] {
		let mut value = fixture();
		value["witnesses"][0][field] = fraction("-1", "10");
		assert!(check(&value).is_err());
	}
	for (n, d) in [
		("1", "0"),
		("1", "-2"),
		("01", "2"),
		("-0", "1"),
		("1e3", "1"),
	] {
		let mut value = fixture();
		value["witnesses"][0]["u_radius_upper"] = fraction(n, d);
		assert!(check(&value).is_err());
	}
}

#[test]
fn wrong_request_or_checker_hash_refuses() {
	for field in [
		"expected_certificate_sha256",
		"expected_checker_source_sha256",
	] {
		let mut value = envelope(&fixture());
		value[field] = json!("00".repeat(32));
		assert!(verify_json(&value.to_string()).is_err());
	}
}

#[test]
fn authority_field_and_duplicate_json_member_refuse() {
	let mut value = fixture();
	value["planning_hard_reject"] = json!(true);
	assert!(check(&value).is_err());
	let mut outer = envelope(&fixture());
	let raw = outer["certificate_json"].as_str().unwrap();
	let duplicate = format!("{{\"schema\":\"{SCHEMA}\",{}", &raw[1..]);
	outer["certificate_json"] = json!(duplicate);
	outer["expected_certificate_sha256"] = json!(hash(duplicate.as_bytes()));
	assert!(verify_json(&outer.to_string()).is_err());
}

#[test]
fn duplicate_rows_invalid_class_and_integer_size_refuse() {
	let mut value = fixture();
	let row = value["witnesses"][0].clone();
	value["witnesses"].as_array_mut().unwrap().push(row);
	assert!(check(&value).is_err());
	let mut value = fixture();
	value["witnesses"][0]["competitor"] = json!(1);
	assert!(check(&value).is_err());
	value["witnesses"][0]["competitor"] = json!(7);
	assert!(check(&value).is_err());
	let mut value = fixture();
	value["witnesses"][0]["u_radius_upper"] = fraction(&"1".repeat(257), "1");
	assert!(check(&value).is_err());
}
