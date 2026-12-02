// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact element-format, identity and range regressions independent of file I/O.

use super::*;
use serde_json::json;

fn input(dtype: &str) -> (PatchTensorParams, Value) {
	let (bytes, size) = if dtype == "F64" {
		("000000000000f03f", 32)
	} else if dtype == "F32" {
		("0000803f", 16)
	} else {
		("003c", 8)
	};
	let params = PatchTensorParams {
		path: "/models/parent.safetensors".into(),
		expected_sha256: "a".repeat(64),
		tensor_name: "weight".into(),
		edits: vec![ExactElementEdit {
			index: 2,
			expected_hex: bytes.into(),
			replacement_hex: bytes.into(),
		}],
	};
	let report = json!({"format":"safetensors","source":{"size_bytes":128+size,"header_bytes":128},"result":{"tensor":{"name":"weight","dtype":dtype,"storage_length_verified":true,"file_offset":128,"byte_length":size}}});
	(params, report)
}

#[test]
fn exact_f64_preserves_subnormals_signed_zero_and_large_finite_bits() {
	let (mut params, report) = input("F64");
	for value in [f64::from_bits(1), -0.0, f64::MAX] {
		params.edits[0].replacement_hex = value
			.to_le_bytes()
			.iter()
			.map(|b| format!("{b:02x}"))
			.collect();
		let plan = prepare(&params, &report).unwrap();
		assert_eq!(plan.changes[0].file_offset, 144);
		assert_eq!(
			plan.changes[0].replacement_hex,
			params.edits[0].replacement_hex
		);
	}
	for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
		params.edits[0].replacement_hex = value
			.to_le_bytes()
			.iter()
			.map(|b| format!("{b:02x}"))
			.collect();
		assert!(prepare(&params, &report).is_err());
	}
	params.edits[0].replacement_hex = "0000803f".into();
	assert!(prepare(&params, &report).is_err());
	let mut json_report = report;
	json_report["format"] = json!("joint-policy-json-f64");
	assert!(
		prepare(&params, &json_report).is_err(),
		"JSON requires the explicit lossless bridge"
	);
}

#[test]
fn exact_f32_f16_bf16_offsets_and_noop_bits_are_preserved() {
	for dtype in ["F32", "F16", "BF16"] {
		let (params, report) = input(dtype);
		let plan = prepare(&params, &report).unwrap();
		assert_eq!(
			plan.changes[0].expected_hex,
			plan.changes[0].replacement_hex
		);
		assert_eq!(
			plan.changes[0].file_offset,
			if dtype == "F32" { 136 } else { 132 }
		);
		assert_eq!(plan.dtype, dtype);
	}
}

#[test]
fn indices_lengths_unknown_layouts_and_nonfinite_values_are_refused() {
	let (mut params, mut report) = input("F32");
	params.edits[0].index = 4;
	assert!(prepare(&params, &report).is_err());
	params.edits[0].index = 2;
	params.edits.push(params.edits[0].clone());
	assert!(prepare(&params, &report).is_err());
	params.edits.pop();
	for value in ["0000807f", "0000c07f", "00", "ABCDEF00"] {
		params.edits[0].replacement_hex = value.into();
		assert!(prepare(&params, &report).is_err(), "{value}");
	}
	params.edits[0].replacement_hex = "0000803f".into();
	report["result"]["tensor"]["storage_length_verified"] = json!(false);
	assert!(prepare(&params, &report).is_err());
	for (dtype, nonfinite) in [("F16", "007c"), ("BF16", "807f")] {
		let (mut params, report) = input(dtype);
		params.edits[0].replacement_hex = nonfinite.into();
		assert!(prepare(&params, &report).is_err());
	}
	let (params, report) = input("I32");
	assert!(prepare(&params, &report).is_err());
}

#[test]
fn ordering_is_canonical_but_signed_zero_is_not_a_byte_noop() {
	let (mut params, report) = input("F32");
	params.edits.push(ExactElementEdit {
		index: 0,
		expected_hex: "00000080".into(),
		replacement_hex: "00000000".into(),
	});
	let plan = prepare(&params, &report).unwrap();
	assert_eq!(plan.changes[0].index, 0);
	assert_ne!(
		plan.changes[0].expected_hex,
		plan.changes[0].replacement_hex
	);
	params.edits.reverse();
	assert_eq!(prepare(&params, &report).unwrap(), plan);
}

#[test]
fn fixed_network_budget_is_separate_from_the_public_patch_budget_and_layouts() {
	let (mut params, mut report) = input("F64");
	params.tensor_name = "network.f64".into();
	params.edits = (0..FIXED_NETWORK_ELEMENTS)
		.map(|index| ExactElementEdit {
			index: index as u64,
			expected_hex: "000000000000f03f".into(),
			replacement_hex: "0000000000000040".into(),
		})
		.collect();
	report["source"]["size_bytes"] = json!(128 + FIXED_NETWORK_ELEMENTS * 8);
	report["result"]["tensor"]["name"] = json!("network.f64");
	report["result"]["tensor"]["shape"] = json!(["4324"]);
	report["result"]["tensor"]["byte_length"] = json!(FIXED_NETWORK_ELEMENTS * 8);
	assert_eq!(
		prepare_fixed_network(&params, &report)
			.unwrap()
			.changes
			.len(),
		FIXED_NETWORK_ELEMENTS
	);
	let mut ordinary = params.clone();
	ordinary.edits.truncate(1025);
	assert!(prepare(&ordinary, &report)
		.unwrap_err()
		.to_string()
		.contains("1..=1024"));
	ordinary.edits.truncate(1024);
	assert!(prepare(&ordinary, &report).is_ok());
	let mut forged = serde_json::to_value(&ordinary).unwrap();
	forged["maximum_elements"] = json!(4324);
	assert!(serde_json::from_value::<PatchTensorParams>(forged).is_err());
	for (field, value) in [
		("dtype", json!("F32")),
		("shape", json!(["2162", "2"])),
		("byte_length", json!(FIXED_NETWORK_ELEMENTS * 8 - 8)),
	] {
		let mut wrong = report.clone();
		wrong["result"]["tensor"][field] = value;
		assert!(prepare_fixed_network(&params, &wrong).is_err());
	}
	let mut renamed = params.clone();
	renamed.tensor_name = "other.f64".into();
	let mut wrong = report.clone();
	wrong["result"]["tensor"]["name"] = json!("other.f64");
	assert!(prepare_fixed_network(&renamed, &wrong).is_err());
	params.edits.push(ExactElementEdit {
		index: FIXED_NETWORK_ELEMENTS as u64,
		expected_hex: "000000000000f03f".into(),
		replacement_hex: "0000000000000040".into(),
	});
	assert!(prepare_fixed_network(&params, &report).is_err());
}
