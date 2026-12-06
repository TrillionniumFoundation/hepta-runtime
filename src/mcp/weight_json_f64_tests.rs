// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact JSON-byte retention and protected-network counterexamples.

use super::*;
use serde_json::json;

fn original() -> Value {
	json!({"schema":"literal-network","protected":{"cost":-0.0,"integer":9007199254740993_u64},
		"network":{"w1":vec![vec![0.0;85];48],"b1":vec![0.0;48],"w2":vec![vec![0.0;48];4],"b2":vec![0.0;4]}})
}

fn check(a: &Value, b: &Value) -> Result<Comparison> {
	let a = serde_json::to_vec(a)?;
	let b = serde_json::to_vec(b)?;
	compare(&a, &b, &digest(&a), &digest(&b))
}

#[test]
fn only_read_row_and_read_bias_can_change_and_words_are_exposed_exactly() {
	let old = original();
	let mut new = old.clone();
	new["network"]["w2"][1][8] = json!(0.25);
	new["network"]["b2"][1] = json!(-0.5);
	let got = check(&old, &new).unwrap();
	assert_eq!(got.changed_read_word_coordinates, vec![8, 48]);
	assert_eq!(got.original_read_words, [0; 49]);
	assert_eq!(got.candidate_read_words[8], 0.25_f64.to_bits());
	assert_eq!(got.candidate_read_words[48], (-0.5_f64).to_bits());
	assert_eq!(got.protected_network_words, 4275);
	assert!(!got.admitted && !got.edit_norm_or_behavior_evaluated && !got.production_eligible);
}

#[test]
fn original_inverse_data_retains_whitespace_and_number_spelling() {
	let a = original();
	let raw = serde_json::to_string_pretty(&a)
		.unwrap()
		.replace("0.0", "0e0")
		.into_bytes();
	let canonical = serde_json::to_vec(&a).unwrap();
	let checked = compare(&raw, &canonical, &digest(&raw), &digest(&canonical)).unwrap();
	assert!(checked.changed_read_word_coordinates.is_empty());
	assert_ne!(raw, canonical);
	assert!(!checked.unchanged_non_read_file_bytes_claimed);
	assert_ne!(checked.original_sha256, checked.candidate_sha256);
}

#[test]
fn encoder_wait_repair_and_belief_weights_or_biases_are_protected() {
	for (field, row, column) in [
		("w1", 0, 0),
		("w1", 47, 84),
		("w2", 0, 0),
		("w2", 2, 47),
		("w2", 3, 48 - 1),
	] {
		let old = original();
		let mut new = old.clone();
		new["network"][field][row][column] = json!(0.25);
		assert!(check(&old, &new).is_err());
	}
	for (field, index) in [("b1", 0), ("b1", 47), ("b2", 0), ("b2", 2), ("b2", 3)] {
		let old = original();
		let mut new = old.clone();
		new["network"][field][index] = json!(0.25);
		assert!(check(&old, &new).is_err());
	}
}

#[test]
fn protected_negative_zero_and_large_integer_metadata_are_not_approximately_equal() {
	let old = original();
	let mut new = old.clone();
	new["protected"]["cost"] = json!(0.0);
	assert!(check(&old, &new).is_err());
	let mut new = old.clone();
	new["protected"]["integer"] = json!(9007199254740992_u64);
	assert!(check(&old, &new).is_err());
	let mut new = old.clone();
	new["network"]["w1"][0][0] = json!(-0.0);
	assert!(check(&old, &new).is_err());
	let mut new = old.clone();
	new["network"]["w2"][1][0] = json!(-0.0);
	assert_eq!(
		check(&old, &new).unwrap().changed_read_word_coordinates,
		vec![0]
	);
}

#[test]
fn shape_extra_network_fields_and_nonfinite_or_excess_parameters_are_rejected() {
	let old = original();
	let mut new = old.clone();
	new["network"]["w2"][1].as_array_mut().unwrap().pop();
	assert!(check(&old, &new).is_err());
	let mut new = old.clone();
	new["network"]["extra"] = json!(1);
	assert!(check(&old, &new).is_err());
	for value in [json!(1_000_001.0), Value::Null, json!("NaN")] {
		let mut new = old.clone();
		new["network"]["w2"][1][0] = value;
		assert!(check(&old, &new).is_err());
	}
}

#[test]
fn complete_hash_and_duplicate_keys_are_not_replaceable_by_semantic_similarity() {
	let raw = serde_json::to_vec(&original()).unwrap();
	assert!(compare(&raw, &raw, &"f".repeat(64), &digest(&raw)).is_err());
	let mut duplicate = b"{\"schema\":\"duplicate\",".to_vec();
	duplicate.extend_from_slice(&raw[1..]);
	let error = compare(&duplicate, &raw, &digest(&duplicate), &digest(&raw))
		.unwrap_err()
		.to_string();
	assert!(error.len() < 256 && !error.contains("literal-network"));
	let oversized = vec![b' '; MAX_CHECKPOINT_BYTES + 1];
	assert!(compare(&oversized, &raw, &digest(&oversized), &digest(&raw)).is_err());
}
