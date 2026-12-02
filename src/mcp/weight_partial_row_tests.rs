// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Strict research wire identity and floating-word boundary controls.

use super::*;

#[test]
fn f64_word_wire_preserves_both_zero_signs_and_subnormals() {
	let values = [0., -0., f64::from_bits(1), -f64::from_bits(1), 1., -1., f64::MAX];
	let wire = words(&values);
	let decoded = decode::<7>(&wire).unwrap();
	for (actual, expected) in decoded.iter().zip(values) {
		assert_eq!(actual.to_bits(), expected.to_bits());
	}
	assert_eq!(mismatches(&[0.], &[-0.]), 1);
}

#[test]
fn word_wire_rejects_wrong_extent_uppercase_and_nonfinite_words() {
	assert!(decode::<1>("00").is_err());
	assert!(decode::<1>("000000000000F03F").is_err());
	assert!(decode::<1>(&words(&[f64::INFINITY])).is_err());
	assert!(decode::<1>(&words(&[f64::NAN])).is_err());
	assert!(decode::<1>("00000000000000000000000000000000").is_err());
}

#[test]
fn phase_and_row_schema_do_not_accept_unregistered_fields_or_kinds() {
	assert!(serde_json::from_value::<Operation>(json!({"phase":"hidden","row":0})).is_err());
	assert!(serde_json::from_value::<Operation>(json!({"phase":"full_encoder"})).is_err());
	let digest = "a".repeat(64);
	let mut row = json!({"kind":"hidden",
		"key":{"public_sha256":digest,"state_sha256":"b".repeat(64)},
		"bank7_f64_le_hex":words(&[0.5])});
	assert!(serde_json::from_value::<Input>(row.clone()).is_ok());
	row["claimed_pass"] = json!(true);
	assert!(serde_json::from_value::<Input>(row).is_err());
}

#[test]
fn source_and_key_digests_have_one_lowercase_hex_spelling() {
	assert!(valid_digest(&sha256(b"")));
	assert!(!valid_digest(&"A".repeat(64)));
	assert!(!valid_digest(&"a".repeat(63)));
	let first = implementation_sha256();
	assert!(valid_digest(&first));
	assert_eq!(first, implementation_sha256());
}
