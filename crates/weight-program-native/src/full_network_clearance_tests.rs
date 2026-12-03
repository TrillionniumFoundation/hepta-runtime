// Copyright 2026 TrillionniumFoundation
// Licensed under the Apache License, Version 2.0.
use super::*;

fn packet(rhs: &[f64]) -> Vec<u8> {
	let mut out = b"HNPLAN01".to_vec();
	out.extend(147u32.to_le_bytes());
	out.extend((rhs.len() as u32).to_le_bytes());
	for &b in rhs {
		out.extend(b.to_le_bytes());
		for column in 0..147 {
			out.extend(
				(if column == 0 {
					1f64
				} else if column == 146 {
					-0.
				} else {
					0.
				})
				.to_le_bytes(),
			);
		}
	}
	out
}

fn compiled(raw: &[u8]) -> Result<PreparedClearance> {
	prepare(
		raw,
		&encoding::sha(b"anchor"),
		&encoding::sha(b"goal"),
		&encoding::sha(b"semantic rows"),
	)
}

#[test]
fn upward_clearance_preserves_all_coefficient_words_and_rounds_tiny_positive_sum_outward() {
	let raw = packet(&[f64::from_bits(1), -CLEARANCE, -0.]);
	let result = compiled(&raw).unwrap();
	assert_eq!(result.report["available"], true);
	let next = encoding::unhex(
		result.report["numerical_problem_wire_hex"]
			.as_str()
			.unwrap(),
		raw.len(),
	)
	.unwrap();
	let expected = [CLEARANCE.to_bits() + 1, 0, CLEARANCE.to_bits()];
	for (index, pair) in raw[16..]
		.chunks_exact(148 * 8)
		.zip(next[16..].chunks_exact(148 * 8))
		.enumerate()
	{
		assert_eq!(&pair.0[8..], &pair.1[8..]);
		assert_eq!(
			u64::from_le_bytes(pair.1[..8].try_into().unwrap()),
			expected[index]
		);
		assert_eq!(
			u64::from_le_bytes(pair.1[147 * 8..].try_into().unwrap()),
			(-0f64).to_bits()
		);
	}
	assert_eq!(result.report["semantic_problem_wire_hex"], Value::Null);
	assert_eq!(
		result.report["semantic_problem_wire_location"],
		"generated_summary.problem_wire_hex"
	);
}

#[test]
fn full_out_of_domain_rows_are_explicit_unavailable_without_clipping_or_a_solver_token() {
	let raw = packet(&[256., -256., 256.]);
	let result = compiled(&raw).unwrap();
	assert!(result.problem.is_none());
	assert_eq!(result.report["available"], false);
	assert_eq!(result.report["unavailable_rows"], json!([0, 2]));
	assert_eq!(result.report["numerical_problem_wire_hex"], Value::Null);
	assert_eq!(result.report["numerical_problem_sha256"], Value::Null);
	assert_eq!(
		result.report["semantic_problem_wire_hex"],
		encoding::hex(&raw)
	);
	assert_eq!(result.report["relation_rows"].as_array().unwrap().len(), 3);
	assert_eq!(result.report["truncated_rows"], 0);
	assert_eq!(result.report["candidate_existence_proved"], false);
}

#[test]
fn strict_clearance_refuses_rows_outside_the_proved_two_h49_domain() {
	let mut too_many = packet(&[0.]);
	for column in 0..99 {
		too_many[24 + column * 8..32 + column * 8].copy_from_slice(&1f64.to_le_bytes());
	}
	assert!(compiled(&too_many)
		.unwrap_err()
		.to_string()
		.contains("two bounded H49"));
	let mut too_large = packet(&[0.]);
	too_large[24..32].copy_from_slice(&1.5f64.to_le_bytes());
	assert!(compiled(&too_large)
		.unwrap_err()
		.to_string()
		.contains("two bounded H49"));
}

#[test]
fn private_numerical_token_and_named_sources_cannot_be_reused_for_another_semantic_problem() {
	let raw = packet(&[0.25]);
	let result = compiled(&raw).unwrap();
	let token = result.problem.unwrap();
	assert!(token.for_semantic(&encoding::sha(&raw)).is_ok());
	assert!(token.for_semantic(&encoding::sha(&packet(&[0.5]))).is_err());
	let sources = token.sources();
	assert_eq!(sources[0].name, PROBLEM_SOURCE);
	assert_eq!(sources[1].name, CERTIFICATE_SOURCE);
	assert_eq!(sources[1].sha256, result.certificate_sha256);
	assert_ne!(sources[0].sha256, encoding::sha(&raw));
	assert_eq!(
		token.reference()["semantic_problem_sha256"],
		encoding::sha(&raw)
	);
	assert_eq!(
		token.reference()["numerical_problem_sha256"],
		sources[0].sha256
	);
}
