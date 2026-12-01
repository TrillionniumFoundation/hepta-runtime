// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Small arithmetic/domain controls; actual checkpoint qualification is external.

use super::*;

fn bytes(values: &[f32]) -> Vec<u8> {
	values.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn family() -> EditFamily {
	EditFamily {
		shared_linear_projection: true,
		same_text_classes: true,
		fixed_all_query_norms: true,
		fixed_text_norms: true,
		exact_retention_distribution: true,
	}
}

#[test]
fn exact_dyadic_endpoints_and_full_rank_certificate() {
	let power = powers_of_two();
	assert_eq!(dyadic_to_field(1.0f32.to_bits(), &power).unwrap(), 1);
	assert_eq!(
		dyadic_to_field((-1.0f32).to_bits(), &power).unwrap(),
		PRIME - 1
	);
	assert_eq!(dyadic_to_field((-0.0f32).to_bits(), &power).unwrap(), 0);
	assert_eq!(
		dyadic_to_field(1, &power).unwrap(),
		modular_power(PRIME.div_ceil(2), 149)
	);
	let c = rank_f32_le(3, 2, &bytes(&[0.0, 1.0, 0.5, 0.0, 1.0, 2.0])).unwrap();
	assert_eq!(c.field_rank, 2);
	assert_eq!(c.minor_rows_in_order, vec![1, 0]);
	assert_eq!(c.minor_columns, vec![0, 1]);
	assert_eq!(c.minor_determinant_mod_prime, PRIME.div_ceil(2));
	assert_eq!(
		assess_family(&c, family()),
		FamilyDecision::BlockedByRetentionSpan
	);
	let mut relaxed = family();
	relaxed.exact_retention_distribution = false;
	assert_eq!(assess_family(&c, relaxed), FamilyDecision::Unresolved);
}

#[test]
fn field_nullspace_is_not_an_unrestricted_impossibility_claim() {
	let c = rank_f32_le(2, 2, &bytes(&[1.0, 2.0, 2.0, 4.0])).unwrap();
	assert_eq!(c.field_rank, 1);
	assert_eq!(c.field_nullity(), 1);
	assert_eq!(c.right_nullspace_mod_prime, vec![PRIME - 2, 1]);
	assert_eq!(assess_family(&c, family()), FamilyDecision::Unresolved);
}

#[test]
fn every_word_is_checked_for_nonfinite_values() {
	for nonfinite in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
		// A nonfinite trailing row must be refused even after a possible rank-1 pivot.
		assert!(rank_f32_le(2, 1, &bytes(&[1.0, nonfinite])).is_err());
	}
}

#[test]
fn exact_shape_and_work_budget_are_enforced() {
	assert!(rank_f32_le(0, 1, &[]).is_err());
	assert!(rank_f32_le(2, 2, &bytes(&[1.0])).is_err());
	assert!(rank_f32_le(MAX_ROWS, MAX_COLUMNS, &[]).is_err());
}
