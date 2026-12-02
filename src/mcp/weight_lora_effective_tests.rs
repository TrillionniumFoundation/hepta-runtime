use super::*;

fn raw(values: &[f32]) -> Vec<u8> {
	values.iter().flat_map(|value| value.to_le_bytes()).collect()
}

fn scalar(a0: f32, b0: f32, a1: f32, b1: f32, radius: f64) -> Result<ExactEffectiveBudget> {
	evaluate([1, 1, 1], &raw(&[a0]), &raw(&[b0]), &raw(&[a1]), &raw(&[b1]), radius)
}

#[test]
fn joint_repair_can_pass_when_each_partial_exceeds_the_same_radius() -> Result<()> {
	// W0=.5, target=1: either partial worsens this synthetic squared loss;
	// the joint endpoint W1=1 repairs it. No real-model quality is asserted.
	assert!(!scalar(1.0, 0.5, -2.0, 0.5, 0.5)?.within_budget);
	assert!(!scalar(1.0, 0.5, 1.0, -0.5, 0.5)?.within_budget);
	let joint = scalar(1.0, 0.5, -2.0, -0.5, 0.5)?;
	assert!(joint.within_budget && joint.cross_term_included);
	assert!(!joint.effective_delta_is_exactly_zero);
	assert_eq!(joint.squared_numerator_decimal, (BigInt::from(1) << 594_usize).to_str_radix(10));
	Ok(())
}

#[test]
fn missing_cross_term_can_wrongly_admit_or_wrongly_reject() -> Result<()> {
	// A=B=1 -> A'=B'=2: true delta=3, first-order-only delta=2.
	assert!(!scalar(1.0, 1.0, 2.0, 2.0, 2.5)?.within_budget);
	// A=1,B=.5 -> A'=-2,B'=-.5: true delta=.5, first-order delta=-2.5.
	assert!(scalar(1.0, 0.5, -2.0, -0.5, 0.5)?.within_budget);
	// The first-order term cancels, but the cross term is -1.
	assert!(!scalar(1.0, 1.0, 2.0, 0.0, 0.0)?.within_budget);
	Ok(())
}

#[test]
fn single_factor_edits_reduce_to_the_expected_exact_product() -> Result<()> {
	let a = scalar(1.0, 0.5, 2.0, 0.5, 0.5)?;
	let b = scalar(1.0, 0.5, 1.0, 1.0, 0.5)?;
	assert!(a.within_budget && b.within_budget);
	assert_eq!(a.squared_numerator_decimal, b.squared_numerator_decimal);
	assert!(!scalar(1.0, 0.5, 2.0, 0.5, 0.25)?.within_budget);
	Ok(())
}

#[test]
fn signed_permutation_gauge_has_zero_effective_delta_with_changed_factors() -> Result<()> {
	let a = raw(&[1.0, 2.0, 3.0, 4.0]);
	let b = raw(&[5.0, 6.0]);
	let transformed_a = raw(&[-3.0, -4.0, 1.0, 2.0]);
	let transformed_b = raw(&[-6.0, 5.0]);
	assert_ne!(a, transformed_a);
	assert_ne!(b, transformed_b);
	let report = evaluate([1, 2, 2], &a, &b, &transformed_a, &transformed_b, 0.0)?;
	assert!(report.within_budget && report.effective_delta_is_exactly_zero);
	assert!(!report.rounded_forward_equivalence_claimed);
	Ok(())
}

#[test]
fn subnormal_products_are_not_rounded_to_zero_or_to_a_float_radius_square() -> Result<()> {
	let tiny = f32::from_bits(1);
	let exact = f64::from_bits((1023_u64 - 298) << 52);
	let smaller = f64::from_bits((1023_u64 - 299) << 52);
	let report = scalar(0.0, 0.0, tiny, tiny, exact)?;
	assert!(report.within_budget && !report.effective_delta_is_exactly_zero);
	assert_eq!(report.squared_numerator_decimal, "1");
	assert!(!scalar(0.0, 0.0, tiny, tiny, smaller)?.within_budget);
	assert!(!scalar(0.0, 0.0, tiny, tiny, f64::from_bits(1))?.within_budget);
	Ok(())
}

#[test]
fn finite_extremes_and_signed_zero_remain_bounded_exact_integers() -> Result<()> {
	assert!(scalar(0.0, 0.0, f32::MAX, f32::MAX, f64::MAX)?.within_budget);
	let zero = scalar(0.0, -0.0, -0.0, 0.0, -0.0)?;
	assert!(zero.within_budget && zero.effective_delta_is_exactly_zero);
	Ok(())
}

#[test]
fn invalid_shapes_nonfinite_factors_and_invalid_radii_are_refused() {
	assert!(scalar(1.0, 1.0, f32::INFINITY, 1.0, 1.0).is_err());
	assert!(scalar(1.0, f32::NAN, 1.0, 1.0, 1.0).is_err());
	assert!(scalar(1.0, 1.0, 1.0, 1.0, -1.0).is_err());
	assert!(scalar(1.0, 1.0, 1.0, 1.0, f64::INFINITY).is_err());
	assert!(scalar(1.0, 1.0, 1.0, 1.0, f64::NAN).is_err());
	assert!(evaluate([1, 3, 1], &[], &[], &[], &[], 1.0).is_err());
	assert!(evaluate([0, 1, 1], &[], &[], &[], &[], 1.0).is_err());
	assert!(evaluate([1, 1, 1], &[0], &[0; 4], &[0; 4], &[0; 4], 1.0).is_err());
}
