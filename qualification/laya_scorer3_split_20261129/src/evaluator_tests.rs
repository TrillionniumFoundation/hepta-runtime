// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Synthetic operator controls; these do not load private activations or weights.

use super::*;

#[test]
fn exact_f16_finite_widening() {
	for (input, output) in [
		(0x0000, 0x00000000),
		(0x8000, 0x80000000),
		(0x0001, 0x33800000),
		(0x8001, 0xb3800000),
		(0x03ff, 0x387fc000),
		(0x0400, 0x38800000),
		(0x3c00, 0x3f800000),
		(0xbc00, 0xbf800000),
		(0x7bff, 0x477fe000),
	] {
		assert_eq!(widen_f16(input).unwrap().to_bits(), output);
	}
}

#[test]
fn f16_nonfinite_sources_are_rejected() {
	for input in [0x7c00, 0xfc00, 0x7c01, 0x7fff, 0xffff] {
		assert!(widen_f16(input).is_err());
	}
}

#[test]
fn split_cancellation_is_not_merged_weight_arithmetic() {
	let mut base = [0.0; WIDTH];
	base[0] = 16_777_216.0;
	base[1] = 16_777_216.0;
	let mut a = [0.0; WIDTH];
	a[0] = 1.0;
	let head = Head::new(base, 0.0, a, 1.0).unwrap();
	let mut x = vec![0.0; OPTIONS * WIDTH];
	for values in x.chunks_exact_mut(WIDTH) {
		values[0] = 1.0;
		values[1] = -1.0;
	}
	let mut counts = Counts::default();
	let result = row(&head, &x, &[true; OPTIONS], &mut counts).unwrap();
	assert_eq!(result.base, [0.0; OPTIONS]);
	assert_eq!(result.inner, [1.0; OPTIONS]);
	assert_eq!(result.logits, [1.0; OPTIONS]);
	let merged = (base[0] + a[0]) - base[1];
	assert_eq!(merged, 0.0);
	assert_eq!(counts.scalar_products, OPTIONS * (2 * WIDTH + 1));
	assert_eq!(counts.linear_completed, 3);
}

#[test]
fn bias_b_scale_and_option_order_are_separate() {
	let mut base = [0.0; WIDTH];
	base[0] = 2.0;
	let mut a = [0.0; WIDTH];
	a[1] = 3.0;
	let head = Head::new(base, 5.0, a, 0.5).unwrap();
	let mut x = vec![0.0; OPTIONS * WIDTH];
	for (option, values) in x.chunks_exact_mut(WIDTH).enumerate() {
		values[0] = option as f32;
		values[1] = 2.0;
	}
	let mut counts = Counts::default();
	let result = row(&head, &x, &[true; OPTIONS], &mut counts).unwrap();
	for option in 0..OPTIONS {
		assert_eq!(result.base[option], 2.0 * option as f32 + 5.0);
		assert_eq!(result.inner[option], 6.0);
		assert_eq!(result.adapter[option], 3.0);
		assert_eq!(result.logits[option], 2.0 * option as f32 + 8.0);
	}
}

#[test]
fn masks_preserve_exact_negative_ten_thousand_including_all_masked() {
	let head = Head::new([0.0; WIDTH], 1.0, [0.0; WIDTH], 1.0).unwrap();
	let mut counts = Counts::default();
	let result = row(
		&head,
		&[0.0; OPTIONS * WIDTH],
		&[false; OPTIONS],
		&mut counts,
	)
	.unwrap();
	assert!(result
		.logits
		.iter()
		.all(|v| v.to_bits() == (-10000.0_f32).to_bits()));
	assert_eq!(result.unmasked, [1.0; OPTIONS]);
}

#[test]
fn overflow_is_rejected_before_masking_and_charge_is_not_refunded() {
	let head = Head::new([f32::MAX; WIDTH], 0.0, [0.0; WIDTH], 1.0).unwrap();
	let mut counts = Counts::default();
	assert!(row(
		&head,
		&[2.0; OPTIONS * WIDTH],
		&[false; OPTIONS],
		&mut counts
	)
	.is_err());
	assert_eq!(counts.row_attempts, 1);
	assert_eq!(counts.row_completed, 0);
	assert_eq!(counts.linear_attempts, 1);
	assert_eq!(counts.linear_completed, 0);
	assert_eq!(counts.scalar_products, 1);
}

#[test]
fn malformed_or_nonfinite_row_never_enters_arithmetic() {
	let head = Head::new([0.0; WIDTH], 0.0, [0.0; WIDTH], 0.0).unwrap();
	let mut counts = Counts::default();
	assert!(row(&head, &[0.0], &[true; OPTIONS], &mut counts).is_err());
	assert!(row(
		&head,
		&[f32::NAN; OPTIONS * WIDTH],
		&[true; OPTIONS],
		&mut counts
	)
	.is_err());
	assert_eq!(counts.row_attempts, 0);
	assert_eq!(counts.scalar_products, 0);
	assert!(Head::new([0.0; WIDTH], f32::INFINITY, [0.0; WIDTH], 0.0).is_err());
}

#[test]
fn exhausted_cohort_row_bound_rejects_new_work() {
	let head = Head::new([0.0; WIDTH], 0.0, [0.0; WIDTH], 0.0).unwrap();
	let mut counts = Counts {
		row_attempts: 2 * ROWS,
		..Counts::default()
	};
	assert!(row(
		&head,
		&[0.0; OPTIONS * WIDTH],
		&[true; OPTIONS],
		&mut counts
	)
	.is_err());
	assert_eq!(counts.scalar_products, 0);
}
