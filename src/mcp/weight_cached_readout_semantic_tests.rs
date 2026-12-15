// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::time::Duration;

#[test]
fn rne_ties_gradual_underflow_signed_zero_and_overflow() {
	assert_eq!(software_add(0x3f80_0000, 0x3380_0000).unwrap(), 0x3f80_0000);
	assert_eq!(software_add(0x3f80_0001, 0x3380_0000).unwrap(), 0x3f80_0002);
	assert_eq!(software_mul(1, 0x3f00_0000).unwrap(), 0);
	assert_eq!(software_mul(1, 0x3fc0_0000).unwrap(), 2);
	assert_eq!(software_mul(SIGN | 1, 0x3f00_0000).unwrap(), SIGN);
	assert_eq!(software_mul(0x0080_0000, 0x3f00_0000).unwrap(), 0x0040_0000);
	assert_eq!(software_add(0x007f_ffff, 1).unwrap(), 0x0080_0000);
	assert_eq!(software_add(SIGN, SIGN).unwrap(), SIGN);
	assert_eq!(software_add(SIGN, 0).unwrap(), 0);
	assert_eq!(software_mul(SIGN, 0xbf80_0000).unwrap(), 0);
	assert!(software_add(0x7f7f_ffff, 0x7f7f_ffff).is_err());
	assert!(software_mul(0x7f7f_ffff, 0x4000_0000).is_err());
	assert!(software_add(0x7f80_0000, 0).is_err());
	assert!(software_mul(0x7fc0_0001, 0).is_err());
}

#[test]
fn merged_and_nested_are_different_operators() {
	// w=(1,1), A=(2^-24,-2^-24), B=1, h=(1,-1).
	let inner = software_add(
		software_mul(0x3380_0000, 0x3f80_0000).unwrap(),
		software_mul(0xb380_0000, 0xbf80_0000).unwrap(),
	)
	.unwrap();
	let nested = software_add(0, software_mul(0x3f80_0000, inner).unwrap()).unwrap();
	let left = software_add(0x3f80_0000, 0x3380_0000).unwrap();
	let right = software_add(0x3f80_0000, 0xb380_0000).unwrap();
	let merged = software_add(left, software_mul(right, 0xbf80_0000).unwrap()).unwrap();
	assert_eq!(nested, 0x3400_0000);
	assert_eq!(merged, 0x3380_0000);
	assert_ne!(nested, merged);
}

struct Fixture {
	h: Vec<u32>,
	y: Vec<u8>,
	w: Vec<u32>,
	a: Vec<u32>,
	candidate: Vec<u32>,
	reference: Vec<u32>,
	first: Vec<u32>,
	act: Vec<u32>,
}

impl Fixture {
	fn new(edit: f32) -> Self {
		let mut h = vec![0; HEADS * WIDTH];
		for row in 0..ROWS {
			h[row * OPTIONS * WIDTH] = 1_f32.to_bits();
		}
		let mut w = vec![0; WIDTH];
		w[0] = 0.25_f32.to_bits();
		let mut candidate = vec![0; WIDTH];
		candidate[0] = edit.to_bits();
		let mut first = vec![0; FIRST_LAYER_WORDS];
		first[0] = 10_f32.to_bits();
		let mut act = vec![0; ACT_WORDS];
		act[0] = 1_f32.to_bits();
		Self {
			h,
			y: vec![0; ROWS],
			reference: w.clone(),
			w,
			a: vec![0; WIDTH],
			candidate,
			first,
			act,
		}
	}
	fn packet(&self) -> Packet<'_> {
		Packet {
			hidden: &self.h,
			targets: &self.y,
			base_weight: &self.w,
			base_bias: 0,
			parent_a: &self.a,
			candidate_a: &self.candidate,
			fixed_b: 1_f32.to_bits(),
			parent_merged_head: &self.reference,
			frozen_merged_first_layer: &self.first,
			frozen_merged_act: &self.act,
		}
	}
}

#[test]
fn beneficial_harmful_and_over_budget_candidates_have_distinct_results() {
	for (edit, gain, budget, passes) in [
		(2_f32.powi(-12), true, true, true),
		(-2_f32.powi(-12), false, true, false),
		(0.125, true, false, false),
	] {
		let fixture = Fixture::new(edit);
		let result = evaluate(&fixture.packet(), Instant::now() + Duration::from_secs(30)).unwrap();
		assert_eq!(result.exact_real_strict_gain, gain);
		assert_eq!(result.software_f32_strict_gain, gain);
		assert_eq!(
			result.exact_software_merged_per_layer_within_one_over_200,
			budget
		);
		assert_eq!(result.conditional_cached_profile_passed, passes);
		assert_eq!(result.software_f32_before_correct, ROWS);
		assert_eq!(result.software_f32_after_correct, ROWS);
		assert!(!result.end_to_end_value_proven && !result.actual_torch_hip_operator_reproduced);
	}
}

#[test]
fn malformed_scope_and_expired_deadline_are_refused() {
	let mut fixture = Fixture::new(2_f32.powi(-12));
	assert!(evaluate(&fixture.packet(), Instant::now()).is_err());
	fixture.act.pop();
	assert!(evaluate(&fixture.packet(), Instant::now() + Duration::from_secs(30)).is_err());
	fixture.act.push(0);
	fixture.y[0] = 7;
	assert!(evaluate(&fixture.packet(), Instant::now() + Duration::from_secs(30)).is_err());
	fixture.y[0] = 0;
	fixture.candidate.clone_from(&fixture.a);
	assert!(evaluate(&fixture.packet(), Instant::now() + Duration::from_secs(30)).is_err());
}

#[test]
fn global_budget_is_independent_of_the_per_layer_budget() {
	let mut fixture = Fixture::new(2_f32.powi(-10));
	fixture.first[0] = 0.125_f32.to_bits();
	fixture.act[0] = 0.125_f32.to_bits();
	let report = evaluate(&fixture.packet(), Instant::now() + Duration::from_secs(30)).unwrap();
	assert!(report.exact_software_merged_per_layer_within_one_over_200);
	assert!(!report.exact_software_merged_global_within_one_over_400);
	assert!(report.exact_real_strict_gain && report.software_f32_strict_gain);
	assert!(!report.conditional_cached_profile_passed);
}

#[test]
fn mismatched_parent_and_signed_zero_only_edit_cannot_pass() {
	let mut fixture = Fixture::new(2_f32.powi(-12));
	fixture.reference[0] += 1;
	let report = evaluate(&fixture.packet(), Instant::now() + Duration::from_secs(30)).unwrap();
	assert!(!report.software_merged_parent_matches_supplied_words);
	assert!(!report.conditional_cached_profile_passed);
	let zero = Fixture::new(-0.0);
	let report = evaluate(&zero.packet(), Instant::now() + Duration::from_secs(30)).unwrap();
	assert_eq!(report.changed_a_words, 1);
	assert!(!report.exact_real_strict_gain && !report.software_f32_strict_gain);
	assert!(!report.conditional_cached_profile_passed);
}

#[path = "weight_cached_readout_oracle_cases.rs"]
mod independent_oracle;

#[test]
fn independent_fraction_nearest_neighbor_all_54_words() {
	let mut finite = 0;
	let mut refused = 0;
	for &(name, op, a, b, expected) in independent_oracle::F32_ORACLE_CASES {
		let actual = match op {
			"add" => software_add(a, b),
			"mul" => software_mul(a, b),
			_ => panic!("unknown oracle operation"),
		};
		match expected {
			Some(word) => {
				assert_eq!(actual.unwrap(), word, "{name}");
				finite += 1;
			}
			None => {
				assert!(actual.is_err(), "{name}");
				refused += 1;
			}
		}
	}
	assert_eq!((finite, refused), (43, 11));
}
