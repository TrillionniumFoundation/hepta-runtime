// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::time::Duration;

#[test]
fn exact_rational_and_directed_roots() {
	assert_eq!(
		Q::new(BigInt::from(-2), BigUint::from(4_u8)),
		Q::dyadic(BigInt::from(-1), 1)
	);
	let a = Q::new(BigInt::from(2), BigUint::from(3_u8));
	let b = Q::new(BigInt::from(-5), BigUint::from(7_u8));
	assert_eq!(&a + &b, Q::new(BigInt::from(-1), BigUint::from(21_u8)));
	assert_eq!(&a / &b, Q::new(BigInt::from(-14), BigUint::from(15_u8)));
	for n in [0_u64, 1, 2, 3, 4, 25, 768, 65535] {
		let q = Q::integer(n);
		let r = sqrt_up(&q);
		assert!(r.square().cmp(&q) != Ordering::Less);
	}
	assert_eq!(sqrt_up(&Q::integer(25)), Q::integer(5));
	assert_eq!(
		sqrt_up(&Q::dyadic(BigInt::from(1), 200)),
		Q::dyadic(BigInt::from(1), 48)
	);
	assert_eq!(
		pair_status(&Q::integer(0), true),
		"INCONCLUSIVE_BOUND_NOT_POSITIVE"
	);
	assert_eq!(
		pair_status(&Q::integer(1), false),
		"INCONCLUSIVE_OVERFLOW_PREMISE"
	);
}

struct Fixture {
	h: Vec<u32>,
	targets: Vec<u8>,
	base: Vec<u32>,
	a: Vec<u32>,
	v: Vec<u32>,
}
impl Fixture {
	fn new() -> Self {
		let mut base = vec![0; WIDTH];
		base[0] = 1_f32.to_bits();
		let mut h = vec![0; ROWS * OPTIONS * WIDTH];
		for row in 0..ROWS {
			h[(row * OPTIONS + 1) * WIDTH] = 1_f32.to_bits();
		}
		Self {
			h,
			targets: vec![0; ROWS],
			a: vec![0; WIDTH],
			v: base.clone(),
			base,
		}
	}
	fn input(&self) -> Input<'_> {
		Input {
			hidden: &self.h,
			targets: &self.targets,
			base_weight: &self.base,
			base_bias: 0,
			parent_a: &self.a,
			fixed_b: 1_f32.to_bits(),
			parent_merged_head: &self.v,
		}
	}
}

#[test]
fn strict_exclusion_and_zero_difference_do_not_conflate() {
	let mut f = Fixture::new();
	let out = screen(&f.input(), Instant::now() + Duration::from_secs(20)).unwrap();
	assert_eq!(out.target_excluded_rows, (0..ROWS).collect::<Vec<_>>());
	assert_eq!(out.strict_exclusion_pairs, ROWS);
	assert_eq!(out.optimistic_training32_argmax_correct_upper, 0);
	assert_eq!(out.comparisons.len(), 192);
	assert_eq!(out.class_evidence.len(), 224);
	assert!(!out.every_original_winner_is_unchanged && !out.actual_torch_hip_backend_qualified);
	f.h.fill(0);
	let out = screen(&f.input(), Instant::now() + Duration::from_secs(20)).unwrap();
	assert_eq!(out.strict_exclusion_pairs, 0);
	assert_eq!(out.inconclusive_nonpositive_pairs, 192);
	assert_eq!(out.optimistic_training32_argmax_correct_upper, 32);
}

#[test]
fn unsupported_domain_center_and_deadline_refuse() {
	let mut f = Fixture::new();
	f.h[0] = 1;
	assert!(screen(&f.input(), Instant::now() + Duration::from_secs(5)).is_err());
	f.h[0] = 0;
	f.v[0] = 2_f32.to_bits();
	assert!(screen(&f.input(), Instant::now() + Duration::from_secs(5)).is_err());
	f.v[0] = 1_f32.to_bits();
	let mut input = f.input();
	input.fixed_b = 0;
	assert!(screen(&input, Instant::now() + Duration::from_secs(5)).is_err());
	assert!(screen(&f.input(), Instant::now()).is_err());
}

#[test]
fn large_feature_uniform_overflow_stays_inconclusive() {
	let mut f = Fixture::new();
	for row in 0..ROWS {
		f.h[(row * OPTIONS + 1) * WIDTH] = (120_u32 + 127) << 23;
	}
	let out = screen(&f.input(), Instant::now() + Duration::from_secs(20)).unwrap();
	assert_eq!(out.inconclusive_overflow_pairs, 192);
	assert_eq!(out.strict_exclusion_pairs, 0);
	assert_eq!(out.optimistic_training32_argmax_correct_upper, 32);
}
