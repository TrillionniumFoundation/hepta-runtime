// Copyright 2026 Muvon Un Limited
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Independent BigInt oracle. Encode both operands on the binary64
//! subnormal lattice, subtract first, and square the exact difference.

use super::ExactEnergy;
use num_bigint::BigInt;

fn integer(x: f64) -> BigInt {
	assert!(x.is_finite());
	let bits = x.to_bits();
	let e = ((bits >> 52) & 0x7ff) as usize;
	let f = bits & 0x000f_ffff_ffff_ffff;
	let n = if e == 0 {
		BigInt::from(f)
	} else {
		BigInt::from(f | (1_u64 << 52)) << (e - 1)
	};
	if x.is_sign_negative() {
		-n
	} else {
		n
	}
}

fn check(pairs: &[(f32, f32)], extra: &[f64]) {
	let mut exact = BigInt::from(0u8);
	let mut norm = 0.0_f64;
	let mut energy = ExactEnergy::default();
	let mut reversed = ExactEnergy::default();
	for &(a, b) in pairs {
		let diff = integer(f64::from(a)) - integer(f64::from(b));
		exact += &diff * &diff;
		norm = norm.hypot(f64::from(a) - f64::from(b));
		energy.add(a, b);
	}
	for &(a, b) in pairs.iter().rev() {
		reversed.add(b, a);
	}
	assert_eq!(energy.words, reversed.words);
	let from_limbs = energy
		.words
		.iter()
		.rev()
		.fold(BigInt::from(0u8), |n, &w| (n << 64usize) + w);
	assert_eq!(from_limbs << 1850usize, exact);
	let nearby = [
		0.,
		f64::from_bits(1),
		f64::MIN_POSITIVE,
		norm.next_down(),
		norm,
		norm.next_up(),
		f64::MAX,
	];
	for &r in nearby.iter().chain(extra) {
		let x = integer(r);
		let expected = r >= 0. && &x * &x >= exact;
		assert_eq!(energy.within(r), expected, "radius {r:e}, pairs {pairs:?}");
		assert_eq!(reversed.within(r), expected);
	}
}

#[test]
fn strict_radius_and_subnormal_residual() {
	let tiny = f32::from_bits(1);
	for residual in [tiny, 2_f32.powi(-24), f32::MIN_POSITIVE] {
		let mut energy = ExactEnergy::default();
		energy.add(0., 60.);
		assert!(energy.within(60.));
		energy.add(0., residual);
		assert!(!energy.within(60.));
		assert!(energy.within(60_f64.next_up()));
		check(&[(60., 0.), (residual, 0.)], &[60.]);
	}
	check(&[(3., 0.), (4., 0.)], &[5.]);
	check(&[(f32::MAX, -f32::MAX); 2379], &[]);
	check(&[(f32::MAX, f32::MAX.next_down()), (tiny, -tiny)], &[]);
	check(&[(0., -0.), (-0., 0.)], &[-0.]);
}

#[test]
fn every_exponent_and_both_mantissa_extremes() {
	for e in 0..=254 {
		let lo = f32::from_bits(e << 23);
		let hi = f32::from_bits((e << 23) | 0x7f_ffff);
		check(&[(lo, hi)], &[]);
		check(&[(hi, -lo), (hi, hi.next_down())], &[]);
	}
	let mut energy = ExactEnergy::default();
	energy.add(0., 1.);
	energy.add(0., f32::from_bits(1));
	for e in 0..=2046 {
		for m in [0, 1, (1_u64 << 52) - 1] {
			let r = f64::from_bits((e << 52) | m);
			assert_eq!(energy.within(r), r > 1.);
		}
	}
}

#[test]
fn differential_mixed_vectors() {
	let mut state = 0x8a14_0de1_92ad_54cb_u64;
	let mut draw = || {
		state ^= state << 13;
		state ^= state >> 7;
		state ^= state << 17;
		let v = f32::from_bits(state as u32);
		if v.is_finite() {
			v
		} else {
			f32::from_bits(1)
		}
	};
	for i in 0..1024 {
		let pairs = (0..(i % 64 + 1))
			.map(|_| (draw(), draw()))
			.collect::<Vec<_>>();
		let radius = f64::from(draw()).abs();
		check(&pairs, &[radius]);
	}
}

#[test]
fn invalid_values_cannot_be_repaired_by_later_updates() {
	for invalid in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
		for (a, b) in [(invalid, 0.), (0., invalid), (invalid, invalid)] {
			let mut energy = ExactEnergy::default();
			energy.add(a, b);
			energy.add(1., 1.);
			assert!(!energy.within(f64::MAX));
		}
	}
	let zero = ExactEnergy::default();
	for r in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.] {
		assert!(!zero.within(r));
	}
}
