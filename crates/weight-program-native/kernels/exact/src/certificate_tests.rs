// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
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

//! Independent edge cases for certificate signs, closed boundaries and capacity.
use crate::certificate::{verify, Certificate, Row, Verdict};
use crate::dual_wire as wire;
use crate::integer::{Integer, BITS};
fn one(a: f64, b: f64, r: f64, lambda: f64) -> Certificate {
	Certificate {
		dimensions: 1,
		radius: r,
		rows: vec![Row {
			multiplier: lambda,
			bound: b,
			coefficients: vec![a],
		}],
	}
}
#[test]
fn strict_closed_ball_comparison() {
	assert_eq!(
		verify(&one(1.0, 2.0, 1.0, 1.0)).unwrap().verdict,
		Verdict::NoGoNormBall
	);
	assert_eq!(
		verify(&one(1.0, 1.0, 1.0, 1.0)).unwrap().verdict,
		Verdict::Unresolved
	);
	assert_eq!(
		verify(&one(1.0, 0.5, 1.0, 1.0)).unwrap().verdict,
		Verdict::Unresolved
	);
}
#[test]
fn positive_rhs_is_required_before_squaring() {
	assert_eq!(
		verify(&one(0.0, -1.0, 1.0, 1.0)).unwrap().verdict,
		Verdict::Unresolved
	);
	assert_eq!(
		verify(&one(0.0, 1.0, 1.0, 1.0)).unwrap().verdict,
		Verdict::InfeasibleLinearSystem
	);
	assert_eq!(
		verify(&one(0.0, 0.0, 1.0, 1.0)).unwrap().verdict,
		Verdict::Unresolved
	);
}
#[test]
fn minimum_subnormal_products_are_not_zeroed() {
	let tiny = f64::from_bits(1);
	let report = verify(&one(0.0, tiny, 1.0, tiny)).unwrap();
	assert_eq!(report.verdict, Verdict::InfeasibleLinearSystem);
	assert_eq!(report.weighted_rhs.coefficient, "1");
	assert_eq!(report.weighted_rhs.exponent, -2148);
	assert_eq!(report.left_squared.coefficient, "1");
	assert_eq!(report.left_squared.exponent, -4296);
}
#[test]
fn cancellation_and_zero_radius() {
	let c = Certificate {
		dimensions: 1,
		radius: 32.0,
		rows: vec![
			Row {
				multiplier: 0.5,
				bound: 1.0,
				coefficients: vec![1.0],
			},
			Row {
				multiplier: 0.5,
				bound: 1.0,
				coefficients: vec![-1.0],
			},
		],
	};
	assert_eq!(verify(&c).unwrap().verdict, Verdict::InfeasibleLinearSystem);
	assert_eq!(
		verify(&one(1.0, 1.0, 0.0, 1.0)).unwrap().verdict,
		Verdict::NoGoNormBall
	);
}
#[test]
fn bounded_domain_rejects_nonfinite_and_outside_inputs() {
	for c in [
		one(4.000000000000001, 1.0, 1.0, 1.0),
		one(0.0, 257.0, 1.0, 1.0),
		one(0.0, 1.0, 33.0, 1.0),
		one(0.0, 1.0, 1.0, -0.1),
		one(0.0, 1.0, 1.0, 1.0000000000000002),
		one(f64::NAN, 1.0, 1.0, 1.0),
		one(0.0, f64::INFINITY, 1.0, 1.0),
	] {
		assert!(verify(&c).is_err());
	}
}
#[test]
fn full_product_carry_sign_and_overflow() {
	let a = Integer::from_u64(u64::MAX);
	let b = a.checked_mul(&a).unwrap();
	assert_eq!(
		b.normalized_hex().unwrap().0,
		"fffffffffffffffe0000000000000001"
	);
	assert_eq!(a.negated().checked_mul(&a).unwrap(), b.negated());
	let high = Integer::from_u64(1).checked_shl(BITS - 1).unwrap();
	assert!(high.checked_mul(&Integer::from_u64(2)).is_err());
	assert_eq!(high.checked_mul(&Integer::zero()).unwrap(), Integer::zero());
}
#[test]
fn wire_has_no_implicit_dimension_or_trailing_field() {
	let mut packet = b"HNDUAL01".to_vec();
	packet.extend(1u32.to_le_bytes());
	packet.extend(1u32.to_le_bytes());
	for f in [1.0f64, 1.0, 2.0, 1.0] {
		packet.extend(f.to_bits().to_le_bytes());
	}
	assert_eq!(
		verify(&wire::parse(&packet).unwrap()).unwrap().verdict,
		Verdict::NoGoNormBall
	);
	packet.push(0);
	assert!(wire::parse(&packet).is_err());
	packet.pop();
	packet.pop();
	assert!(wire::parse(&packet).is_err());
}
