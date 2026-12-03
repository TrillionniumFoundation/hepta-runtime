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

//! Directed RHS tests at adjacent words, signed underflow and domain boundaries.
use super::*;

#[test]
fn directed_rounding_chooses_the_ceiling_not_nearest_even_for_both_signs() {
	let one = exact::scaled(1.).unwrap().checked_shl(1074).unwrap();
	let tiny = Integer::from_u64(1);
	let above = one.checked_add(&tiny).unwrap();
	let below = one.checked_sub(&tiny).unwrap();
	assert_eq!(upward_rhs(&above).unwrap().0.to_bits(), 1f64.to_bits() + 1);
	assert_eq!(upward_rhs(&below).unwrap().0.to_bits(), 1f64.to_bits());
	assert_eq!(
		upward_rhs(&above.negated()).unwrap().0.to_bits(),
		(-1f64).to_bits()
	);
	assert_eq!(
		upward_rhs(&below.negated()).unwrap().0.to_bits(),
		(-f64::from_bits(1f64.to_bits() - 1)).to_bits()
	);
}

#[test]
fn subnormal_rhs_uses_positive_minimum_or_negative_zero_without_loss_of_sufficiency() {
	let tiny = Integer::from_u64(1);
	assert_eq!(upward_rhs(&tiny).unwrap().0.to_bits(), 1);
	assert_eq!(upward_rhs(&tiny.negated()).unwrap().0.to_bits(), 1u64 << 63);
	assert_eq!(upward_rhs(&Integer::zero()).unwrap().0.to_bits(), 0);
	let exact_minimum = Integer::from_u64(1).checked_shl(1074).unwrap();
	assert_eq!(upward_rhs(&exact_minimum).unwrap().0.to_bits(), 1);
	assert_eq!(
		upward_rhs(&exact_minimum.negated()).unwrap().0.to_bits(),
		(1u64 << 63) | 1
	);
}

#[test]
fn finite_rhs_cap_is_checked_before_any_planner_call() {
	let cap = exact::scaled(256.).unwrap().checked_shl(1074).unwrap();
	assert_eq!(upward_rhs(&cap).unwrap().0, 256.);
	assert_eq!(upward_rhs(&cap.negated()).unwrap().0, -256.);
	let beyond = cap.checked_add(&Integer::from_u64(1)).unwrap();
	assert!(upward_rhs(&beyond).is_err());
	assert!(upward_rhs(&beyond.negated()).is_err());
}
