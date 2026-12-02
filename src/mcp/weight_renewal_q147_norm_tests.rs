// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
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
//! Exact half-radius controls include zero signs, subnormal and maximum finite words.
use super::*;

fn one(before: f64, after: f64) -> Result<Budget> {
	check(std::iter::once((before, after)).chain(std::iter::repeat_n((0.0, -0.0), 146)))
}

#[test]
fn exact_q147_boundary_and_one_word_outside() {
	let exact = one(2.0, 3.0).unwrap();
	assert!(exact.within_budget);
	assert_eq!(
		exact.scaled_update_units_hex,
		exact.squared_parent_units_hex
	);
	assert!(
		!one(2.0, f64::from_bits(3.0_f64.to_bits() + 1))
			.unwrap()
			.within_budget
	);
	assert!(
		one(f64::from_bits(4), f64::from_bits(6))
			.unwrap()
			.within_budget
	);
	assert!(
		!one(f64::from_bits(4), f64::from_bits(7))
			.unwrap()
			.within_budget
	);
	let half = f64::MAX / 2.0;
	assert!(one(f64::MAX, half).unwrap().within_budget);
	assert!(
		!one(f64::MAX, f64::from_bits(half.to_bits() - 1))
			.unwrap()
			.within_budget
	);
}

#[test]
fn exact_q147_extremes_do_not_round_or_overflow() {
	let zero = check(std::iter::repeat_n((-0.0, 0.0), 147)).unwrap();
	assert!(zero.within_budget);
	assert_eq!(zero.squared_update_units_hex, "0");
	assert!(!one(0.0, f64::from_bits(1)).unwrap().within_budget);
	let extreme = check(std::iter::repeat_n((f64::MAX, -f64::MAX), 147)).unwrap();
	assert!(!extreme.within_budget);
	assert!(extreme.scaled_update_units_hex.len() <= 1052);
	assert!(
		check(std::iter::repeat_n((f64::MAX, f64::MAX), 147))
			.unwrap()
			.within_budget
	);
}

#[test]
fn exact_q147_rejects_nonfinite_or_wrong_extent() {
	for bad in [
		f64::INFINITY,
		f64::NEG_INFINITY,
		f64::NAN,
		f64::from_bits(0x7ff0_0000_0000_0001),
	] {
		assert!(one(bad, 0.0).is_err());
		assert!(one(0.0, bad).is_err());
	}
	assert!(check(std::iter::repeat_n((0.0, 0.0), 146)).is_err());
	assert!(check(std::iter::repeat_n((0.0, 0.0), 148)).is_err());
}
