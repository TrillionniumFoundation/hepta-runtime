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

use hepta_exact_core::integer::{Integer, BITS};
use hepta_exact_core::Error;

#[test]
fn signed_zero_and_cross_limb_carry_borrow() {
	let zero = Integer::zero();
	assert_eq!(zero.negated(), zero);
	let full = Integer::from_u64(u64::MAX);
	let power = full.checked_add(&Integer::from_u64(1)).unwrap();
	assert_eq!(power.normalized_hex().unwrap(), ("1".into(), 64));
	assert_eq!(power.checked_sub(&Integer::from_u64(1)).unwrap(), full);
	assert_eq!(full.checked_add(&full.negated()).unwrap(), zero);
	assert_eq!(
		Integer::from_u64(2)
			.checked_sub(&Integer::from_u64(5))
			.unwrap()
			.normalized_hex()
			.unwrap(),
		("-3".into(), 0)
	);
}

#[test]
fn checked_final_carry_and_shift_loss() {
	let highest = Integer::from_u64(1).checked_shl(BITS - 1).unwrap();
	assert_eq!(highest.checked_add(&highest), Err(Error::Overflow));
	assert_eq!(highest.checked_mul_u64(2), Err(Error::Overflow));
	assert_eq!(highest.checked_shl(1), Err(Error::Overflow));
	assert_eq!(Integer::from_u64(1).checked_shl(BITS), Err(Error::Overflow));
	assert_eq!(
		Integer::zero().checked_shl(usize::MAX).unwrap(),
		Integer::zero()
	);
	assert_eq!(highest.checked_mul_u64(0).unwrap(), Integer::zero());
}

#[test]
fn scalar_multiply_full_u64_and_partial_shift() {
	let square = Integer::from_u64(u64::MAX)
		.checked_mul_u64(u64::MAX)
		.unwrap();
	assert_eq!(
		square.normalized_hex().unwrap(),
		("fffffffffffffffe0000000000000001".into(), 0)
	);
	let value = Integer::from_u64(3).checked_shl(63).unwrap();
	assert_eq!(value.normalized_hex().unwrap(), ("3".into(), 63));
	assert_eq!(value.negated().normalized_hex().unwrap(), ("-3".into(), 63));
	assert!(value.negated() < Integer::from_u64(1).negated());
}
