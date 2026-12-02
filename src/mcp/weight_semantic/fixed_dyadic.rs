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
//! Bounded exact dyadic arithmetic on stored finite binary64 coefficients.

use super::{Work, MAX_BITS};
use anyhow::{ensure, Context, Result};
use num_bigint::{BigInt, Sign};
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use std::cmp::Ordering;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dyadic {
	coefficient: BigInt,
	exponent2: i32,
}

impl Serialize for Dyadic {
	fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
		let mut value = serializer.serialize_struct("Dyadic", 2)?;
		value.serialize_field("coefficient_hex", &self.coefficient.to_str_radix(16))?;
		value.serialize_field("exponent2", &self.exponent2)?;
		value.end()
	}
}

impl Dyadic {
	pub fn coefficient_hex(&self) -> String {
		self.coefficient.to_str_radix(16)
	}
	pub fn exponent2(&self) -> i32 {
		self.exponent2
	}
	pub(super) fn zero() -> Self {
		Self {
			coefficient: BigInt::from(0),
			exponent2: 0,
		}
	}
	pub(super) fn normalized(
		mut coefficient: BigInt,
		mut exponent2: i32,
		work: &mut Work,
	) -> Result<Self> {
		work.check()?;
		let bits = coefficient.bits();
		ensure!(bits <= MAX_BITS, "exact dyadic coefficient bit cap");
		work.maximum_integer_bits = work.maximum_integer_bits.max(bits);
		if coefficient.sign() == Sign::NoSign {
			return Ok(Self::zero());
		}
		let shift = coefficient
			.trailing_zeros()
			.context("nonzero dyadic coefficient")?;
		coefficient >>= shift as usize;
		exponent2 = exponent2
			.checked_add(shift as i32)
			.context("dyadic exponent overflow")?;
		ensure!(
			exponent2.unsigned_abs() <= 16384,
			"exact dyadic exponent cap"
		);
		Ok(Self {
			coefficient,
			exponent2,
		})
	}
	pub(super) fn from_f64(value: f64, work: &mut Work) -> Result<Self> {
		work.operation("conversions")?;
		let bits = value.to_bits();
		let exponent = (bits >> 52) & 0x7ff;
		ensure!(exponent != 0x7ff, "nonfinite exact coefficient");
		let fraction = bits & ((1_u64 << 52) - 1);
		let mantissa = if exponent == 0 {
			fraction
		} else {
			fraction | (1_u64 << 52)
		};
		let mut coefficient = BigInt::from(mantissa);
		if bits >> 63 != 0 {
			coefficient = -coefficient;
		}
		let exponent2 = if exponent == 0 {
			-1074
		} else {
			exponent as i32 - 1075
		};
		Self::normalized(coefficient, exponent2, work)
	}
	fn scaled(&self, exponent2: i32) -> Result<BigInt> {
		let shift = self
			.exponent2
			.checked_sub(exponent2)
			.context("dyadic scale overflow")?;
		ensure!(shift >= 0, "negative dyadic alignment");
		ensure!(
			self.coefficient.bits() + shift as u64 <= MAX_BITS,
			"exact dyadic alignment bit cap"
		);
		Ok(&self.coefficient << shift as usize)
	}
	pub(super) fn add(&self, other: &Self, work: &mut Work) -> Result<Self> {
		work.operation("additions")?;
		if self.coefficient.sign() == Sign::NoSign {
			return Ok(other.clone());
		}
		if other.coefficient.sign() == Sign::NoSign {
			return Ok(self.clone());
		}
		let exponent = self.exponent2.min(other.exponent2);
		Self::normalized(
			self.scaled(exponent)? + other.scaled(exponent)?,
			exponent,
			work,
		)
	}
	pub(super) fn sub(&self, other: &Self, work: &mut Work) -> Result<Self> {
		work.operation("subtractions")?;
		if other.coefficient.sign() == Sign::NoSign {
			return Ok(self.clone());
		}
		if self.coefficient.sign() == Sign::NoSign {
			return Self::normalized(-&other.coefficient, other.exponent2, work);
		}
		let exponent = self.exponent2.min(other.exponent2);
		Self::normalized(
			self.scaled(exponent)? - other.scaled(exponent)?,
			exponent,
			work,
		)
	}
	pub(super) fn mul(&self, other: &Self, work: &mut Work) -> Result<Self> {
		work.operation("multiplications")?;
		if self.coefficient.sign() == Sign::NoSign || other.coefficient.sign() == Sign::NoSign {
			return Ok(Self::zero());
		}
		ensure!(
			self.coefficient.bits() + other.coefficient.bits() <= MAX_BITS,
			"exact dyadic product bit cap"
		);
		let exponent = self
			.exponent2
			.checked_add(other.exponent2)
			.context("dyadic exponent overflow")?;
		Self::normalized(&self.coefficient * &other.coefficient, exponent, work)
	}
	pub(super) fn cmp(&self, other: &Self, work: &mut Work) -> Result<Ordering> {
		work.operation("comparisons")?;
		if self.coefficient.sign() != other.coefficient.sign() {
			return Ok(self.coefficient.cmp(&other.coefficient));
		}
		if self.coefficient.sign() == Sign::NoSign {
			return Ok(Ordering::Equal);
		}
		let exponent = self.exponent2.min(other.exponent2);
		Ok(self.scaled(exponent)?.cmp(&other.scaled(exponent)?))
	}
}
