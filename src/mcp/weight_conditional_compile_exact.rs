// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Canonical rational arithmetic with Python-compatible operation accounting.

use anyhow::{ensure, Result};
use num_bigint::{BigInt, Sign};
use std::fmt;
use std::time::Instant;

use super::{MAX_INTERMEDIATE_BITS, MAX_OPERATIONS, MAX_TIME};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Rational {
	pub(super) numerator: BigInt,
	pub(super) denominator: BigInt,
}

impl Rational {
	pub(super) fn zero() -> Self {
		Self {
			numerator: BigInt::from(0),
			denominator: BigInt::from(1),
		}
	}

	pub(super) fn one() -> Self {
		Self {
			numerator: BigInt::from(1),
			denominator: BigInt::from(1),
		}
	}

	pub(super) fn new(
		mut numerator: BigInt,
		mut denominator: BigInt,
		budget: &Budget,
	) -> Result<Self> {
		budget.check_deadline()?;
		ensure!(denominator != BigInt::from(0), "ZERO_DIVISOR");
		if denominator.sign() == Sign::Minus {
			numerator = -numerator;
			denominator = -denominator;
		}
		let mut a = if numerator.sign() == Sign::Minus {
			-numerator.clone()
		} else {
			numerator.clone()
		};
		let mut b = denominator.clone();
		while b != BigInt::from(0) {
			budget.check_deadline()?;
			let remainder = &a % &b;
			a = b;
			b = remainder;
		}
		budget.check_deadline()?;
		Ok(Self {
			numerator: numerator / &a,
			denominator: denominator / a,
		})
	}

	pub(super) fn is_zero(&self) -> bool {
		self.numerator == BigInt::from(0)
	}
}

impl fmt::Display for Rational {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		if self.denominator == BigInt::from(1) {
			write!(formatter, "{}", self.numerator)
		} else {
			write!(formatter, "{}/{}", self.numerator, self.denominator)
		}
	}
}

pub(super) struct Budget {
	pub(super) operations: u64,
	deadline: Instant,
}

impl Budget {
	pub(super) fn new(deadline: Instant) -> Self {
		Self {
			operations: 0,
			deadline: deadline.min(Instant::now() + MAX_TIME),
		}
	}

	pub(super) fn check_deadline(&self) -> Result<()> {
		ensure!(
			Instant::now() < self.deadline,
			"UNAVAILABLE_NATIVE_DEADLINE"
		);
		Ok(())
	}

	fn cap(&mut self, value: Rational) -> Result<Rational> {
		self.check_deadline()?;
		self.operations += 1;
		ensure!(
			self.operations <= MAX_OPERATIONS,
			"UNAVAILABLE_ARITHMETIC_BUDGET"
		);
		ensure!(
			value.numerator.bits() <= MAX_INTERMEDIATE_BITS
				&& value.denominator.bits() <= MAX_INTERMEDIATE_BITS,
			"UNAVAILABLE_INTERMEDIATE_PRECISION_PROFILE"
		);
		Ok(value)
	}

	pub(super) fn add(&mut self, a: &Rational, b: &Rational) -> Result<Rational> {
		self.check_deadline()?;
		let value = Rational::new(
			&a.numerator * &b.denominator + &b.numerator * &a.denominator,
			&a.denominator * &b.denominator,
			self,
		)?;
		self.cap(value)
	}

	pub(super) fn sub(&mut self, a: &Rational, b: &Rational) -> Result<Rational> {
		self.check_deadline()?;
		let value = Rational::new(
			&a.numerator * &b.denominator - &b.numerator * &a.denominator,
			&a.denominator * &b.denominator,
			self,
		)?;
		self.cap(value)
	}

	pub(super) fn mul(&mut self, a: &Rational, b: &Rational) -> Result<Rational> {
		self.check_deadline()?;
		let value = Rational::new(
			&a.numerator * &b.numerator,
			&a.denominator * &b.denominator,
			self,
		)?;
		self.cap(value)
	}

	pub(super) fn div(&mut self, a: &Rational, b: &Rational) -> Result<Rational> {
		self.check_deadline()?;
		ensure!(!b.is_zero(), "ZERO_DIVISOR");
		let value = Rational::new(
			&a.numerator * &b.denominator,
			&a.denominator * &b.numerator,
			self,
		)?;
		self.cap(value)
	}
}
