// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded canonical general rationals; no binary64 arithmetic in certificates.

use anyhow::{bail, ensure, Context, Result};
use num_bigint::{BigInt, Sign};
use std::cmp::Ordering;

const MAX_BITS: u64 = 4096;
const MAX_TEXT: usize = 2500;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Rat {
	n: BigInt,
	d: BigInt,
}

fn gcd(mut a: BigInt, mut b: BigInt) -> BigInt {
	if a.sign() == Sign::Minus {
		a = -a;
	}
	while b != BigInt::from(0) {
		let r = &a % &b;
		a = b;
		b = r;
	}
	a
}

impl Rat {
	fn normalized(mut n: BigInt, mut d: BigInt) -> Result<Self> {
		ensure!(d != BigInt::from(0), "zero rational denominator");
		ensure!(
			n.bits() <= 2 * MAX_BITS + 1 && d.bits() <= 2 * MAX_BITS + 1,
			"rational intermediate bit budget"
		);
		if d.sign() == Sign::Minus {
			n = -n;
			d = -d;
		}
		if n == BigInt::from(0) {
			return Ok(Self::integer(0));
		}
		let common = gcd(n.clone(), d.clone());
		n /= &common;
		d /= common;
		ensure!(
			n.bits() <= MAX_BITS && d.bits() <= MAX_BITS,
			"rational bit budget"
		);
		Ok(Self { n, d })
	}

	pub fn integer(n: i64) -> Self {
		Self {
			n: BigInt::from(n),
			d: BigInt::from(1),
		}
	}

	pub fn parse(s: &str) -> Result<Self> {
		ensure!(
			!s.is_empty() && s.len() <= MAX_TEXT && s.is_ascii(),
			"rational text budget"
		);
		let mut pieces = s.split('/');
		let first = pieces.next().context("rational numerator absent")?;
		let n = BigInt::parse_bytes(first.as_bytes(), 10).context("rational numerator")?;
		let d = match pieces.next() {
			Some(value) => {
				BigInt::parse_bytes(value.as_bytes(), 10).context("rational denominator")?
			}
			None => BigInt::from(1),
		};
		ensure!(pieces.next().is_none(), "extra rational separator");
		ensure!(
			n.bits() <= MAX_BITS && d.bits() <= MAX_BITS,
			"input rational bit budget"
		);
		let value = Self::normalized(n, d)?;
		ensure!(value.text() == s, "noncanonical rational");
		Ok(value)
	}

	pub fn from_f64(value: f64) -> Result<Self> {
		ensure!(value.is_finite(), "nonfinite native input");
		let word = value.to_bits();
		let exp = ((word >> 52) & 0x7ff) as i32;
		let mantissa = word & ((1_u64 << 52) - 1);
		let (mantissa, shift) = if exp == 0 {
			(mantissa, -1074)
		} else {
			(mantissa | (1_u64 << 52), exp - 1075)
		};
		let mut n = BigInt::from(mantissa);
		if word >> 63 != 0 {
			n = -n;
		}
		if shift >= 0 {
			Self::normalized(n << shift as usize, BigInt::from(1))
		} else {
			Self::normalized(n, BigInt::from(1) << (-shift) as usize)
		}
	}

	pub fn q32(value: u64) -> Result<Self> {
		Self::normalized(BigInt::from(value), BigInt::from(1_u64 << 32))
	}

	pub fn add(&self, rhs: &Self) -> Result<Self> {
		Self::normalized(&self.n * &rhs.d + &rhs.n * &self.d, &self.d * &rhs.d)
	}
	pub fn sub(&self, rhs: &Self) -> Result<Self> {
		Self::normalized(&self.n * &rhs.d - &rhs.n * &self.d, &self.d * &rhs.d)
	}
	pub fn mul(&self, rhs: &Self) -> Result<Self> {
		Self::normalized(&self.n * &rhs.n, &self.d * &rhs.d)
	}
	pub fn div(&self, rhs: &Self) -> Result<Self> {
		ensure!(!rhs.is_zero(), "division by zero");
		Self::normalized(&self.n * &rhs.d, &self.d * &rhs.n)
	}
	pub fn neg(&self) -> Self {
		Self {
			n: -&self.n,
			d: self.d.clone(),
		}
	}
	pub fn is_zero(&self) -> bool {
		self.n == BigInt::from(0)
	}
	pub fn text(&self) -> String {
		if self.d == BigInt::from(1) {
			self.n.to_string()
		} else {
			format!("{}/{}", self.n, self.d)
		}
	}
	pub fn floor_nonnegative_u64(&self) -> Result<u64> {
		ensure!(self.n.sign() != Sign::Minus, "negative integer projection");
		let (sign, words) = (&self.n / &self.d).to_u64_digits();
		ensure!(
			sign != Sign::Minus && words.len() <= 1,
			"integer projection overflow"
		);
		Ok(words.first().copied().unwrap_or(0))
	}
	pub fn q32_floor(&self) -> Result<u64> {
		self.mul(&Self::integer(1_i64 << 32))?
			.floor_nonnegative_u64()
	}
	pub fn round_q32_fee(value: f64) -> Result<u64> {
		let x = Self::from_f64(value)?;
		ensure!(
			x >= Self::integer(0) && x <= Self::integer(1),
			"fee outside [0,1]"
		);
		let scaled = x.mul(&Self::integer(1_i64 << 32))?;
		let q = &scaled.n / &scaled.d;
		let remainder = &scaled.n % &scaled.d;
		let twice = remainder << 1;
		let odd = (&q % BigInt::from(2)) != BigInt::from(0);
		let rounded = q + BigInt::from(u8::from(twice > scaled.d || (twice == scaled.d && odd)));
		let (sign, words) = rounded.to_u64_digits();
		if sign == Sign::Minus || words.len() > 1 {
			bail!("Q32 fee overflow");
		}
		Ok(words.first().copied().unwrap_or(0))
	}
}

impl Ord for Rat {
	fn cmp(&self, rhs: &Self) -> Ordering {
		(&self.n * &rhs.d).cmp(&(&rhs.n * &self.d))
	}
}
impl PartialOrd for Rat {
	fn partial_cmp(&self, rhs: &Self) -> Option<Ordering> {
		Some(self.cmp(rhs))
	}
}
