// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded exact dyadics and simplex expectations for the cost-only NDU domain.

use anyhow::{ensure, Result};
use num_bigint::{BigInt, Sign};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;

const MAX_BITS: u64 = 8192;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Exact {
	n: BigInt,
	e: i32,
}

impl Exact {
	pub fn integer(value: i64) -> Self {
		let mut n = BigInt::from(value);
		let shift = n.magnitude().trailing_zeros().unwrap_or(0) as usize;
		n >>= shift;
		Self { n, e: shift as i32 }
	}

	fn checked(n: BigInt, e: i32) -> Result<Self> {
		ensure!(
			n.bits() <= MAX_BITS && (-8192..=8192).contains(&e),
			"NDU exact arithmetic budget exceeded"
		);
		if n.sign() == Sign::NoSign {
			return Ok(Self::integer(0));
		}
		let shift = n.magnitude().trailing_zeros().unwrap_or(0) as usize;
		let e = e
			.checked_add(shift as i32)
			.ok_or_else(|| anyhow::anyhow!("NDU exponent overflow"))?;
		ensure!(
			(-8192..=8192).contains(&e),
			"NDU canonical exponent budget exceeded"
		);
		Ok(Self { n: n >> shift, e })
	}

	pub fn from_f64(value: f64) -> Result<Self> {
		ensure!(value.is_finite(), "NDU exact input must be finite");
		let bits = value.to_bits();
		let exponent = ((bits >> 52) & 0x7ff) as i32;
		let fraction = bits & ((1_u64 << 52) - 1);
		let (word, e) = if exponent == 0 {
			(fraction, -1074)
		} else {
			(fraction | (1_u64 << 52), exponent - 1075)
		};
		let n = BigInt::from(word);
		Self::checked(if bits >> 63 == 0 { n } else { -n }, e)
	}

	pub fn q32(value: i64) -> Result<Self> {
		Self::checked(BigInt::from(value), -32)
	}

	pub fn add(&self, other: &Self) -> Result<Self> {
		let e = self.e.min(other.e);
		Self::checked(
			(&self.n << (self.e - e) as usize) + (&other.n << (other.e - e) as usize),
			e,
		)
	}

	pub fn neg(&self) -> Self {
		Self {
			n: -&self.n,
			e: self.e,
		}
	}
	pub fn sub(&self, other: &Self) -> Result<Self> {
		self.add(&other.neg())
	}
	pub fn mul(&self, other: &Self) -> Result<Self> {
		ensure!(
			self.n.bits() + other.n.bits() <= MAX_BITS,
			"NDU exact product budget exceeded"
		);
		Self::checked(&self.n * &other.n, self.e + other.e)
	}
	pub fn is_zero(&self) -> bool {
		self.n.sign() == Sign::NoSign
	}
	pub fn is_negative(&self) -> bool {
		self.n.sign() == Sign::Minus
	}

	pub fn report(&self, denominator: u64) -> Value {
		json!({"numerator_hex":self.n.to_str_radix(16),"binary_exponent":self.e,"denominator_u64":denominator})
	}

	pub fn hash(&self, hash: &mut Sha256) {
		let n = self.n.to_str_radix(16);
		hash.update((n.len() as u64).to_le_bytes());
		hash.update(n.as_bytes());
		hash.update(self.e.to_le_bytes());
	}

	/// Diagnostic only. Every decision and canonical digest uses exact integers.
	pub fn display(&self, denominator: u64) -> f64 {
		let shift = self.n.bits().saturating_sub(52) as usize;
		let digits = (self.n.magnitude() >> shift).to_u64_digits();
		let value = digits.first().copied().unwrap_or(0) as f64 * 2_f64.powi(self.e + shift as i32)
			/ denominator as f64;
		if self.is_negative() {
			-value
		} else {
			value
		}
	}
}

impl Ord for Exact {
	fn cmp(&self, other: &Self) -> Ordering {
		let e = self.e.min(other.e);
		(&self.n << (self.e - e) as usize).cmp(&(&other.n << (other.e - e) as usize))
	}
}
impl PartialOrd for Exact {
	fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
		Some(self.cmp(other))
	}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Interval {
	pub lo: Exact,
	pub hi: Exact,
}

impl Interval {
	pub fn point(value: Exact) -> Self {
		Self {
			lo: value.clone(),
			hi: value,
		}
	}
	pub fn zero() -> Self {
		Self::point(Exact::integer(0))
	}
	pub fn checked(lo: Exact, hi: Exact) -> Result<Self> {
		ensure!(lo <= hi, "NDU exact interval is empty");
		Ok(Self { lo, hi })
	}
	pub fn probability(lo: f64, hi: f64) -> Result<Self> {
		Self::checked(
			Exact::from_f64(lo)?.max(Exact::integer(0)),
			Exact::from_f64(hi)?.min(Exact::integer(1)),
		)
	}
	pub fn add(&self, other: &Self) -> Result<Self> {
		Self::checked(self.lo.add(&other.lo)?, self.hi.add(&other.hi)?)
	}
	pub fn sub(&self, other: &Self) -> Result<Self> {
		Self::checked(self.lo.sub(&other.hi)?, self.hi.sub(&other.lo)?)
	}
	pub fn intersect(&self, other: &Self) -> Result<Self> {
		Self::checked(
			self.lo.clone().max(other.lo.clone()),
			self.hi.clone().min(other.hi.clone()),
		)
	}
	pub fn affine(&self, intercept: &Exact, slope: &Exact) -> Result<Self> {
		let a = intercept.add(&slope.mul(&self.lo)?)?;
		let b = intercept.add(&slope.mul(&self.hi)?)?;
		Self::checked(a.clone().min(b.clone()), a.max(b))
	}
	pub fn report(&self, denominator: u64) -> Value {
		json!({"lo":self.lo.report(denominator),"hi":self.hi.report(denominator),
			"display_only":[self.lo.display(denominator),self.hi.display(denominator)]})
	}
	pub fn hash(&self, hash: &mut Sha256) {
		self.lo.hash(hash);
		self.hi.hash(hash);
	}
}

/// Exact linear extrema on a probability box intersected with one unit simplex.
/// The same row is used for both policies' coupled Delta, never independently
/// optimized and relabeled as a common-law difference.
pub(super) fn expectation(masses: &[Interval], values: &[Interval]) -> Result<Interval> {
	ensure!(
		!masses.is_empty() && masses.len() == values.len() && masses.len() <= 3,
		"NDU branch row shape"
	);
	let one = Exact::integer(1);
	let mut lower = Exact::integer(0);
	let mut upper = Exact::integer(0);
	for p in masses {
		ensure!(
			!p.lo.is_negative() && p.lo <= p.hi && p.hi <= one,
			"NDU invalid probability interval"
		);
		lower = lower.add(&p.lo)?;
		upper = upper.add(&p.hi)?;
	}
	ensure!(
		lower <= one && upper >= one,
		"NDU probability box has no unit-simplex point"
	);
	let extreme = |high: bool| -> Result<Exact> {
		let endpoint = |i: usize| if high { &values[i].hi } else { &values[i].lo };
		let mut total = Exact::integer(0);
		for (i, p) in masses.iter().enumerate() {
			total = total.add(&p.lo.mul(endpoint(i))?)?;
		}
		let mut remaining = one.sub(&lower)?;
		let mut order: Vec<_> = (0..masses.len()).collect();
		order.sort_by(|a, b| {
			let c = endpoint(*a).cmp(endpoint(*b)).then(a.cmp(b));
			if high {
				c.reverse()
			} else {
				c
			}
		});
		for i in order {
			let moved = remaining.clone().min(masses[i].hi.sub(&masses[i].lo)?);
			total = total.add(&moved.mul(endpoint(i))?)?;
			remaining = remaining.sub(&moved)?;
		}
		ensure!(
			remaining.is_zero(),
			"NDU probability simplex allocation incomplete"
		);
		Ok(total)
	};
	Interval::checked(extreme(false)?, extreme(true)?)
}
