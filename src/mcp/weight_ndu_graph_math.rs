// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact shared-law interval operations for clipped terminal Q32 utility.

use super::{Budget, Rational, RationalHex, SCALE};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BandWire {
	pub lo: RationalHex,
	pub hi: RationalHex,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Band {
	pub lo: Rational,
	pub hi: Rational,
}

impl Band {
	pub fn new(lo: Rational, hi: Rational, budget: &mut Budget) -> Result<Self> {
		if lo.compare(&hi, budget)? == Ordering::Greater {
			bail!("NDU interval is reversed or enclosures are inconsistent");
		}
		Ok(Self { lo, hi })
	}

	pub fn point(value: i64) -> Self {
		Self {
			lo: Rational::integer(value),
			hi: Rational::integer(value),
		}
	}

	pub fn wire(&self) -> BandWire {
		BandWire {
			lo: self.lo.wire(),
			hi: self.hi.wire(),
		}
	}

	pub fn parse(wire: &BandWire, budget: &mut Budget) -> Result<Self> {
		Self::new(
			Rational::parse(&wire.lo, 16384, budget)?,
			Rational::parse(&wire.hi, 16384, budget)?,
			budget,
		)
	}

	pub fn add(&self, other: &Self, budget: &mut Budget) -> Result<Self> {
		Self::new(
			self.lo.add(&other.lo, budget)?,
			self.hi.add(&other.hi, budget)?,
			budget,
		)
	}

	pub fn subtract(&self, other: &Self, budget: &mut Budget) -> Result<Self> {
		Self::new(
			self.lo.subtract(&other.hi, budget)?,
			self.hi.subtract(&other.lo, budget)?,
			budget,
		)
	}

	pub fn intersect(&self, other: &Self, budget: &mut Budget) -> Result<Self> {
		let lo = if self.lo.compare(&other.lo, budget)? == Ordering::Less {
			&other.lo
		} else {
			&self.lo
		};
		let hi = if self.hi.compare(&other.hi, budget)? == Ordering::Greater {
			&other.hi
		} else {
			&self.hi
		};
		Self::new(lo.clone(), hi.clone(), budget)
	}
}

pub(super) fn affine(
	intercept: &Rational,
	slope: &Rational,
	probability: &Band,
	budget: &mut Budget,
) -> Result<Band> {
	let first = intercept.add(&slope.multiply(&probability.lo, budget)?, budget)?;
	let second = intercept.add(&slope.multiply(&probability.hi, budget)?, budget)?;
	if first.compare(&second, budget)? == Ordering::Greater {
		Band::new(second, first, budget)
	} else {
		Band::new(first, second, budget)
	}
}

pub(super) fn terminal(action: u8) -> bool {
	matches!(action, 0 | 4 | 5)
}

pub(super) fn terminal_coefficients(
	action: u8,
	cost: u64,
	budget: &mut Budget,
) -> Result<(Rational, Rational)> {
	if cost > 6 * SCALE {
		bail!("NDU accumulated cost exceeds the finite profile");
	}
	let c =
		Rational::integer(cost as i64).multiply(&Rational::power_of_two(-32, budget)?, budget)?;
	let span = if cost >= 2 * SCALE {
		Rational::integer(0)
	} else {
		Rational::integer(2).subtract(&c, budget)?
	};
	match action {
		0 => Ok((
			if cost >= SCALE {
				Rational::integer(-1)
			} else {
				c.negative()
			},
			Rational::integer(0),
		)),
		4 => Ok((
			if cost >= 2 * SCALE {
				Rational::integer(-1)
			} else {
				Rational::integer(1).subtract(&c, budget)?
			},
			span.negative(),
		)),
		5 => Ok((Rational::integer(-1), span)),
		_ => bail!("NDU terminal action must be STOP, SUBMIT0 or SUBMIT1"),
	}
}

pub(super) fn terminal_value(
	action: u8,
	cost: u64,
	posterior: &Band,
	budget: &mut Budget,
) -> Result<Band> {
	let (intercept, slope) = terminal_coefficients(action, cost, budget)?;
	affine(&intercept, &slope, posterior, budget)
}

pub(super) fn terminal_difference(
	new: u8,
	old: u8,
	cost: u64,
	posterior: &Band,
	budget: &mut Budget,
) -> Result<Band> {
	let (new_i, new_s) = terminal_coefficients(new, cost, budget)?;
	let (old_i, old_s) = terminal_coefficients(old, cost, budget)?;
	affine(
		&new_i.subtract(&old_i, budget)?,
		&new_s.subtract(&old_s, budget)?,
		posterior,
		budget,
	)
}

fn allocate(
	probabilities: &[Band],
	values: &[Rational],
	maximize: bool,
	budget: &mut Budget,
) -> Result<Rational> {
	if !(1..=3).contains(&probabilities.len()) || probabilities.len() != values.len() {
		bail!("NDU branch group requires one to three matching entries");
	}
	let one = Rational::integer(1);
	let mut lower_sum = Rational::integer(0);
	let mut upper_sum = Rational::integer(0);
	for p in probabilities {
		if p.lo.is_negative()
			|| p.lo.compare(&p.hi, budget)? == Ordering::Greater
			|| p.hi.compare(&one, budget)? == Ordering::Greater
		{
			bail!("NDU probability box is outside its domain");
		}
		lower_sum = lower_sum.add(&p.lo, budget)?;
		upper_sum = upper_sum.add(&p.hi, budget)?;
	}
	if lower_sum.compare(&one, budget)? == Ordering::Greater
		|| upper_sum.compare(&one, budget)? == Ordering::Less
	{
		bail!("NDU probability box has no normalized distribution");
	}
	let mut order: Vec<usize> = (0..values.len()).collect();
	// At most three entries: explicit stable insertion permits fallible exact
	// comparisons and keeps deterministic index order for objective ties.
	for i in 1..order.len() {
		let mut at = i;
		while at > 0 {
			let compared = values[order[at]].compare(&values[order[at - 1]], budget)?;
			if (maximize && compared == Ordering::Greater)
				|| (!maximize && compared == Ordering::Less)
			{
				order.swap(at, at - 1);
				at -= 1;
			} else {
				break;
			}
		}
	}
	let mut distribution: Vec<_> = probabilities.iter().map(|p| p.lo.clone()).collect();
	let mut remaining = one.subtract(&lower_sum, budget)?;
	for i in order {
		let space = probabilities[i].hi.subtract(&distribution[i], budget)?;
		let added = if remaining.compare(&space, budget)? == Ordering::Less {
			remaining.clone()
		} else {
			space
		};
		distribution[i] = distribution[i].add(&added, budget)?;
		remaining = remaining.subtract(&added, budget)?;
	}
	if !remaining.is_zero() {
		bail!("NDU normalized allocation left unassigned probability");
	}
	let mut mass = Rational::integer(0);
	let mut result = Rational::integer(0);
	for (i, p) in distribution.iter().enumerate() {
		if p.compare(&probabilities[i].lo, budget)? == Ordering::Less
			|| p.compare(&probabilities[i].hi, budget)? == Ordering::Greater
		{
			bail!("NDU allocation escaped probability bounds");
		}
		mass = mass.add(p, budget)?;
		result = result.add(&p.multiply(&values[i], budget)?, budget)?;
		for (j, other) in distribution.iter().enumerate() {
			if p.compare(&probabilities[i].lo, budget)? == Ordering::Greater
				&& other.compare(&probabilities[j].hi, budget)? == Ordering::Less
			{
				let comparison = values[i].compare(&values[j], budget)?;
				if (maximize && comparison == Ordering::Less)
					|| (!maximize && comparison == Ordering::Greater)
				{
					bail!("NDU greedy allocation failed the exchange certificate");
				}
			}
		}
	}
	if mass != one {
		bail!("NDU allocation is not normalized");
	}
	Ok(result)
}

pub(super) fn expectation(
	probabilities: &[Band],
	intervals: &[Band],
	budget: &mut Budget,
) -> Result<Band> {
	let lower: Vec<_> = intervals.iter().map(|v| v.lo.clone()).collect();
	let upper: Vec<_> = intervals.iter().map(|v| v.hi.clone()).collect();
	Band::new(
		allocate(probabilities, &lower, false, budget)?,
		allocate(probabilities, &upper, true, budget)?,
		budget,
	)
}

pub(super) fn advantage(
	action: u8,
	baseline: u8,
	cost: u64,
	posterior: &Band,
	q: &Band,
	value: &Band,
	budget: &mut Budget,
) -> Result<Band> {
	if action == baseline {
		if q != value {
			bail!("NDU baseline Bellman expression identity failed");
		}
		return Ok(Band::point(0));
	}
	if cost >= 2 * SCALE {
		if *q != Band::point(-1) || *value != Band::point(-1) {
			bail!("NDU saturation identity failed");
		}
		return Ok(Band::point(0));
	}
	let direct = q.subtract(value, budget)?;
	if terminal(action) && terminal(baseline) {
		direct.intersect(
			&terminal_difference(action, baseline, cost, posterior, budget)?,
			budget,
		)
	} else {
		Ok(direct)
	}
}
