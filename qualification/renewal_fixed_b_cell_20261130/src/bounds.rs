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
//! Exact numerator arithmetic; the common denominator is deliberately retained.
use super::{Dyadic, RationalBound, Work, DENOMINATOR};
use anyhow::{bail, ensure, Result};
use num_bigint::BigInt;
use std::cmp::Ordering;

fn integer(value: u64, work: &mut Work) -> Result<Dyadic> {
	Dyadic::normalized(BigInt::from(value), 0, work)
}

fn absolute(value: &Dyadic, work: &mut Work) -> Result<Dyadic> {
	if value.cmp(&Dyadic::zero(), work)? == Ordering::Less {
		Dyadic::zero().sub(value, work)
	} else {
		Ok(value.clone())
	}
}

pub(super) fn radii(head: &[f64], work: &mut Work) -> Result<(Dyadic, Dyadic)> {
	ensure!(head.len() == 147, "original Q147 radius source");
	let mut squares = Dyadic::zero();
	let mut l1 = Dyadic::zero();
	for word in head {
		let value = Dyadic::from_f64(*word, work)?;
		squares = squares.add(&value.mul(&value, work)?, work)?;
		l1 = l1.add(&absolute(&value, work)?, work)?;
	}
	Ok((
		squares.mul(&Dyadic::from_f64(0.25, work)?, work)?,
		l1.mul(&Dyadic::from_f64(0.5, work)?, work)?,
	))
}

pub(super) struct Enclosures {
	anchor: [Dyadic; 6],
	error_numerator: [Dyadic; 6],
}

pub(super) fn enclosures(
	q: &[f64],
	hidden: &[f64],
	terminal_scores: [f64; 3],
	radius_l1: &Dyadic,
	work: &mut Work,
) -> Result<Enclosures> {
	ensure!(q.len() == 147, "original Q147 shape");
	ensure!(
		hidden.len() == 49
			&& hidden[48] == 1.
			&& hidden.iter().all(|x| x.is_finite() && x.abs() <= 1.),
		"tanh48 plus exact bias1 profile"
	);
	ensure!(
		terminal_scores.iter().all(|x| x.is_finite())
			&& terminal_scores[0] == 0.
			&& terminal_scores[1] == -terminal_scores[2]
			&& terminal_scores[1].abs() <= 1.,
		"actual fixed zero/antisymmetric terminal scores"
	);
	let h: Vec<Dyadic> = hidden
		.iter()
		.map(|x| Dyadic::from_f64(*x, work))
		.collect::<Result<_>>()?;
	let mut h_l1 = Dyadic::zero();
	for x in &h {
		h_l1 = h_l1.add(&absolute(x, work)?, work)?;
	}
	let uniform_increment = radius_l1.mul(&h_l1, work)?;
	let d = integer(DENOMINATOR, work)?;
	let n = integer(98, work)?;
	// 98 * eta * 2^53, eta=2^-1074. The /D is not folded into this Dyadic.
	let underflow = Dyadic::normalized(BigInt::from(98), -1021, work)?;
	let maximum_scaled = Dyadic::from_f64(f64::MAX, work)?.mul(&d, work)?;
	let mut anchor = std::array::from_fn(|_| Dyadic::zero());
	let mut error_numerator = std::array::from_fn(|_| Dyadic::zero());
	for (action, score) in [0, 4, 5].into_iter().zip(terminal_scores) {
		anchor[action] = Dyadic::from_f64(score, work)?;
	}
	for (a, row) in q.chunks_exact(49).enumerate() {
		work.add("exact_dot_enclosures_attempted", 1)?;
		let mut total = Dyadic::zero();
		let mut sum = Dyadic::zero();
		for (word, item) in row.iter().zip(&h) {
			let product = Dyadic::from_f64(*word, work)?.mul(item, work)?;
			sum = sum.add(&product, work)?;
			total = total.add(&absolute(&product, work)?, work)?;
		}
		let total = total.add(&uniform_increment, work)?;
		let error = n.mul(&total, work)?.add(&underflow, work)?;
		let finite_range = total.mul(&d, work)?.add(&error, work)?;
		ensure!(
			finite_range.cmp(&maximum_scaled, work)? == Ordering::Less,
			"uniform intermediate finite-range premise unproved"
		);
		anchor[a + 1] = sum;
		error_numerator[a + 1] = error;
		work.add("exact_dot_enclosures_completed", 1)?;
	}
	Ok(Enclosures {
		anchor,
		error_numerator,
	})
}

pub(super) fn row_bounds(
	values: &Enclosures,
	winner: u8,
	rival: u8,
	work: &mut Work,
) -> Result<(RationalBound, RationalBound)> {
	ensure!(
		winner < 6 && rival < 6 && winner != rival,
		"distinct legal actions"
	);
	let w = winner as usize;
	let r = rival as usize;
	let d = integer(DENOMINATOR, work)?;
	let center = values.anchor[r].sub(&values.anchor[w], work)?;
	let error = values.error_numerator[w].add(&values.error_numerator[r], work)?;
	let margin = Dyadic::from_f64(if winner > rival { 1e-8 } else { 0. }, work)?;
	let inner = center
		.add(&margin, work)?
		.mul(&d, work)?
		.add(&error, work)?;
	let outer = center.mul(&d, work)?.sub(&error, work)?;
	Ok((
		RationalBound {
			numerator: inner,
			denominator: DENOMINATOR,
		},
		RationalBound {
			numerator: outer,
			denominator: DENOMINATOR,
		},
	))
}

fn from_key(key: u64) -> f64 {
	let bits = if key >> 63 == 0 {
		!key
	} else {
		key ^ (1_u64 << 63)
	};
	f64::from_bits(bits)
}

fn scaled_cmp(word: f64, numerator: &Dyadic, d: &Dyadic, work: &mut Work) -> Result<Ordering> {
	Dyadic::from_f64(word, work)?
		.mul(d, work)?
		.cmp(numerator, work)
}

/// Match Python Fraction->nearest-F64->one-nextafter, without a rounded division.
pub(super) fn directed(bound: &RationalBound, upper: bool, work: &mut Work) -> Result<f64> {
	ensure!(bound.denominator == DENOMINATOR, "fixed exact denominator");
	work.add("directed_enclosures_attempted", 1)?;
	let d = integer(DENOMINATOR, work)?;
	let zero_order = bound.numerator.cmp(&Dyadic::zero(), work)?;
	if zero_order == Ordering::Equal {
		work.add("directed_enclosures_completed", 1)?;
		return Ok(0.);
	}
	let maximum = Dyadic::from_f64(f64::MAX, work)?;
	let half_ulp_at_maximum = Dyadic::normalized(BigInt::from(1), 970, work)?;
	let overflow = maximum.add(&half_ulp_at_maximum, work)?.mul(&d, work)?;
	ensure!(
		absolute(&bound.numerator, work)?.cmp(&overflow, work)? == Ordering::Less,
		"nearest-F64 conversion would overflow before directed rounding"
	);
	let low = 0x0010_0000_0000_0000_u64;
	let high = 0xffef_ffff_ffff_ffff_u64;
	let low_order = scaled_cmp(from_key(low), &bound.numerator, &d, work)?;
	let high_order = scaled_cmp(from_key(high), &bound.numerator, &d, work)?;
	if low_order == Ordering::Greater {
		ensure!(upper, "no finite lower RHS enclosure");
		work.add("directed_enclosures_completed", 1)?;
		return Ok(-f64::MAX);
	}
	if high_order == Ordering::Less {
		ensure!(!upper, "no finite upper RHS enclosure");
		work.add("directed_enclosures_completed", 1)?;
		return Ok(f64::MAX);
	}
	let (mut left, mut right) = (low, high);
	while left < right {
		work.add("directed_bisection_steps", 1)?;
		let middle = left + (right - left) / 2;
		if scaled_cmp(from_key(middle), &bound.numerator, &d, work)? == Ordering::Less {
			left = middle + 1;
		} else {
			right = middle;
		}
	}
	let ceil = from_key(left);
	let at = scaled_cmp(ceil, &bound.numerator, &d, work)?;
	if at == Ordering::Less {
		bail!("directed search invariant");
	}
	if left > low {
		ensure!(
			scaled_cmp(from_key(left - 1), &bound.numerator, &d, work)? == Ordering::Less,
			"directed predecessor bracket"
		);
	}
	let result = if upper || at == Ordering::Equal {
		ceil
	} else {
		from_key(left - 1)
	};
	ensure!(result.is_finite(), "finite directed enclosure");
	work.add("directed_enclosures_completed", 1)?;
	Ok(result)
}

pub(super) fn coefficients(hidden: &[f64], winner: u8, rival: u8) -> [f64; 147] {
	let mut row = [0.; 147];
	if (1..=3).contains(&winner) {
		row[(winner as usize - 1) * 49..winner as usize * 49].copy_from_slice(hidden);
	}
	if (1..=3).contains(&rival) {
		for (target, value) in row[(rival as usize - 1) * 49..rival as usize * 49]
			.iter_mut()
			.zip(hidden)
		{
			*target = -*value;
		}
	}
	row
}
