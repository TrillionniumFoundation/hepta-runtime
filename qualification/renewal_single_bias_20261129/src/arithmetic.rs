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
//! Exact represented bounds and the fixed 48-leaf scalar circuit.
use crate::{Dyadic, Span, Work};
use anyhow::{ensure, Result};
use std::cmp::Ordering;

const SIGN: u64 = 1 << 63;

pub(crate) fn key(value: f64) -> Result<u64> {
	ensure!(value.is_finite(), "finite ordered F64");
	let bits = value.to_bits();
	Ok(if bits & SIGN != 0 { !bits } else { bits | SIGN })
}
pub(crate) fn from_key(value: u64) -> Result<f64> {
	let bits = if value & SIGN != 0 {
		value & !SIGN
	} else {
		!value
	};
	let result = f64::from_bits(bits);
	ensure!(result.is_finite(), "finite ordered key");
	Ok(result)
}

pub(crate) fn scalar(carry: f64, bias: f64, work: &mut Work) -> Result<f64> {
	work.add("scalar_scores", 1)?;
	let value = 0.0 + (carry + bias);
	ensure!(
		value.is_finite(),
		"finite score over entire admitted interval"
	);
	Ok(value)
}

pub(crate) fn carry48(weights: &[f64], hidden: &[f64], work: &mut Work) -> Result<f64> {
	ensure!(
		weights.len() == 48 && hidden.len() == 49 && hidden[48].to_bits() == 1_f64.to_bits(),
		"source hidden bias leaf"
	);
	work.add("carry_products", 48)?;
	let products: [f64; 48] = std::array::from_fn(|i| weights[i] * hidden[i]);
	ensure!(
		products.iter().all(|x| x.is_finite()),
		"finite carry products"
	);
	let mut lanes = [0.; 8];
	lanes.copy_from_slice(&products[..8]);
	for chunk in products[8..].chunks_exact(8) {
		for (value, item) in lanes.iter_mut().zip(chunk) {
			*value += item;
		}
	}
	work.add("carry_additions", 47)?;
	let result = ((lanes[0] + lanes[1]) + (lanes[2] + lanes[3]))
		+ ((lanes[4] + lanes[5]) + (lanes[6] + lanes[7]));
	ensure!(result.is_finite(), "finite carry tree");
	Ok(result)
}

pub(crate) fn displacement(key: u64, center: u64, work: &mut Work) -> Result<Dyadic> {
	let x = Dyadic::from_f64(from_key(key)?, work)?;
	let origin = Dyadic::from_f64(from_key(center)?, work)?;
	let difference = x.sub(&origin, work)?;
	difference.mul(&difference, work)
}

fn fits(value: u64, center: u64, norm2: &Dyadic, work: &mut Work) -> Result<bool> {
	work.add("radius_predicates", 1)?;
	let distance = displacement(value, center, work)?;
	let four = Dyadic::from_f64(4., work)?;
	Ok(distance.mul(&four, work)?.cmp(norm2, work)? != Ordering::Greater)
}

pub(crate) fn radius(q: &[f64], action: u8, work: &mut Work) -> Result<Span> {
	ensure!(
		q.len() == 147 && (1..=3).contains(&action),
		"original Q147/action"
	);
	let center = key(q[(action as usize - 1) * 49 + 48])?;
	let mut norm2 = Dyadic::zero();
	for value in q {
		let value = Dyadic::from_f64(*value, work)?;
		norm2 = norm2.add(&value.mul(&value, work)?, work)?;
	}
	let (mut left, mut right) = (key(-f64::MAX)?, center);
	while left < right {
		let middle = left + (right - left) / 2;
		if fits(middle, center, &norm2, work)? {
			right = middle;
		} else {
			left = middle + 1;
		}
	}
	let low = left;
	(left, right) = (center, key(f64::MAX)?);
	while left < right {
		let middle = left + (right - left) / 2 + (right - left) % 2;
		if fits(middle, center, &norm2, work)? {
			left = middle;
		} else {
			right = middle - 1;
		}
	}
	ensure!(
		fits(low, center, &norm2, work)? && fits(left, center, &norm2, work)?,
		"radius endpoint qualification"
	);
	Ok(Span {
		low,
		high: left,
		center,
		norm2,
	})
}

fn accepts(key: u64, bound: &Dyadic, closed: bool, work: &mut Work) -> Result<bool> {
	work.add("threshold_predicates", 1)?;
	let comparison = Dyadic::from_f64(from_key(key)?, work)?.cmp(bound, work)?;
	Ok(comparison == Ordering::Greater || closed && comparison == Ordering::Equal)
}

/// At most64 search comparisons plus endpoint/adjacent checks; no float converter.
pub(crate) fn first_represented(
	bound: &Dyadic,
	closed: bool,
	work: &mut Work,
) -> Result<Option<u64>> {
	let minimum = key(-f64::MAX)?;
	let maximum = key(f64::MAX)?;
	if accepts(minimum, bound, closed, work)? {
		return Ok(Some(minimum));
	}
	if !accepts(maximum, bound, closed, work)? {
		return Ok(None);
	}
	let (mut low, mut high) = (minimum, maximum);
	while low < high {
		let middle = low + (high - low) / 2;
		if accepts(middle, bound, closed, work)? {
			high = middle;
		} else {
			low = middle + 1;
		}
	}
	ensure!(
		accepts(low, bound, closed, work)?
			&& (low == minimum || !accepts(low - 1, bound, closed, work)?),
		"exact adjacent threshold bracket"
	);
	Ok(Some(low))
}

fn wins(c: f64, rival_score: f64, action: u8, rival: u8, k: u64, work: &mut Work) -> Result<bool> {
	let score = scalar(c, from_key(k)?, work)?;
	Ok(if rival < action {
		score > rival_score
	} else {
		score >= rival_score
	})
}

pub(crate) fn first_winner(
	c: f64,
	rival_score: f64,
	action: u8,
	rival: u8,
	span: &Span,
	work: &mut Work,
) -> Result<Option<u64>> {
	ensure!(
		c.is_finite() && rival_score.is_finite() && action < 6 && rival < 6 && action != rival,
		"scalar competing actions"
	);
	let low_wins = wins(c, rival_score, action, rival, span.low, work)?;
	let high_wins = wins(c, rival_score, action, rival, span.high, work)?;
	if low_wins {
		return Ok(Some(span.low));
	}
	if !high_wins {
		return Ok(None);
	}
	let target = if rival < action {
		rival_score.next_up()
	} else {
		rival_score
	};
	let previous = target.next_down();
	ensure!(
		target.is_finite() && previous.is_finite(),
		"interior finite rounding boundary"
	);
	let a = Dyadic::from_f64(previous, work)?;
	let b = Dyadic::from_f64(target, work)?;
	let half = Dyadic::from_f64(0.5, work)?;
	let carry_exact = Dyadic::from_f64(c, work)?;
	let bound = a.add(&b, work)?.mul(&half, work)?.sub(&carry_exact, work)?;
	let event = first_represented(&bound, target.to_bits() & 1 == 0, work)?
		.ok_or_else(|| anyhow::anyhow!("missing finite interior event"))?;
	ensure!(
		span.low < event
			&& event <= span.high
			&& wins(c, rival_score, action, rival, event, work)?
			&& !wins(c, rival_score, action, rival, event - 1, work)?,
		"actual scalar adjacent-score bracket"
	);
	work.add("interior_thresholds", 1)?;
	Ok(Some(event))
}
