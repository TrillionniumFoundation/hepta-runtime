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
//! Exact endpoint evaluation and conditional intersection; no float division.
use super::{bounded_encoding, word_hex, Dyadic, Envelope, Work, PROFILE};
use anyhow::{ensure, Result};
use serde::Serialize;

fn from_key(key: u64) -> f64 {
	f64::from_bits(if key >> 63 == 0 {
		!key
	} else {
		key ^ (1_u64 << 63)
	})
}

/// Reuses the existing finite ordered-key search, specialized to a dyadic RHS.
pub(super) fn directed(value: &Dyadic, upper: bool, work: &mut Work) -> Result<f64> {
	work.add("directed_conversions_attempted")?;
	let minimum = Dyadic::from_f64(-f64::MAX, work)?;
	let maximum = Dyadic::from_f64(f64::MAX, work)?;
	ensure!(
		!value.cmp(&minimum, work)?.is_lt() && !value.cmp(&maximum, work)?.is_gt(),
		"finite directed enclosure unavailable"
	);
	if value.cmp(&Dyadic::zero(), work)?.is_eq() {
		work.add("directed_conversions_completed")?;
		return Ok(0.);
	}
	let (mut low, mut high) = (0x0010_0000_0000_0000_u64, 0xffef_ffff_ffff_ffff_u64);
	while low < high {
		work.add("directed_bisection_steps")?;
		let middle = low + (high - low) / 2;
		if Dyadic::from_f64(from_key(middle), work)?
			.cmp(value, work)?
			.is_lt()
		{
			low = middle + 1;
		} else {
			high = middle;
		}
	}
	let ceiling = from_key(low);
	let order = Dyadic::from_f64(ceiling, work)?.cmp(value, work)?;
	ensure!(!order.is_lt(), "directed ceiling invariant");
	if low > 0x0010_0000_0000_0000 {
		ensure!(
			Dyadic::from_f64(from_key(low - 1), work)?
				.cmp(value, work)?
				.is_lt(),
			"directed adjacent-word bracket"
		);
	}
	let result = if upper || order.is_eq() {
		ceiling
	} else {
		from_key(low - 1)
	};
	let actual = Dyadic::from_f64(result, work)?.cmp(value, work)?;
	ensure!(
		if upper {
			!actual.is_lt()
		} else {
			!actual.is_gt()
		},
		"directed exact readback"
	);
	work.add("directed_conversions_completed")?;
	Ok(result)
}

/// Only Envelope::interval can construct this bounded numerical result.
#[derive(Debug, Serialize)]
pub struct IntervalEvidence {
	profile: &'static str,
	input_f64_le_sha256: String,
	algorithm_source_sha256: String,
	numerical_premises_authenticated: bool,
	source_or_pruning_authority: bool,
	alpha_f64_le_hex: [String; 2],
	exact_bounds: [Dyadic; 2],
	f64_bounds_le_hex: [String; 2],
	#[serde(skip)]
	words: [f64; 2],
}
impl Envelope {
	pub fn interval(&self, lower: f64, upper: f64, work: &mut Work) -> Result<IntervalEvidence> {
		work.add("intervals_attempted")?;
		ensure!(
			lower.is_finite() && upper.is_finite() && 0. <= lower && lower <= upper && upper <= 1.,
			"inclusive finite alpha interval in [0,1]"
		);
		let a = self.intercept.add(
			&self.slope.mul(&Dyadic::from_f64(lower, work)?, work)?,
			work,
		)?;
		let b = self.intercept.add(
			&self.slope.mul(&Dyadic::from_f64(upper, work)?, work)?,
			work,
		)?;
		let (left, right) = if a.cmp(&b, work)?.is_gt() {
			(b, a)
		} else {
			(a, b)
		};
		let lo = left.sub(&self.error, work)?;
		let hi = right.add(&self.error, work)?;
		let words = [directed(&lo, false, work)?, directed(&hi, true, work)?];
		let result = IntervalEvidence {
			profile: PROFILE,
			input_f64_le_sha256: self.input_f64_le_sha256.clone(),
			algorithm_source_sha256: self.algorithm_source_sha256.clone(),
			numerical_premises_authenticated: false,
			source_or_pruning_authority: false,
			alpha_f64_le_hex: [word_hex(lower), word_hex(upper)],
			exact_bounds: [lo, hi],
			f64_bounds_le_hex: words.map(word_hex),
			words,
		};
		bounded_encoding(&result, work)?;
		work.add("intervals_completed")?;
		Ok(result)
	}
}

/// This separate type cannot be promoted back into IntervalEvidence.
#[derive(Debug, Serialize)]
pub struct ConditionalIntersection {
	affine: IntervalEvidence,
	supplied_box_f64_le_hex: [String; 2],
	intersection_f64_le_hex: [String; 2],
	supplied_box_validity_authenticated: bool,
	source_or_pruning_authority: bool,
}
impl IntervalEvidence {
	pub fn words(&self) -> [f64; 2] {
		self.words
	}
	pub fn exact_bounds(&self) -> &[Dyadic; 2] {
		&self.exact_bounds
	}
	pub fn canonical_evidence(&self, work: &mut Work) -> Result<Vec<u8>> {
		bounded_encoding(self, work)
	}
	/// Sound only if the supplied box independently covers these same inputs/domain.
	pub fn intersect_supplied_box(
		self,
		bounds: [f64; 2],
		work: &mut Work,
	) -> Result<ConditionalIntersection> {
		work.add("conditional_intersections_attempted")?;
		ensure!(
			bounds.iter().all(|x| x.is_finite()) && bounds[0] <= bounds[1],
			"finite ordered external box"
		);
		let lo = self.words[0].max(bounds[0]);
		let hi = self.words[1].min(bounds[1]);
		ensure!(lo <= hi, "enclosure conflict; do not prune");
		let result = ConditionalIntersection {
			affine: self,
			supplied_box_f64_le_hex: bounds.map(word_hex),
			intersection_f64_le_hex: [word_hex(lo), word_hex(hi)],
			supplied_box_validity_authenticated: false,
			source_or_pruning_authority: false,
		};
		bounded_encoding(&result, work)?;
		work.add("conditional_intersections_completed")?;
		Ok(result)
	}
}
