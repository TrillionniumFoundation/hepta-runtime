// Copyright 2026 Muvon Un Limited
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
//! Offline planner for a host-bound little-endian binary32 payload.
//! No tool registration, paths, model publication or live order capability.
//! The host binds the layout and supplies a trusted kernel and independent replay.
//! Ranking sees development data only. A single selected candidate reaches review.
use anyhow::{ensure, Result};
use sha2::{Digest, Sha256};

#[path = "energy.rs"]
mod energy;
use energy::ExactEnergy;

pub type Id = [u8; 32];

pub fn digest(input: &[u8]) -> Id {
	Sha256::digest(input).into()
}

pub const LIMIT: i64 = 4 << 32;

/// Decompose the instantaneous reward into bounded payments. The first
/// event in backward evaluation applies the only non-unit discount.
pub fn split_reward(raw: i64) -> [i64; 2] {
	let first = raw.clamp(-LIMIT, LIMIT);
	[first, (raw - first).clamp(-LIMIT, LIMIT)]
}

/// Discount by 15/16 with round-to-nearest, ties to even, in Q32.
pub fn ndu_step(raw: i64, continuation: i64) -> Result<i64> {
	ensure!(
		(-LIMIT..=LIMIT).contains(&continuation),
		"continuation out of range"
	);
	let p = 15 * continuation;
	let mut v = p.div_euclid(16);
	let r = p.rem_euclid(16);
	if r > 8 || (r == 8 && v % 2 != 0) {
		v += 1;
	}
	for part in split_reward(raw) {
		v = (v + part).clamp(-LIMIT, LIMIT);
	}
	Ok(v)
}

/// Unknown realized cash is bounded at that event. Earlier rewards and
/// discounting still apply. Intervals alone never prove quote coverage.
pub fn episode(rewards: [Option<i64>; 4]) -> Result<[i64; 2]> {
	let mut value = [0; 2];
	for payment in rewards.into_iter().rev() {
		if let Some(raw) = payment {
			for q in &mut value {
				*q = ndu_step(raw, *q)?;
			}
		} else {
			value = [-LIMIT, LIMIT];
		}
	}
	Ok(value)
}

#[derive(Clone, Debug)]
pub struct Policy {
	pub source: Id,
	pub development: Id,
	pub holdout: Id,
	pub development_end_ms: i64,
	pub holdout_start_ms: i64,
	pub max_writes: usize,
	pub max_l2: f64,
	pub protected: Vec<usize>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scenario {
	pub lower: i64,
	pub unknown: u32,
	pub retention_ok: bool,
}
/// Pair raw and calibrated results separately before minimizing gain.
/// Layout is readout, then delay, then additional cost (2 x 3 x 4).
pub type Panel = [Scenario; 24];

/// Trusted adapters implement this with prelinked HIA kernels. No function
/// addresses, caller-supplied performance claims, or scripts cross the wire.
pub trait Backend {
	fn replace(&self, old: &[u8], new: &[u8], shadow: &mut [u8], budget: usize) -> Result<()>;
	fn measure(&self, payload: &[u8], data: Id) -> Result<Panel>;
}

#[derive(Debug, PartialEq, Eq)]
pub struct Preview {
	pub candidate: Id,
	pub writes: usize,
	pub development_gain: i64,
	pub holdout_gain: i64,
	pub passes_offline: bool,
	pub restored: Id,
}

fn inspect(source: &[u8], image: &[u8], policy: &Policy) -> Result<usize> {
	ensure!(source.len() == image.len(), "layout mismatch");
	let mut count = 0;
	let mut energy = ExactEnergy::default();
	for (a, b) in source.chunks_exact(4).zip(image.chunks_exact(4)) {
		let before = f32::from_le_bytes(a.try_into()?);
		let after = f32::from_le_bytes(b.try_into()?);
		ensure!(
			before.is_finite() && after.is_finite(),
			"nonfinite coordinate"
		);
		if a != b {
			count += 1;
			energy.add(before, after);
		}
	}
	for &index in &policy.protected {
		ensure!(index < source.len() / 4, "protected index beyond tensor");
		let j = index * 4;
		ensure!(source[j..j + 4] == image[j..j + 4], "protected coordinate");
	}
	ensure!(
		count > 0 && count <= policy.max_writes && energy.within(policy.max_l2),
		"edit budget"
	);
	Ok(count)
}

fn relative(base: &Panel, trial: &Panel) -> Result<(i64, bool)> {
	let mut gain = i64::MAX;
	let mut valid = true;
	for (a, b) in base.iter().zip(trial) {
		ensure!(
			(-LIMIT..=LIMIT).contains(&a.lower) && (-LIMIT..=LIMIT).contains(&b.lower),
			"scenario scale"
		);
		gain = gain.min(b.lower - a.lower);
		valid &= a.unknown == 0 && b.unknown == 0 && b.retention_ok && b.lower > 0;
	}
	Ok((gain, valid))
}

fn replay<B: Backend>(
	host: &B,
	source: &[u8],
	candidate: &[u8],
	data: Id,
	budget: usize,
) -> Result<Panel> {
	let mut shadow = source.to_vec();
	host.replace(source, candidate, &mut shadow, budget)?;
	ensure!(shadow == candidate, "forward mismatch, shadow discarded");
	let result = host.measure(&shadow, data);
	host.replace(candidate, source, &mut shadow, budget)?;
	ensure!(shadow == source, "reverse mismatch, shadow discarded");
	result
}

/// Maximize the worst paired development gain, breaking ties by fewer
/// changes and original proposal order. A failed holdout never selects a
/// runner-up. The only returned artifact is a receipt. A panic drops the
/// private allocation without writing through the immutable source.
pub fn preview<B: Backend>(
	host: &B,
	policy: &Policy,
	source: &[u8],
	proposals: &[&[u8]],
) -> Result<Option<Preview>> {
	ensure!(
		!source.is_empty() && source.len().is_multiple_of(4) && digest(source) == policy.source,
		"source binding"
	);
	ensure!(
		policy.development != policy.holdout && policy.development_end_ms < policy.holdout_start_ms,
		"overlapping evidence"
	);
	ensure!(
		policy.max_l2.is_finite() && policy.max_l2 > 0. && policy.max_writes > 0,
		"invalid limits"
	);
	let base = host.measure(source, policy.development)?;
	let mut best = None;
	for &image in proposals {
		let writes = inspect(source, image, policy)?;
		let panel = replay(host, source, image, policy.development, policy.max_writes)?;
		let (gain, valid) = relative(&base, &panel)?;
		if valid
			&& gain > 0
			&& best.is_none_or(|(old, n, _)| gain > old || (gain == old && writes < n))
		{
			best = Some((gain, writes, image));
		}
	}
	let Some((development_gain, writes, image)) = best else {
		return Ok(None);
	};
	let holdout = host.measure(source, policy.holdout)?;
	let trial = replay(host, source, image, policy.holdout, policy.max_writes)?;
	let (holdout_gain, valid) = relative(&holdout, &trial)?;
	Ok(Some(Preview {
		candidate: digest(image),
		writes,
		development_gain,
		holdout_gain,
		passes_offline: valid && holdout_gain > 0,
		restored: digest(source),
	}))
}
