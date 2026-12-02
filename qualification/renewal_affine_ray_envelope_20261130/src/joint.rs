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
//! Necessary common-alpha domains across all legal rivals at one state.
use super::{algorithm_sha, build, hex, word_hex, Dyadic, Envelope, Work};
use anyhow::{ensure, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

pub const COMMON_ALPHA_PROFILE: &str = "hepta.renewal.affine-ray49-common-alpha.v1";
const ONE_KEY: u64 = 0x3ff0_0000_0000_0000;
const MAX_SEARCH_STEPS: u8 = 63;
const MAX_JOINT_EVIDENCE_BYTES: usize = 64 * 1024;

fn encode<T: Serialize>(value: &T, work: &mut Work) -> Result<Vec<u8>> {
	work.add("joint_evidence_encodings_attempted")?;
	let bytes = serde_json::to_vec(value)?;
	ensure!(
		bytes.len() <= MAX_JOINT_EVIDENCE_BYTES,
		"joint evidence byte cap"
	);
	work.check()?;
	Ok(bytes)
}

/// Inclusive represented values in [0,1]. Numerical zero has the +0 key.
/// JSON carries complete little-endian words, never lossy u64 JSON numbers.
#[derive(Clone, Debug, Serialize)]
pub struct AlphaDomain {
	f64_le_hex: [String; 2],
	#[serde(skip)]
	keys: [u64; 2],
}
impl AlphaDomain {
	pub fn new(lower: f64, upper: f64) -> Result<Self> {
		ensure!(
			lower.is_finite() && upper.is_finite() && 0. <= lower && lower <= upper && upper <= 1.,
			"inclusive finite alpha domain in [0,1]"
		);
		let words = [lower, upper].map(|x| if x == 0. { 0. } else { x });
		Self::from_keys(words[0].to_bits(), words[1].to_bits())
	}
	fn from_keys(lower: u64, upper: u64) -> Result<Self> {
		ensure!(
			lower <= upper && upper <= ONE_KEY,
			"nonnegative finite alpha word keys"
		);
		Ok(Self {
			f64_le_hex: [
				word_hex(f64::from_bits(lower)),
				word_hex(f64::from_bits(upper)),
			],
			keys: [lower, upper],
		})
	}
	pub fn words(&self) -> [f64; 2] {
		self.keys.map(f64::from_bits)
	}
	pub fn contains(&self, value: f64) -> bool {
		if !value.is_finite() || !(0.0..=1.0).contains(&value) {
			return false;
		}
		let key = if value == 0. { 0 } else { value.to_bits() };
		self.keys[0] <= key && key <= self.keys[1]
	}
}

/// Built from one H49 and three complete pairs of row endpoints.
/// The fixed terminal words and legal mask remain unauthenticated source inputs.
#[derive(Debug, Serialize)]
pub struct StateEnvelopes {
	profile: &'static str,
	input_f64_le_sha256: String,
	algorithm_source_sha256: String,
	hash_scope: &'static str,
	mutable_action_envelopes: [Envelope; 3],
	fixed_terminal_score_f64_le_hex: [String; 3],
	legal: [bool; 6],
	same_hidden_words_used: bool,
	numerical_premises_authenticated: bool,
	state_model_and_terminal_sources_authenticated: bool,
	legal_mask_authenticated: bool,
	#[serde(skip)]
	fixed_terminal_scores: [Dyadic; 3],
}
impl StateEnvelopes {
	/// Mutable actions are 1,2,3; fixed terminal actions are 0,4,5, in that order.
	pub fn build(
		hidden: &[f64; 49],
		parent: &[[f64; 49]; 3],
		endpoint: &[[f64; 49]; 3],
		fixed_terminals: [f64; 3],
		legal: [bool; 6],
		work: &mut Work,
	) -> Result<Self> {
		work.add("joint_states_attempted")?;
		ensure!(legal.iter().any(|x| *x), "at least one legal action");
		ensure!(
			fixed_terminals.iter().all(|x| x.is_finite()),
			"finite fixed terminal scores"
		);
		let fixed_terminal_scores = [
			Dyadic::from_f64(fixed_terminals[0], work)?,
			Dyadic::from_f64(fixed_terminals[1], work)?,
			Dyadic::from_f64(fixed_terminals[2], work)?,
		];
		let mutable_action_envelopes = [
			build(hidden, &parent[0], &endpoint[0], work)?,
			build(hidden, &parent[1], &endpoint[1], work)?,
			build(hidden, &parent[2], &endpoint[2], work)?,
		];
		let mut digest = Sha256::new();
		digest.update(COMMON_ALPHA_PROFILE.as_bytes());
		for value in hidden
			.iter()
			.chain(parent.iter().flatten())
			.chain(endpoint.iter().flatten())
		{
			digest.update(value.to_le_bytes());
		}
		for value in fixed_terminals {
			digest.update(value.to_le_bytes());
		}
		digest.update(legal.map(u8::from));
		let result = Self {
			profile: COMMON_ALPHA_PROFILE,
			input_f64_le_sha256: hex(&digest.finalize()),
			algorithm_source_sha256: algorithm_sha(),
			hash_scope: "four algorithm source bodies; not Cargo/toolchain/ELF",
			mutable_action_envelopes,
			fixed_terminal_score_f64_le_hex: fixed_terminals.map(word_hex),
			legal,
			same_hidden_words_used: true,
			numerical_premises_authenticated: false,
			state_model_and_terminal_sources_authenticated: false,
			legal_mask_authenticated: false,
			fixed_terminal_scores,
		};
		encode(&result, work)?;
		work.add("joint_states_completed")?;
		Ok(result)
	}
	pub fn canonical_evidence(&self, work: &mut Work) -> Result<Vec<u8>> {
		encode(self, work)
	}
	pub fn mutable_envelopes(&self) -> &[Envelope; 3] {
		&self.mutable_action_envelopes
	}
	pub fn legal(&self) -> [bool; 6] {
		self.legal
	}
	pub fn candidate_window(
		&self,
		action: u8,
		domain: &AlphaDomain,
		work: &mut Work,
	) -> Result<CandidateWindow> {
		let zero = Dyadic::zero();
		let bands = [
			ScoreBand::fixed(&self.fixed_terminal_scores[0], &zero),
			ScoreBand::envelope(&self.mutable_action_envelopes[0]),
			ScoreBand::envelope(&self.mutable_action_envelopes[1]),
			ScoreBand::envelope(&self.mutable_action_envelopes[2]),
			ScoreBand::fixed(&self.fixed_terminal_scores[1], &zero),
			ScoreBand::fixed(&self.fixed_terminal_scores[2], &zero),
		];
		let (window, checked_rivals) = necessary_window(&bands, self.legal, action, domain, work)?;
		let result = CandidateWindow {
			profile: COMMON_ALPHA_PROFILE,
			state_input_f64_le_sha256: self.input_f64_le_sha256.clone(),
			algorithm_source_sha256: self.algorithm_source_sha256.clone(),
			action,
			legal: self.legal,
			original_domain: domain.clone(),
			window,
			checked_rivals,
			lowest_index_ties: true,
			nonempty_is_only_necessary: true,
			numerical_premises_authenticated: false,
			state_model_and_terminal_sources_authenticated: false,
			source_or_pruning_authority: false,
		};
		encode(&result, work)?;
		work.add("joint_windows_completed")?;
		Ok(result)
	}
}

/// A null window excludes an action only under the bound, mask and tie premises.
/// This type has no deserializer and cannot grant graph, model or mutation rights.
#[derive(Debug, Serialize)]
pub struct CandidateWindow {
	profile: &'static str,
	state_input_f64_le_sha256: String,
	algorithm_source_sha256: String,
	action: u8,
	legal: [bool; 6],
	original_domain: AlphaDomain,
	window: Option<AlphaDomain>,
	checked_rivals: [bool; 6],
	lowest_index_ties: bool,
	nonempty_is_only_necessary: bool,
	numerical_premises_authenticated: bool,
	state_model_and_terminal_sources_authenticated: bool,
	source_or_pruning_authority: bool,
}
impl CandidateWindow {
	pub fn window(&self) -> Option<&AlphaDomain> {
		self.window.as_ref()
	}
	pub fn canonical_evidence(&self, work: &mut Work) -> Result<Vec<u8>> {
		encode(self, work)
	}
}

#[derive(Clone, Copy)]
struct ScoreBand<'a> {
	intercept: &'a Dyadic,
	slope: &'a Dyadic,
	error: &'a Dyadic,
}
impl<'a> ScoreBand<'a> {
	fn envelope(value: &'a Envelope) -> Self {
		Self {
			intercept: &value.intercept,
			slope: &value.slope,
			error: &value.error,
		}
	}
	fn fixed(value: &'a Dyadic, zero: &'a Dyadic) -> Self {
		Self {
			intercept: value,
			slope: zero,
			error: zero,
		}
	}
}

fn necessary_window(
	bands: &[ScoreBand<'_>; 6],
	legal: [bool; 6],
	action: u8,
	domain: &AlphaDomain,
	work: &mut Work,
) -> Result<(Option<AlphaDomain>, [bool; 6])> {
	work.add("joint_windows_attempted")?;
	let action = action as usize;
	ensure!(action < 6 && legal[action], "one legal candidate action");
	for band in bands {
		ensure!(
			!band.error.cmp(&Dyadic::zero(), work)?.is_lt(),
			"nonnegative error bound"
		);
	}
	let mut keys = domain.keys;
	let mut checked = [false; 6];
	for rival in 0..6 {
		if rival == action || !legal[rival] {
			continue;
		}
		work.add("joint_rival_inequalities_attempted")?;
		let a = bands[action];
		let j = bands[rival];
		let c = a
			.intercept
			.sub(j.intercept, work)?
			.add(a.error, work)?
			.add(j.error, work)?;
		let d = a.slope.sub(j.slope, work)?;
		checked[rival] = true;
		match half_window(keys, &c, &d, rival < action, work)? {
			Some(next) => keys = next,
			None => return Ok((None, checked)),
		}
	}
	Ok((Some(AlphaDomain::from_keys(keys[0], keys[1])?), checked))
}

fn accepts(key: u64, c: &Dyadic, d: &Dyadic, strict: bool, work: &mut Work) -> Result<bool> {
	work.add("joint_sign_evaluations_attempted")?;
	let alpha = Dyadic::from_f64(f64::from_bits(key), work)?;
	let value = c.add(&d.mul(&alpha, work)?, work)?;
	let order = value.cmp(&Dyadic::zero(), work)?;
	Ok(if strict {
		order.is_gt()
	} else {
		!order.is_lt()
	})
}

/// Only this necessary affine expression is monotone, not the actual score.
fn half_window(
	keys: [u64; 2],
	c: &Dyadic,
	d: &Dyadic,
	strict: bool,
	work: &mut Work,
) -> Result<Option<[u64; 2]>> {
	let slope = d.cmp(&Dyadic::zero(), work)?;
	if slope.is_eq() {
		let order = c.cmp(&Dyadic::zero(), work)?;
		let valid = if strict {
			order.is_gt()
		} else {
			!order.is_lt()
		};
		return Ok(if valid { Some(keys) } else { None });
	}
	let increasing = slope.is_gt();
	let [mut low, mut high] = keys;
	let good_endpoint = if increasing { low } else { high };
	if accepts(good_endpoint, c, d, strict, work)? {
		return Ok(Some(keys));
	}
	let other_endpoint = if increasing { high } else { low };
	if !accepts(other_endpoint, c, d, strict, work)? {
		return Ok(None);
	}
	let mut steps = 0_u8;
	while high - low > 1 {
		steps += 1;
		ensure!(steps <= MAX_SEARCH_STEPS, "bounded F64-key bisection");
		work.add("joint_word_bisections_attempted")?;
		let middle = low + (high - low) / 2;
		if accepts(middle, c, d, strict, work)? == increasing {
			high = middle;
		} else {
			low = middle;
		}
	}
	let (boundary, adjacent) = if increasing {
		(high, high - 1)
	} else {
		(low, low + 1)
	};
	ensure!(
		accepts(boundary, c, d, strict, work)? && !accepts(adjacent, c, d, strict, work)?,
		"necessary half-window exact adjacent-word readback"
	);
	Ok(Some(if increasing {
		[high, keys[1]]
	} else {
		[keys[0], low]
	}))
}

#[cfg(test)]
#[path = "joint_tests.rs"]
mod tests;

#[path = "joint_events.rs"]
mod events;
pub use events::{build_event_plan, EventCell, EventChange, EventLimits, EventPlan, EVENT_PROFILE};
