// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit immutable-base program with a Q head and an analytic terminal selector.
//! Selector zero is the original score function, including its original F64 words.

use super::*;

pub const RAW_PROFILE: &str =
	"hepta.joint-renewal.analytic-terminal-q147.raw-policy-delta-guard.v1";
pub const NORMALIZED_PROFILE: &str =
	"hepta.joint-renewal.analytic-terminal-q147.normalized-policy-delta-guard.v1";
pub const HEAD_WORDS: usize = 147;
pub const WORDS: usize = b49::NETWORK_WORDS + HEAD_WORDS + 1;
pub const SELECTOR_INDEX: usize = WORDS - 1;
pub const ARITHMETIC: &str = "hepta.analytic-terminal-q147.f64-nearest-even.selector01.v1";

pub(super) fn is_q_index(index: usize) -> bool {
	(4128..4272).contains(&index) || (4320..4323).contains(&index)
}

pub(super) fn head(network: &Network) -> Result<[f64; HEAD_WORDS]> {
	let values: Vec<_> = network
		.w2
		.iter()
		.zip(&network.b2)
		.take(3)
		.flat_map(|(row, bias)| row.iter().copied().chain(std::iter::once(*bias)))
		.collect();
	values
		.try_into()
		.map_err(|_| anyhow::anyhow!("Q147 row/bias geometry"))
}

pub(super) fn selector(word: f64) -> Result<bool> {
	match word.to_bits() {
		0 => Ok(false),
		bits if bits == 1_f64.to_bits() => Ok(true),
		_ => bail!("analytic-terminal program selector must be exact positive zero or one"),
	}
}

pub(super) struct Scores {
	pub scores: [f64; 6],
	pub endpoint: f64,
	pub selector_word: f64,
	pub appended_q_head_calls: u8,
}

pub(super) fn scores(
	encoded: &EncodedPrediction,
	head: &[f64; HEAD_WORDS],
	selector_word: f64,
) -> Result<Scores> {
	let enabled = selector(selector_word)?;
	ensure!(
		encoded.hidden.len() == 48 && encoded.out.len() == 4 && encoded.bank.len() == 9,
		"analytic-terminal source geometry"
	);
	let endpoint = encoded.bank[7];
	ensure!(endpoint.is_finite(), "nonfinite native endpoint bank word");
	// Do not recompute Q or terminal expressions in the neutral branch: it is the
	// original score program, rather than a mathematically equivalent surrogate.
	let values = if enabled {
		ensure!(
			head.iter().all(|x| x.is_finite()),
			"nonfinite appended Q word"
		);
		let mut values = [0.; 6];
		for row in 0..3 {
			values[row + 1] =
				dot(&head[row * 49..row * 49 + 48], &encoded.hidden) + head[row * 49 + 48];
		}
		values[4] = 1. - 2. * endpoint;
		values[5] = 2. * endpoint - 1.;
		values
	} else {
		super::policy::scores(encoded)
	};
	ensure!(
		values.iter().all(|x| x.is_finite()),
		"nonfinite analytic-terminal score"
	);
	Ok(Scores {
		scores: values,
		endpoint,
		selector_word,
		appended_q_head_calls: if enabled { 1 } else { 0 },
	})
}

#[derive(Serialize)]
pub struct AuditEdge {
	pub next_state_index: usize,
	pub mass_interval_f64_le_hex: String,
	pub fee_f64_le_hex: String,
}

#[derive(Serialize)]
pub struct AuditRow {
	pub native_state_index: usize,
	pub state: State,
	pub state_key_hex: String,
	pub state_sha256: String,
	pub hidden_f64_le_hex: String,
	pub base_head_f64_le_hex: String,
	pub baseline_scores_f64_le_hex: String,
	pub candidate_scores_f64_le_hex: String,
	pub endpoint_and_selector_f64_le_hex: String,
	pub endpoint_interval_f64_le_hex: String,
	pub positive_reward_interval_f64_le_hex: String,
	pub continuation_edges: [Vec<AuditEdge>; 3],
	pub legal: [bool; 6],
	pub baseline_action: usize,
	pub candidate_action: usize,
	pub native_body_call_indicator: u8,
	pub native_appended_q_head_call_indicator: u8,
}

pub(super) fn words(values: &[f64]) -> String {
	hex(&values
		.iter()
		.flat_map(|x| x.to_le_bytes())
		.collect::<Vec<_>>())
}

pub(super) fn audit_row(
	state: &State,
	encoded: &EncodedPrediction,
	baseline: [f64; 6],
	details: &Scores,
	legal: [bool; 6],
	actions: [usize; 2],
) -> Result<AuditRow> {
	let key = b49::full_key(state)?;
	let mut hidden = encoded.hidden.clone();
	hidden.push(1.);
	Ok(AuditRow {
		native_state_index: 0,
		state: state.clone(),
		state_key_hex: hex(&key),
		state_sha256: sha(&key),
		hidden_f64_le_hex: words(&hidden),
		base_head_f64_le_hex: words(&encoded.out),
		baseline_scores_f64_le_hex: words(&baseline),
		candidate_scores_f64_le_hex: words(&details.scores),
		endpoint_and_selector_f64_le_hex: words(&[details.endpoint, details.selector_word]),
		endpoint_interval_f64_le_hex: String::new(),
		positive_reward_interval_f64_le_hex: String::new(),
		continuation_edges: std::array::from_fn(|_| Vec::new()),
		legal,
		baseline_action: actions[0],
		candidate_action: actions[1],
		native_body_call_indicator: 1,
		native_appended_q_head_call_indicator: details.appended_q_head_calls,
	})
}

#[cfg(test)]
#[path = "analytic_terminal_tests.rs"]
mod tests;
