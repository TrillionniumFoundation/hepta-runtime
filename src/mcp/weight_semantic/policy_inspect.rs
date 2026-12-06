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
//! Native policy inspection using the same ordered encoder as endpoint replay.
//!
//! The caller supplies only checkpoint/public bytes and causal traces. The
//! actual network policy is a first-legal maximum of its own six scores; no
//! teacher row, chosen action, hidden vector, or external cost enters this API.
//! This pure core owns no worker permit or durable journal. Its composite
//! caller must retain both across admission, this call, and serialization.

use super::{
	digest_ok, hex, legal, sha, sigmoid, Engine, ReplayParams, State, MAX_CHECKPOINT_BYTES,
	MAX_REQUEST_BYTES, MAX_TRACES,
};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use std::collections::HashSet;
use std::time::{Duration, Instant};

pub(crate) const PROFILE: &str = "hepta.joint-renewal.policy-inspect.v1";
const MAX_RESULT_BYTES: usize = 1024 * 1024;

/// Internally generated words are available to the exact verifier. JSON uses
/// complete little-endian hex so intermediaries cannot round u64 values.
#[derive(Debug, Serialize)]
pub(crate) struct NativePolicyRow {
	pub source_row: u32,
	pub state: State,
	pub state_key_hex: String,
	pub state_sha256: String,
	pub legal: [bool; 6],
	#[serde(skip_serializing)]
	pub hidden_words: [u64; 49],
	pub hidden_f64_le_hex: String,
	pub hidden_sha256: String,
	#[serde(skip_serializing)]
	pub score_words: [u64; 6],
	pub scores_f64_le_hex: String,
	pub actual_policy_action: usize,
}

#[derive(Debug, Serialize)]
pub(crate) struct PolicyInspection {
	pub schema: &'static str,
	pub profile: &'static str,
	pub checkpoint_sha256: String,
	pub public_sha256: String,
	pub core_source_sha256: String,
	pub inspector_source_sha256: String,
	pub semantic_contract_sha256: String,
	pub action_names: [&'static str; 6],
	pub encoder_evaluations_completed: usize,
	pub rows: Vec<NativePolicyRow>,
	pub states_reconstructed_from_causal_traces: bool,
	pub hidden_program_reexecuted: bool,
	pub teacher_program_reexecuted: bool,
	pub supplied_checkpoint_law_only: bool,
	pub rounded_binary64_not_interval_proof: bool,
	pub external_source_authenticated: bool,
	pub independent_bit_equivalence_qualified: bool,
	pub ndu_value_evaluated: bool,
	pub weights_modified: bool,
	pub production_eligible: bool,
	pub wall_seconds: f64,
}

fn actual_action(scores: &[f64; 6], mask: &[bool; 6]) -> Result<usize> {
	ensure!(
		scores.iter().all(|x| x.is_finite()),
		"nonfinite actual policy score"
	);
	let mut winner: Option<usize> = None;
	for (index, allowed) in mask.iter().enumerate() {
		if *allowed
			&& match winner {
				None => true,
				Some(previous) => scores[index] > scores[previous],
			} {
			winner = Some(index);
		}
	}
	winner.context("actual policy has no legal action")
}

fn word_hex(words: &[u64]) -> String {
	hex(&words
		.iter()
		.flat_map(|word| word.to_le_bytes())
		.collect::<Vec<_>>())
}

/// Inspect at most 128 causal traces within the caller's unrenewed deadline.
///
/// A source SHA binds compiled bytes, not a compiler, executable, physical law,
/// completed qualification, or permission to edit. No native equivalence or
/// NDU quality is inferred from a successful function return.
pub(crate) fn inspect_until(params: &ReplayParams, outer_end: Instant) -> Result<PolicyInspection> {
	let start = Instant::now();
	let end = outer_end.min(start + Duration::from_secs(30));
	ensure!(
		start < end,
		"policy inspection deadline expired before admission"
	);
	ensure!(
		params.profile == PROFILE,
		"unsupported policy inspection profile"
	);
	ensure!(
		params.checkpoint_json.len() <= MAX_CHECKPOINT_BYTES
			&& params.public_json.len() <= 16 * 1024,
		"policy inspection input byte budget exceeded"
	);
	ensure!(
		!params.traces.is_empty() && params.traces.len() <= MAX_TRACES,
		"policy inspection trace count outside 1..128"
	);
	ensure!(
		params.traces.iter().all(|trace| trace.steps.len() <= 6),
		"policy inspection trace exceeds six action boundaries"
	);
	let mut ids = HashSet::new();
	ensure!(
		params
			.traces
			.iter()
			.all(|trace| ids.insert(trace.source_row)),
		"duplicate policy inspection source row"
	);
	ensure!(
		digest_ok(&params.expected_checkpoint_sha256)
			&& digest_ok(&params.expected_public_sha256)
			&& sha(params.checkpoint_json.as_bytes()) == params.expected_checkpoint_sha256
			&& sha(params.public_json.as_bytes()) == params.expected_public_sha256,
		"policy inspection input digest mismatch"
	);
	ensure!(
		serde_json::to_vec(params)?.len() <= MAX_REQUEST_BYTES,
		"policy inspection request byte budget exceeded"
	);
	let model = serde_json::from_str(&params.checkpoint_json)
		.map_err(|_| anyhow::anyhow!("policy inspection checkpoint schema"))?;
	let public = serde_json::from_str(&params.public_json)
		.map_err(|_| anyhow::anyhow!("policy inspection public schema"))?;
	ensure!(
		Instant::now() < end,
		"policy inspection deadline expired during admission"
	);
	let mut engine = Engine::new(model, public, end)?;
	let mut rows = Vec::with_capacity(params.traces.len());
	for trace in &params.traces {
		engine.check_deadline()?;
		let state = engine.state_for_trace(trace)?;
		let prediction = engine.encode_prediction(&state)?;
		let learned = sigmoid(prediction.out[3]);
		let scores = [
			0.,
			prediction.out[0],
			prediction.out[1],
			prediction.out[2],
			1. - 2. * learned,
			2. * learned - 1.,
		];
		let mask = legal(&engine.public, &state);
		let chosen = actual_action(&scores, &mask)?;
		ensure!(
			prediction.hidden.len() == 48
				&& prediction
					.hidden
					.iter()
					.all(|value| value.is_finite() && value.abs() <= 1.),
			"policy inspection requires finite bounded 48-unit tanh output"
		);
		let hidden_words = std::array::from_fn(|index| {
			if index == 48 {
				1.0_f64.to_bits()
			} else {
				prediction.hidden[index].to_bits()
			}
		});
		let score_words = scores.map(f64::to_bits);
		let hidden_raw = hidden_words
			.iter()
			.flat_map(|word| word.to_le_bytes())
			.collect::<Vec<_>>();
		let state_key = serde_json::to_vec(&state).context("complete native State key")?;
		rows.push(NativePolicyRow {
			source_row: trace.source_row,
			state,
			state_key_hex: hex(&state_key),
			state_sha256: sha(&state_key),
			legal: mask,
			hidden_words,
			hidden_f64_le_hex: hex(&hidden_raw),
			hidden_sha256: sha(&hidden_raw),
			score_words,
			scores_f64_le_hex: word_hex(&score_words),
			actual_policy_action: chosen,
		});
	}
	let result = PolicyInspection {
		schema: "hepta.weight-native-policy-inspection.result.v1",
		profile: PROFILE,
		checkpoint_sha256: params.expected_checkpoint_sha256.clone(),
		public_sha256: params.expected_public_sha256.clone(),
		core_source_sha256: sha(include_bytes!("lib.rs")),
		inspector_source_sha256: sha(include_bytes!("policy_inspect.rs")),
		semantic_contract_sha256: sha(include_bytes!("target_contract.json")),
		action_names: ["STOP", "WAIT", "READ", "REPAIR", "SUBMIT0", "SUBMIT1"],
		encoder_evaluations_completed: rows.len(),
		rows,
		states_reconstructed_from_causal_traces: true,
		hidden_program_reexecuted: true,
		teacher_program_reexecuted: false,
		supplied_checkpoint_law_only: true,
		rounded_binary64_not_interval_proof: true,
		external_source_authenticated: false,
		independent_bit_equivalence_qualified: false,
		ndu_value_evaluated: false,
		weights_modified: false,
		production_eligible: false,
		wall_seconds: start.elapsed().as_secs_f64(),
	};
	ensure!(
		serde_json::to_vec(&result)?.len() <= MAX_RESULT_BYTES,
		"policy inspection result exceeds byte budget"
	);
	ensure!(
		Instant::now() < end,
		"policy inspection deadline expired during result serialization"
	);
	Ok(result)
}

#[cfg(test)]
#[path = "policy_inspect_tests.rs"]
mod policy_inspect_tests;
