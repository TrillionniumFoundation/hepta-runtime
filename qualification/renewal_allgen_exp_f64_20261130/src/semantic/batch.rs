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
//! State-only PR215 trace, with qualified finite FMA tanh and clipped exp.
//! Supplied state order is authenticated by the external frozen protocol.
//! Same-z reference activations are separate diagnostics and never enter readout.

use super::{digest_ok, public_features, sha, Engine, State, H, MAX_CHECKPOINT_BYTES};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

pub const PROFILE: &str = "hepta.renewal.allgen-exp-supplied-state-f64.v1";
pub const MAX_INPUT_BYTES: usize = 6 * 1024 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_STATES: usize = 1024;

type Readout = (Vec<f64>, [f64; 6], Vec<f64>, Vec<f64>, [f64; 4]);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchParams {
	pub profile: String,
	pub checkpoint_json: String,
	pub expected_checkpoint_sha256: String,
	pub expected_head_f64_le_sha256: String,
	pub public_json: String,
	pub expected_public_sha256: String,
	pub states_json: String,
	pub expected_states_json_sha256: String,
	pub reference_z_bits: Vec<Vec<u64>>,
	pub expected_reference_z_f64_le_sha256: String,
}

#[derive(Debug, Serialize)]
pub struct TraceRow {
	pub state_bits_sha256: String,
	pub x85: Vec<u64>,
	pub z48: Vec<u64>,
	pub hidden49: Vec<u64>,
	pub logits4: Vec<u64>,
	pub scores6: Vec<u64>,
	pub reference_z_fused48: Vec<u64>,
	pub reference_z_unfused48: Vec<u64>,
}

#[derive(Debug, Serialize)]
pub struct BatchResult {
	pub schema: &'static str,
	pub checkpoint_sha256: String,
	pub public_sha256: String,
	pub states_json_sha256: String,
	pub reference_z_f64_le_sha256: String,
	pub head_f64_le_sha256: String,
	pub fit: u32,
	pub rows: Vec<TraceRow>,
	pub mass_cache_states: usize,
	pub hidden_forwards: usize,
	pub head_forwards: usize,
	pub tanh_fused_words: usize,
	pub tanh_unfused_words: usize,
	pub graph_generations: usize,
	pub teacher_representatives: usize,
	pub bellman_cache_states: usize,
	pub action_selections: usize,
	pub gradients: usize,
	pub optimizer_steps: usize,
	pub weight_writes: usize,
	pub old_pr220_replayed: bool,
	pub production_adoption_eligible: bool,
	pub mxcsr_before: u32,
	pub mxcsr_after: u32,
}

fn compatible_tanh(value: f64) -> f64 {
	match hepta_numpy_tanh_compat::evaluate_finite(value) {
		Ok(record) => f64::from_bits(record.fused),
		Err(_) => f64::NAN,
	}
}

fn state_bits(state: &State) -> Vec<u8> {
	let mut bytes = Vec::with_capacity(128 + state.history.len() * 32);
	let mut word = |value: u64| bytes.extend(value.to_le_bytes());
	word(state.tick as u64);
	word(state.budget as u64);
	word(u64::from(state.broken));
	word(state.last_symbol as i64 as u64);
	word(state.last_reliability.to_bits());
	word(state.elapsed.to_bits());
	word(state.charges.to_bits());
	word(u64::from(state.terminal));
	word(state.submitted.map_or(256, u64::from));
	word(u64::from(state.pending.is_some()));
	if let Some(pending) = &state.pending {
		word(pending.source_tick as u64);
		word(pending.due_tick as u64);
	}
	word(state.history.len() as u64);
	for event in &state.history {
		word(event.source_tick as u64);
		word(event.observation_tick as u64);
		word(event.observation as u64);
		word(event.reliability.to_bits());
	}
	bytes
}

fn sum_fixed<const N: usize>(products: &[f64; N]) -> f64 {
	debug_assert!((8..=128).contains(&N));
	let bulk = N - N % 8;
	let mut lanes = [0.; 8];
	lanes.copy_from_slice(&products[..8]);
	for chunk in products[8..bulk].chunks_exact(8) {
		for (sum, value) in lanes.iter_mut().zip(chunk) {
			*sum += value;
		}
	}
	let mut result = ((lanes[0] + lanes[1]) + (lanes[2] + lanes[3]))
		+ ((lanes[4] + lanes[5]) + (lanes[6] + lanes[7]));
	for value in &products[bulk..] {
		result += value;
	}
	// np.sum starts its add-reduction at +0, including for all -0 products.
	0. + result
}

fn readout(engine: &mut Engine, state: &State) -> Result<Readout> {
	let mass = engine.mass(state)?;
	let mut input = public_features(&engine.public, state);
	input.extend(&mass);
	for horizon in [(state.tick + 1).min(6), (state.tick + 2).min(6), 6] {
		let future = engine.future(&mass, state.tick, horizon);
		for threshold in [-0.5, 0., 0.5] {
			input.push(engine.probability(&future, threshold));
		}
	}
	ensure!(input.len() == 85, "complete graph feature width");
	let network = &engine.model.network;
	let mut preactivation = Vec::with_capacity(H);
	let mut hidden: Vec<_> = network
		.w1
		.iter()
		.zip(&network.b1)
		.map(|(weights, bias)| {
			let products: [f64; 85] = std::array::from_fn(|i| weights[i] * input[i]);
			let z = sum_fixed(&products) + bias;
			preactivation.push(z);
			compatible_tanh(z)
		})
		.collect();
	hidden.push(1.);
	let mut output = [0.; 4];
	for (row, result) in output.iter_mut().enumerate() {
		let mut products = [0.; 49];
		for (i, value) in products.iter_mut().enumerate() {
			let weight = if i == H {
				network.b2[row]
			} else {
				network.w2[row][i]
			};
			*value = weight * hidden[i];
		}
		*result = sum_fixed(&products);
	}
	ensure!(
		hidden.len() == 49 && hidden.iter().chain(&output).all(|x| x.is_finite()),
		"nonfinite complete graph readout"
	);
	let belief_word = hepta_numpy_exp_compat::evaluate_logit(output[3])
		.map_err(anyhow::Error::msg)?
		.belief;
	let belief = f64::from_bits(belief_word);
	Ok((
		hidden,
		[
			0.,
			output[0],
			output[1],
			output[2],
			1. - 2. * belief,
			2. * belief - 1.,
		],
		input,
		preactivation,
		output,
	))
}

fn validate_state(state: &State) -> Result<()> {
	ensure!(
		state.tick <= 6 && state.budget <= 3,
		"bounded state tick and budget"
	);
	ensure!(
		!state.terminal && state.submitted.is_none(),
		"decision state required"
	);
	ensure!((-1..=1).contains(&state.last_symbol), "last symbol range");
	ensure!(
		state.last_reliability.is_finite()
			&& (0.5..=1.).contains(&state.last_reliability)
			&& state.elapsed.is_finite()
			&& (0.0..=20.).contains(&state.elapsed)
			&& state.charges.is_finite()
			&& (0.0..=100.).contains(&state.charges),
		"finite state scalars"
	);
	if let Some(pending) = &state.pending {
		ensure!(
			pending.source_tick <= state.tick
				&& pending.due_tick > state.tick
				&& pending.due_tick <= 6,
			"bounded pending request"
		);
	}
	ensure!(state.history.len() <= 6, "bounded observation history");
	let mut previous = 0;
	for event in &state.history {
		ensure!(
			event.source_tick < event.observation_tick
				&& event.observation_tick > previous
				&& event.observation_tick <= state.tick
				&& event.observation <= 1
				&& event.reliability.is_finite()
				&& (0.5..=1.).contains(&event.reliability),
			"bounded ordered observation event"
		);
		previous = event.observation_tick;
	}
	Ok(())
}

pub fn evaluate(params: &BatchParams, before: u32) -> Result<BatchResult> {
	let deadline = Instant::now() + Duration::from_secs(30);
	ensure!(params.profile == PROFILE, "new state-only profile required");
	ensure!(before & 0xe040 == 0, "RN gradual mode required");
	ensure!(
		params.checkpoint_json.len() <= MAX_CHECKPOINT_BYTES
			&& params.public_json.len() <= 16 * 1024
			&& params.states_json.len() <= 1024 * 1024,
		"bounded semantic inputs"
	);
	for (raw, expected) in [
		(
			params.checkpoint_json.as_bytes(),
			&params.expected_checkpoint_sha256,
		),
		(
			params.public_json.as_bytes(),
			&params.expected_public_sha256,
		),
		(
			params.states_json.as_bytes(),
			&params.expected_states_json_sha256,
		),
	] {
		ensure!(
			digest_ok(expected) && sha(raw) == *expected,
			"input digest mismatch"
		);
	}
	let states: Vec<State> = serde_json::from_str(&params.states_json).context("state schema")?;
	ensure!(
		!states.is_empty() && states.len() <= MAX_STATES,
		"state count"
	);
	ensure!(
		params.reference_z_bits.len() == states.len(),
		"reference row extent"
	);
	for state in &states {
		validate_state(state)?;
	}
	let mut reference_bytes = Vec::with_capacity(states.len() * H * 8);
	for row in &params.reference_z_bits {
		ensure!(row.len() == H, "complete reference z48");
		for word in row {
			ensure!(f64::from_bits(*word).is_finite(), "finite reference z");
			reference_bytes.extend(word.to_le_bytes());
		}
	}
	ensure!(
		digest_ok(&params.expected_reference_z_f64_le_sha256)
			&& sha(&reference_bytes) == params.expected_reference_z_f64_le_sha256,
		"reference z digest mismatch"
	);
	let model = serde_json::from_str(&params.checkpoint_json).context("checkpoint schema")?;
	let public = serde_json::from_str(&params.public_json).context("public task schema")?;
	let mut engine = Engine::new(model, public, deadline)?;
	let head_bytes: Vec<u8> = engine
		.model
		.network
		.w2
		.iter()
		.zip(&engine.model.network.b2)
		.flat_map(|(row, bias)| row.iter().chain(std::iter::once(bias)))
		.flat_map(|value| value.to_le_bytes())
		.collect();
	let head_sha = sha(&head_bytes);
	ensure!(
		digest_ok(&params.expected_head_f64_le_sha256)
			&& head_sha == params.expected_head_f64_le_sha256,
		"complete unchanged head identity"
	);
	let mut rows = Vec::with_capacity(states.len());
	for (state, supplied_z) in states.iter().zip(&params.reference_z_bits) {
		engine.check_deadline()?;
		let mut reference_fused = Vec::with_capacity(H);
		let mut reference_unfused = Vec::with_capacity(H);
		for word in supplied_z {
			let record = hepta_numpy_tanh_compat::evaluate_finite(f64::from_bits(*word))
				.map_err(anyhow::Error::msg)?;
			reference_fused.push(record.fused);
			reference_unfused.push(record.unfused);
		}
		// Supplied reference_z is not an argument or a dependency of readout.
		let (hidden, scores, input, z, logits) = readout(&mut engine, state)?;
		ensure!(
			input.len() == 85 && z.len() == H,
			"complete observed readout extent"
		);
		rows.push(TraceRow {
			state_bits_sha256: sha(&state_bits(state)),
			x85: input.into_iter().map(f64::to_bits).collect(),
			z48: z.into_iter().map(f64::to_bits).collect(),
			hidden49: hidden.into_iter().map(f64::to_bits).collect(),
			logits4: logits.into_iter().map(f64::to_bits).collect(),
			scores6: scores.into_iter().map(f64::to_bits).collect(),
			reference_z_fused48: reference_fused,
			reference_z_unfused48: reference_unfused,
		});
	}
	ensure!(
		engine.values.is_empty() && engine.teacher_representatives.is_empty(),
		"no DP"
	);
	engine.check_deadline()?;
	Ok(BatchResult {
		schema: PROFILE,
		checkpoint_sha256: params.expected_checkpoint_sha256.clone(),
		public_sha256: params.expected_public_sha256.clone(),
		states_json_sha256: params.expected_states_json_sha256.clone(),
		reference_z_f64_le_sha256: params.expected_reference_z_f64_le_sha256.clone(),
		head_f64_le_sha256: head_sha,
		fit: engine.model.fit,
		hidden_forwards: rows.len(),
		head_forwards: rows.len(),
		tanh_fused_words: 2 * H * rows.len(),
		tanh_unfused_words: 2 * H * rows.len(),
		mass_cache_states: engine.mass_cache.len(),
		rows,
		graph_generations: 0,
		teacher_representatives: engine.teacher_representatives.len(),
		bellman_cache_states: engine.values.len(),
		action_selections: 0,
		gradients: 0,
		optimizer_steps: 0,
		weight_writes: 0,
		old_pr220_replayed: false,
		production_adoption_eligible: false,
		mxcsr_before: before,
		mxcsr_after: 0,
	})
}

#[cfg(test)]
#[path = "batch_tests.rs"]
mod batch_tests;
