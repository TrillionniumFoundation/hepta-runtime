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
//! Complete positive-edge decision graph generated from bounded model and law bytes.
//!
//! This has no caller traces, hidden vectors, targets or transition tables. It
//! retains the full represented state, including charge and elapsed-time bits.
//! The fixed Belief chooses a terminal action; the supplied law determines its
//! payoff. Neither the legacy analytic-terminal teacher nor its quotient key
//! participates. Hashes bind bytes but do not authenticate an external owner.

use super::numeric_profile::{self, NumericProfile};
use super::{
	digest_ok, due_request, hex, initial, legal, public_features, sha, sigmoid, successor,
	Completion, Engine, State, H, MAX_CHECKPOINT_BYTES, MAX_REQUEST_BYTES,
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[path = "single_state_diagnostic.rs"]
pub mod single_state_diagnostic;

pub const GRAPH_PROFILE: &str = numeric_profile::LEGACY_GRAPH_PROFILE;
pub const MAX_GRAPH_NODES: usize = 8192;
const MAX_GRAPH_BYTES: usize = 16 * 1024 * 1024;
const SCORE_ARITHMETIC: &str =
	"separate-f64-products-fixed-numpy-2.3.5-pairwise49-then-clipped-sigmoid";
const ENCODER_ARITHMETIC: &str =
	"native-mass-bank-separate-products-numpy-2.3.5-pairwise85-plus-bias-host-tanh";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GraphParams {
	pub profile: String,
	pub checkpoint_json: String,
	pub expected_checkpoint_sha256: String,
	pub public_json: String,
	pub expected_public_sha256: String,
}

#[derive(Debug, Serialize)]
pub struct Edge {
	pub target: usize,
	pub probability: f64,
	pub fee: f64,
}

#[derive(Debug, Serialize)]
pub struct Continuation {
	pub action: u8,
	pub outcomes: Vec<Edge>,
}

#[derive(Debug, Serialize)]
pub struct DecisionNode {
	pub state: State,
	pub state_bits_sha256: String,
	pub hidden: Vec<f64>,
	pub network_scores: [f64; 6],
	/// Actual readout words, observed once. Legacy serialization omits this field.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub raw4_f64_le_words: Option<[u64; 4]>,
	pub legal: [bool; 6],
	/// Indexed by terminal actions [0, 4, 5], from the supplied latent law.
	pub terminal_payoffs: [f64; 3],
	pub fixed_terminal_action: u8,
	pub policy_action: u8,
	pub continuations: Vec<Continuation>,
}

#[derive(Debug, Default, Serialize)]
pub struct Work {
	pub decision_nodes: usize,
	pub hidden_forwards: usize,
	pub head_forwards: usize,
	pub raw4_words_retained: usize,
	pub compatible_tanh_calls_attempted: usize,
	pub compatible_tanh_calls_returned: usize,
	pub compatible_tanh_fused_fma_returned: usize,
	pub compatible_tanh_unfused_mul_add_returned: usize,
	pub law_terminal_evaluations: usize,
	pub positive_edges: usize,
	pub zero_probability_outcomes_omitted: usize,
	pub mass_cache_states: usize,
	pub neural_gradients: usize,
	pub numerical_optimizer_calls: usize,
	pub weight_writes: usize,
}

#[derive(Debug, Serialize)]
pub struct Identity {
	pub profile: &'static str,
	pub checkpoint_sha256: String,
	pub public_sha256: String,
	pub source_sha256: String,
	pub source_hash_scope: Vec<&'static str>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub numeric_math_source_sha256: Option<String>,
	pub content_sha256: String,
	pub head_f64_le_sha256: String,
	pub hidden_f64_le_sha256: String,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub raw4_f64_le_sha256: Option<String>,
	pub scores_f64_le_sha256: String,
	pub fit: u32,
	pub score_arithmetic: &'static str,
	pub encoder_arithmetic: &'static str,
	pub external_source_authenticated: bool,
	pub original_numpy_encoder_and_score_parity_verified: bool,
	pub floating_environment_attested: bool,
	pub exact_probability_and_utility_proof: bool,
	pub model_quality_measured: bool,
	pub global_optimality_certified: bool,
	pub production_adoption_eligible: bool,
	pub model_write_authority_granted: bool,
}

/// Only this source-generating constructor creates this typed graph. There is
/// no Deserialize or mutable accessor that promotes a supplied graph to one.
#[derive(Debug, Serialize)]
pub struct CompleteGraph {
	identity: Identity,
	nodes: Vec<DecisionNode>,
	work: Work,
	maximum_outcome_probability_error: f64,
	wall_seconds_before_result_encoding: f64,
}

impl CompleteGraph {
	pub fn identity(&self) -> &Identity {
		&self.identity
	}
	pub fn nodes(&self) -> &[DecisionNode] {
		&self.nodes
	}
	pub fn work(&self) -> &Work {
		&self.work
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

// The <=128 contiguous DOUBLE reduction in NumPy v2.3.5 loops_utils.h.src.
// Used only for 85 input products and 49 head products; no BLAS or mul_add.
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

fn readout(
	engine: &mut Engine,
	state: &State,
	profile: NumericProfile,
	work: &mut Work,
) -> Result<(Vec<f64>, [f64; 4], [f64; 6])> {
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
	let mut hidden: Vec<_> = network
		.w1
		.iter()
		.zip(&network.b1)
		.map(|(weights, bias)| -> Result<f64> {
			let products: [f64; 85] = std::array::from_fn(|i| weights[i] * input[i]);
			let value = sum_fixed(&products) + bias;
			match profile {
				NumericProfile::LegacyV1 => Ok(value.tanh()),
				NumericProfile::FusedTanhExp235V2 => {
					work.compatible_tanh_calls_attempted += 1;
					let record = hepta_numpy_tanh_compat::evaluate_finite(value)
						.map_err(|error| anyhow::anyhow!(error))?;
					// Retain the original evaluator's extra diagnostic work even under LTO.
					std::hint::black_box(record.unfused);
					work.compatible_tanh_calls_returned += 1;
					work.compatible_tanh_fused_fma_returned += 16;
					work.compatible_tanh_unfused_mul_add_returned += 16;
					Ok(f64::from_bits(record.fused))
				}
			}
		})
		.collect::<Result<Vec<_>>>()?;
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
	if profile == NumericProfile::FusedTanhExp235V2 {
		return Ok((hidden, output, numeric_profile::exp235_scores(output)?));
	}
	let belief = sigmoid(output[3]);
	Ok((
		hidden,
		output,
		[
			0.,
			output[0],
			output[1],
			output[2],
			1. - 2. * belief,
			2. * belief - 1.,
		],
	))
}

fn outcomes(
	engine: &mut Engine,
	state: &State,
	action: usize,
) -> Result<Vec<(f64, Option<Completion>)>> {
	let Some(tick) = due_request(&engine.public, state, action)? else {
		return Ok(vec![(1., None)]);
	};
	let mass = engine.mass(state)?;
	let next = engine.transition(state.tick, &mass);
	let predictive = super::row_times_matrix(&next, &engine.emissions[tick - 1]);
	let failure = engine.public.failure_probability;
	Ok(vec![
		(
			failure,
			Some(Completion {
				observation_tick: tick,
				failure: true,
				observation: None,
			}),
		),
		(
			(1. - failure) * predictive[0],
			Some(Completion {
				observation_tick: tick,
				failure: false,
				observation: Some(0),
			}),
		),
		(
			(1. - failure) * predictive[1],
			Some(Completion {
				observation_tick: tick,
				failure: false,
				observation: Some(1),
			}),
		),
	])
}

fn first_maximum(scores: &[f64; 6], actions: impl Iterator<Item = usize>) -> Result<u8> {
	let mut best = None;
	for action in actions {
		if best.is_none_or(|previous| scores[action] > scores[previous]) {
			best = Some(action);
		}
	}
	Ok(best.context("empty legal action set")? as u8)
}

pub fn generate(params: &GraphParams) -> Result<CompleteGraph> {
	generate_until(params, Instant::now() + Duration::from_secs(30))
}

/// A composite caller passes its existing deadline; admission never renews it.
pub fn generate_until(params: &GraphParams, outer_end: Instant) -> Result<CompleteGraph> {
	generate_with_cap(params, outer_end, MAX_GRAPH_NODES)
}

fn generate_with_cap(
	params: &GraphParams,
	outer_end: Instant,
	node_cap: usize,
) -> Result<CompleteGraph> {
	let started = Instant::now();
	let deadline = outer_end.min(started + Duration::from_secs(30));
	ensure!(
		started < deadline,
		"complete graph deadline expired before admission"
	);
	let profile = NumericProfile::from_graph_profile(&params.profile)?;
	profile.admit()?;
	let encoder_arithmetic = match profile {
		NumericProfile::LegacyV1 => ENCODER_ARITHMETIC,
		NumericProfile::FusedTanhExp235V2 => numeric_profile::FUSED_TANH_ENCODER_ARITHMETIC,
	};
	let score_arithmetic = match profile {
		NumericProfile::LegacyV1 => SCORE_ARITHMETIC,
		NumericProfile::FusedTanhExp235V2 => numeric_profile::EXP235_SCORE_ARITHMETIC,
	};
	ensure!(
		params.checkpoint_json.len() <= MAX_CHECKPOINT_BYTES
			&& params.public_json.len() <= 16 * 1024
			&& serde_json::to_vec(params)?.len() <= MAX_REQUEST_BYTES,
		"complete graph input byte budget"
	);
	ensure!(
		digest_ok(&params.expected_checkpoint_sha256)
			&& digest_ok(&params.expected_public_sha256)
			&& sha(params.checkpoint_json.as_bytes()) == params.expected_checkpoint_sha256
			&& sha(params.public_json.as_bytes()) == params.expected_public_sha256,
		"complete graph input digest mismatch"
	);
	let model = serde_json::from_str(&params.checkpoint_json).context("checkpoint schema")?;
	let public = serde_json::from_str(&params.public_json).context("public task schema")?;
	let mut engine = Engine::new(model, public, deadline)?;
	engine.check_deadline()?;
	let head_bytes: Vec<u8> = engine
		.model
		.network
		.w2
		.iter()
		.zip(&engine.model.network.b2)
		.flat_map(|(row, bias)| row.iter().chain(std::iter::once(bias)))
		.flat_map(|value| value.to_le_bytes())
		.collect();
	let mut states = vec![initial()];
	let mut seen = HashMap::from([(state_bits(&states[0]), 0)]);
	let mut nodes = Vec::new();
	let mut work = Work::default();
	let mut hidden_hash = Sha256::new();
	let mut scores_hash = Sha256::new();
	let mut raw4_hash = Sha256::new();
	while nodes.len() < states.len() {
		engine.check_deadline()?;
		let index = nodes.len();
		let state = states[index].clone();
		let mask = legal(&engine.public, &state);
		ensure!(
			mask[0] && mask[4] && mask[5],
			"fixed terminal legality contract"
		);
		let (hidden, raw4, scores) = readout(&mut engine, &state, profile, &mut work)?;
		work.hidden_forwards += 1;
		work.head_forwards += 1;
		// This helper integrates the declared latent law only. It never calls
		// Engine::q/value or uses the teacher's quotient-state representatives.
		let endpoint_probability = engine.teacher_posterior(&state)?;
		work.law_terminal_evaluations += 1;
		let terminal_payoffs = [
			0.,
			1. - 2. * endpoint_probability,
			2. * endpoint_probability - 1.,
		];
		ensure!(
			terminal_payoffs.iter().all(|x| x.is_finite()),
			"nonfinite law payoff"
		);
		let fixed_terminal_action = first_maximum(&scores, [0, 4, 5].into_iter())?;
		let policy_action = first_maximum(&scores, (0..6).filter(|i| mask[*i]))?;
		let mut continuations = Vec::new();
		for (action, allowed) in mask.iter().enumerate().take(4).skip(1) {
			if !allowed {
				continue;
			}
			let events = outcomes(&mut engine, &state, action)?;
			ensure!(
				events
					.iter()
					.all(|(p, _)| p.is_finite() && *p >= 0. && *p <= 1. + 2e-11),
				"invalid complete graph probability"
			);
			let error = (events.iter().map(|(p, _)| *p).sum::<f64>() - 1.).abs();
			engine.probability_error = engine.probability_error.max(error);
			ensure!(error <= 2e-11, "complete graph outcome mass invalid");
			let mut edges = Vec::new();
			for (probability, completion) in events {
				if probability == 0. {
					work.zero_probability_outcomes_omitted += 1;
					continue;
				}
				let next = successor(&engine.public, &state, action, &completion)?;
				ensure!(
					next.tick == state.tick + 1 && !next.terminal,
					"non-DAG successor"
				);
				let fee = next.charges - state.charges;
				ensure!(fee.is_finite() && fee >= 0., "invalid complete graph fee");
				let key = state_bits(&next);
				let target = if let Some(target) = seen.get(&key) {
					*target
				} else {
					ensure!(
						states.len() < node_cap,
						"complete graph state cap; no partial graph"
					);
					let target = states.len();
					seen.insert(key, target);
					states.push(next);
					target
				};
				ensure!(target > index, "complete graph topological order");
				edges.push(Edge {
					target,
					probability,
					fee,
				});
				work.positive_edges += 1;
			}
			ensure!(!edges.is_empty(), "empty legal continuation");
			continuations.push(Continuation {
				action: action as u8,
				outcomes: edges,
			});
		}
		for value in &hidden {
			hidden_hash.update(value.to_le_bytes());
		}
		for value in scores {
			scores_hash.update(value.to_le_bytes());
		}
		let raw4_f64_le_words = if profile == NumericProfile::FusedTanhExp235V2 {
			let words = raw4.map(f64::to_bits);
			for word in words {
				raw4_hash.update(word.to_le_bytes());
			}
			work.raw4_words_retained += 4;
			Some(words)
		} else {
			None
		};
		nodes.push(DecisionNode {
			state_bits_sha256: sha(&state_bits(&state)),
			state,
			hidden,
			network_scores: scores,
			raw4_f64_le_words,
			legal: mask,
			terminal_payoffs,
			fixed_terminal_action,
			policy_action,
			continuations,
		});
		work.decision_nodes += 1;
	}
	engine.check_deadline()?;
	work.mass_cache_states = engine.mass_cache.len();
	let mut source_hash = Sha256::new();
	for bytes in [
		include_bytes!("lib.rs").as_slice(),
		include_bytes!("complete_graph.rs").as_slice(),
	] {
		source_hash.update((bytes.len() as u64).to_le_bytes());
		source_hash.update(bytes);
	}
	let numeric_math_source_sha256 =
		(profile == NumericProfile::FusedTanhExp235V2).then(numeric_profile::math_source_sha256);
	let mut source_hash_scope = vec![
		"weight_semantic/lib.rs",
		"weight_semantic/complete_graph.rs",
	];
	if let Some(math) = &numeric_math_source_sha256 {
		source_hash.update((math.len() as u64).to_le_bytes());
		source_hash.update(math.as_bytes());
		source_hash_scope.extend(numeric_profile::math_sources().map(|(name, _)| name));
	}
	let content = serde_json::to_vec(&(
		profile.graph_profile(),
		&params.expected_checkpoint_sha256,
		&params.expected_public_sha256,
		score_arithmetic,
		encoder_arithmetic,
		&nodes,
	))?;
	ensure!(
		content.len() <= MAX_GRAPH_BYTES,
		"complete graph output byte cap"
	);
	engine.check_deadline()?;
	let result = CompleteGraph {
		identity: Identity {
			profile: profile.graph_profile(),
			checkpoint_sha256: params.expected_checkpoint_sha256.clone(),
			public_sha256: params.expected_public_sha256.clone(),
			source_sha256: hex(&source_hash.finalize()),
			source_hash_scope,
			numeric_math_source_sha256,
			content_sha256: sha(&content),
			head_f64_le_sha256: sha(&head_bytes),
			hidden_f64_le_sha256: hex(&hidden_hash.finalize()),
			raw4_f64_le_sha256: (profile == NumericProfile::FusedTanhExp235V2)
				.then(|| hex(&raw4_hash.finalize())),
			scores_f64_le_sha256: hex(&scores_hash.finalize()),
			fit: engine.model.fit,
			score_arithmetic,
			encoder_arithmetic,
			external_source_authenticated: false,
			original_numpy_encoder_and_score_parity_verified: false,
			floating_environment_attested: false,
			exact_probability_and_utility_proof: false,
			model_quality_measured: false,
			global_optimality_certified: false,
			production_adoption_eligible: false,
			model_write_authority_granted: false,
		},
		nodes,
		work,
		maximum_outcome_probability_error: engine.probability_error,
		wall_seconds_before_result_encoding: started.elapsed().as_secs_f64(),
	};
	ensure!(
		serde_json::to_vec(&result)?.len() <= MAX_GRAPH_BYTES,
		"complete graph result byte cap"
	);
	profile.admit()?;
	engine.check_deadline()?;
	Ok(result)
}

#[cfg(test)]
#[path = "complete_graph_tests.rs"]
mod complete_graph_tests;
