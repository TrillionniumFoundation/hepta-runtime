// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit external-trace planning interface, never an MCP policy guard.
//!
//! Inputs are calculation data, not authenticated causal states or value proofs.
//! There are no artifact writes, model-pointer effects or production tool routes.

use super::{rea_evidence::parse_unique_json, weight_semantic::core::partial_row as core};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const PROFILE: &str = core::PROFILE;
pub const MAX_ROWS: usize = 65_536;
pub const MAX_CHECKPOINT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
	Hidden {},
	Readouts {
		selected_row: usize,
	},
	Bias {
		selected_row: usize,
		beta_f64_le_hex: String,
	},
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
	pub profile: String,
	pub expected_implementation_sha256: String,
	pub checkpoint_json: String,
	pub expected_checkpoint_sha256: String,
	pub declared_trace_manifest_sha256: String,
	pub input_sha256: String,
	pub expected_rows: usize,
	pub operation: Operation,
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RowKey {
	public_sha256: String,
	state_sha256: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Input {
	Hidden {
		key: RowKey,
		bank7_f64_le_hex: String,
	},
	Readouts {
		key: RowKey,
		baseline_hidden49_f64_le_hex: String,
		common_hidden_f64_le_hex: String,
		expected_base_heads_f64_le_hex: String,
		expected_base_scores_f64_le_hex: String,
		legal: [bool; 6],
	},
	Bias {
		key: RowKey,
		candidate_q_dots_f64_le_hex: String,
		candidate_belief_logit_f64_le_hex: String,
		legal: [bool; 6],
	},
}

impl Input {
	pub fn key(&self) -> &RowKey {
		match self {
			Self::Hidden { key, .. } | Self::Readouts { key, .. } | Self::Bias { key, .. } => key,
		}
	}
}

pub struct Program {
	model: core::Model,
	family: Option<core::Family>,
	operation: Operation,
	counters: core::Counters,
	input_sha256: String,
	checkpoint_sha256: String,
	trace_manifest_sha256: String,
	expected_rows: usize,
	rows_requested: usize,
	rows_returned: usize,
	baseline_head_word_mismatches: usize,
	baseline_score_word_mismatches: usize,
	baseline_action_mismatches: usize,
}

pub fn sha256(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

fn valid_digest(value: &str) -> bool {
	value.len() == 64
		&& value
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn implementation_sha256() -> String {
	let mut hash = Sha256::new();
	hash.update(b"hepta.original4324.partial-research.owned-source.v1\0");
	let sources: [(&str, &[u8]); 9] = [
		("wrapper", include_bytes!("weight_partial_row.rs")),
		(
			"partial_core",
			include_bytes!("weight_semantic/partial_row.rs"),
		),
		("original_core", include_bytes!("weight_semantic/lib.rs")),
		("b49_primitives", include_bytes!("weight_semantic/b49.rs")),
		("semantic_adapter", include_bytes!("weight_semantic.rs")),
		("unique_json", include_bytes!("rea_evidence.rs")),
		(
			"example",
			include_bytes!("../../examples/weight-partial-row-research.rs"),
		),
		("Cargo.toml", include_bytes!("../../Cargo.toml")),
		("Cargo.lock", include_bytes!("../../Cargo.lock")),
	];
	for (name, bytes) in sources {
		hash.update(name.as_bytes());
		hash.update([0]);
		hash.update((bytes.len() as u64).to_le_bytes());
		hash.update(bytes);
	}
	hash.finalize()
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

pub fn parse_spec(bytes: &[u8]) -> Result<Spec> {
	ensure!(
		!bytes.is_empty() && bytes.len() <= 4 * 1024 * 1024,
		"bounded spec bytes"
	);
	serde_json::from_value(parse_unique_json(bytes)?).context("partial specification JSON")
}

pub fn parse_input(bytes: &[u8]) -> Result<Input> {
	ensure!(
		!bytes.is_empty() && bytes.len() <= 4096,
		"bounded input row bytes"
	);
	serde_json::from_value(parse_unique_json(bytes)?).context("partial row JSON")
}

pub fn admit(spec: Spec) -> Result<Program> {
	ensure!(
		spec.profile == PROFILE,
		"unsupported partial research profile"
	);
	ensure!(
		spec.expected_implementation_sha256 == implementation_sha256(),
		"compiled partial implementation mismatch"
	);
	ensure!(
		!spec.checkpoint_json.is_empty()
			&& spec.checkpoint_json.len() <= MAX_CHECKPOINT_BYTES
			&& valid_digest(&spec.expected_checkpoint_sha256)
			&& sha256(spec.checkpoint_json.as_bytes()) == spec.expected_checkpoint_sha256,
		"checkpoint source identity or size"
	);
	ensure!(
		valid_digest(&spec.input_sha256)
			&& valid_digest(&spec.declared_trace_manifest_sha256)
			&& spec.expected_rows > 0
			&& spec.expected_rows <= MAX_ROWS,
		"partial input identity or cardinality"
	);
	let checkpoint =
		parse_unique_json(spec.checkpoint_json.as_bytes()).context("checkpoint JSON")?;
	let model = core::admit(checkpoint)?;
	let mut counters = core::Counters::default();
	let family = match &spec.operation {
		Operation::Hidden {} => None,
		Operation::Readouts { selected_row } => {
			Some(model.family(*selected_row, 0., &mut counters)?)
		}
		Operation::Bias {
			selected_row,
			beta_f64_le_hex,
		} => {
			let beta = decode::<1>(beta_f64_le_hex)?[0];
			Some(model.family(*selected_row, beta, &mut counters)?)
		}
	};
	Ok(Program {
		model,
		family,
		operation: spec.operation,
		counters,
		input_sha256: spec.input_sha256,
		checkpoint_sha256: spec.expected_checkpoint_sha256,
		trace_manifest_sha256: spec.declared_trace_manifest_sha256,
		expected_rows: spec.expected_rows,
		rows_requested: 0,
		rows_returned: 0,
		baseline_head_word_mismatches: 0,
		baseline_score_word_mismatches: 0,
		baseline_action_mismatches: 0,
	})
}

impl Program {
	pub fn input_sha256(&self) -> &str {
		&self.input_sha256
	}

	pub fn expected_rows(&self) -> usize {
		self.expected_rows
	}

	pub fn header(&self) -> Value {
		json!({
			"kind":"header","profile":PROFILE,"implementation_sha256":implementation_sha256(),
			"checkpoint_sha256":self.checkpoint_sha256,
			"declared_trace_manifest_sha256":self.trace_manifest_sha256,
			"input_sha256":self.input_sha256,"expected_rows":self.expected_rows,
			"operation":self.operation,
			"candidate_q_bias_f64_le_hex":self.family.as_ref().map(|f| words(&f.q_bias())),
			"selected_row":self.family.as_ref().map(core::Family::row),
			"external_captured_inputs_are_planning_data":true,
			"causal_state_or_value_authenticated":false,"artifact_or_effect_authority":false
		})
	}

	pub fn evaluate(&mut self, input: Input) -> Result<Value> {
		ensure!(
			self.rows_requested < self.expected_rows,
			"partial row count exceeded"
		);
		self.rows_requested += 1;
		let key = input.key();
		ensure!(
			valid_digest(&key.public_sha256) && valid_digest(&key.state_sha256),
			"fixed public/state key digest syntax"
		);
		let output = match (&self.operation, input) {
			(
				Operation::Hidden {},
				Input::Hidden {
					key,
					bank7_f64_le_hex,
				},
			) => {
				let bank7 = decode::<1>(&bank7_f64_le_hex)?[0];
				let row = core::common_hidden(bank7, &mut self.counters)?;
				json!({"kind":"hidden","key":key,"bank7_f64_le_hex":words(&[bank7]),
					"row_dot_f64_le_hex":words(&[row.dot]),
					"row_affine_f64_le_hex":words(&[row.affine]),
					"common_hidden_f64_le_hex":words(&[row.hidden])})
			}
			(
				Operation::Readouts { .. },
				Input::Readouts {
					key,
					baseline_hidden49_f64_le_hex,
					common_hidden_f64_le_hex,
					expected_base_heads_f64_le_hex,
					expected_base_scores_f64_le_hex,
					legal,
				},
			) => {
				let hidden = decode::<49>(&baseline_hidden49_f64_le_hex)?;
				ensure!(
					hidden[48].to_bits() == 1_f64.to_bits(),
					"H49 bias word must be exact+1"
				);
				let before_hidden: [f64; 48] = hidden[..48].try_into().context("fixed H48")?;
				let new_hidden = decode::<1>(&common_hidden_f64_le_hex)?[0];
				let expected_heads = decode::<4>(&expected_base_heads_f64_le_hex)?;
				let expected_scores = decode::<6>(&expected_base_scores_f64_le_hex)?;
				core::action(&expected_scores, &legal)?;
				let family = self.family.as_ref().context("internal readout family")?;
				let row =
					self.model
						.readouts(family, &before_hidden, new_hidden, &mut self.counters)?;
				let head_mismatches = mismatches(&row.before_heads, &expected_heads);
				let score_mismatches = mismatches(&row.before_scores, &expected_scores);
				let before_action = core::action(&row.before_scores, &legal)?;
				let expected_action = core::action(&expected_scores, &legal)?;
				self.baseline_head_word_mismatches += head_mismatches;
				self.baseline_score_word_mismatches += score_mismatches;
				self.baseline_action_mismatches += usize::from(before_action != expected_action);
				json!({"kind":"readouts","key":key,"selected_row":family.row(),
					"baseline_heads_f64_le_hex":words(&row.before_heads),
					"baseline_scores_f64_le_hex":words(&row.before_scores),
					"candidate_dots_f64_le_hex":words(&row.candidate_dots),
					"candidate_heads_beta_zero_f64_le_hex":words(&row.candidate_heads),
					"candidate_scores_beta_zero_f64_le_hex":words(&row.candidate_scores),
					"baseline_head_word_mismatches":head_mismatches,
					"baseline_score_word_mismatches":score_mismatches,
					"baseline_action":before_action,"expected_baseline_action":expected_action,
					"candidate_action_beta_zero":core::action(&row.candidate_scores,&legal)?})
			}
			(
				Operation::Bias { .. },
				Input::Bias {
					key,
					candidate_q_dots_f64_le_hex,
					candidate_belief_logit_f64_le_hex,
					legal,
				},
			) => {
				let dots = decode::<3>(&candidate_q_dots_f64_le_hex)?;
				let belief = decode::<1>(&candidate_belief_logit_f64_le_hex)?[0];
				ensure!(
					legal[0] && legal[4] && legal[5],
					"fixed STOP/terminal legality required"
				);
				let family = self.family.as_ref().context("internal bias family")?;
				let (heads, scores) =
					self.model
						.realize_bias(family, &dots, belief, &mut self.counters)?;
				json!({"kind":"bias","key":key,"selected_row":family.row(),
					"candidate_heads_f64_le_hex":words(&heads),
					"candidate_scores_f64_le_hex":words(&scores),
					"candidate_action":core::action(&scores,&legal)?})
			}
			_ => bail!("record kind differs from the one frozen phase"),
		};
		self.rows_returned += 1;
		Ok(output)
	}

	pub fn summary(&self, complete: bool) -> Value {
		let parity = self.baseline_head_word_mismatches == 0
			&& self.baseline_score_word_mismatches == 0
			&& self.baseline_action_mismatches == 0;
		json!({"kind":if complete {"complete"} else {"failed_prefix"},
			"status":if !complete {"PARTIAL_CALCULATION_FAILED_PREFIX"}
				else if parity {"PARTIAL_CALCULATION_COMPLETE"}
				else {"PARTIAL_CALCULATION_COMPLETE_BASELINE_MISMATCH"},
			"profile":PROFILE,"operation":self.operation,
			"rows_requested":self.rows_requested,"rows_returned":self.rows_returned,
			"expected_rows":self.expected_rows,"actual_partial_primitive_counts":self.counters,
			"baseline_head_word_mismatches":self.baseline_head_word_mismatches,
			"baseline_score_word_mismatches":self.baseline_score_word_mismatches,
			"baseline_action_mismatches":self.baseline_action_mismatches,
			"full_encoder_calls":0,"new_worlds":0,"candidate_checkpoint_files_created":0,
			"all_state_noninferiority_established":false,"effect_authority":false})
	}

	pub fn completed(&self) -> bool {
		self.rows_returned == self.expected_rows
	}
}

fn mismatches<const N: usize>(left: &[f64; N], right: &[f64; N]) -> usize {
	left.iter()
		.zip(right)
		.filter(|(a, b)| a.to_bits() != b.to_bits())
		.count()
}

fn nibble(value: u8) -> Result<u8> {
	match value {
		b'0'..=b'9' => Ok(value - b'0'),
		b'a'..=b'f' => Ok(value - b'a' + 10),
		_ => bail!("only lowercase hexadecimal words are admitted"),
	}
}

fn decode<const N: usize>(text: &str) -> Result<[f64; N]> {
	ensure!(text.len() == N * 16, "fixed f64 word count");
	let mut result = [0.; N];
	for (value, chunk) in result.iter_mut().zip(text.as_bytes().chunks_exact(16)) {
		let mut bytes = [0_u8; 8];
		for (index, byte) in bytes.iter_mut().enumerate() {
			*byte = (nibble(chunk[2 * index])? << 4) | nibble(chunk[2 * index + 1])?;
		}
		*value = f64::from_le_bytes(bytes);
		ensure!(value.is_finite(), "nonfinite f64 planning word");
	}
	Ok(result)
}

fn words(values: &[f64]) -> String {
	values
		.iter()
		.flat_map(|value| value.to_le_bytes())
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

#[cfg(test)]
#[path = "weight_partial_row_tests.rs"]
mod tests;
