// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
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

//! Exact-word request schemas reject unsupported fields, storage, and opcodes.
use crate::{
	admission::{Family, Model, MAX_CHECKPOINT_BYTES},
	json,
};
use anyhow::{ensure, Result};
use hepta_wisa_typed_qualification::{EditSpec, Operation, Rect};
use serde::Deserialize;
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
	pub family: Family,
	pub sha256: String,
	pub bytes_hex: String,
}
impl Checkpoint {
	pub fn admit(&self) -> Result<Model> {
		Model::admit(
			self.family,
			json::unhex(&self.bytes_hex, MAX_CHECKPOINT_BYTES)?,
			&self.sha256,
		)
	}
}
#[derive(Deserialize)]
#[serde(tag = "opcode", rename_all = "snake_case", deny_unknown_fields)]
pub enum OperationRequest {
	Add {
		alpha_word: String,
		delta_words: Vec<String>,
	},
	Scale {
		factor_word: String,
	},
	Rank1 {
		alpha_word: String,
		left_words: Vec<String>,
		right_words: Vec<String>,
	},
	Prune {
		threshold_word: String,
	},
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Instruction {
	pub target: String,
	pub rect: [usize; 4],
	pub operation: OperationRequest,
}
fn numbers(words: &[String]) -> Result<Vec<f64>> {
	words.iter().map(|s| json::f64_word(s)).collect()
}
impl Instruction {
	pub fn compile(self) -> Result<EditSpec> {
		let operation = match self.operation {
			OperationRequest::Add {
				alpha_word,
				delta_words,
			} => Operation::Add {
				alpha: json::f64_word(&alpha_word)?,
				delta: numbers(&delta_words)?,
			},
			OperationRequest::Scale { factor_word } => Operation::Scale {
				factor: json::f64_word(&factor_word)?,
			},
			OperationRequest::Rank1 {
				alpha_word,
				left_words,
				right_words,
			} => Operation::Rank1 {
				alpha: json::f64_word(&alpha_word)?,
				left: numbers(&left_words)?,
				right: numbers(&right_words)?,
			},
			OperationRequest::Prune { threshold_word } => Operation::Prune {
				threshold: json::f64_word(&threshold_word)?,
			},
		};
		Ok(EditSpec {
			target: self.target,
			selection: Rect {
				row_start: self.rect[0],
				row_end: self.rect[1],
				col_start: self.rect[2],
				col_end: self.rect[3],
			},
			operation,
		})
	}
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preserve {
	pub column: usize,
	pub tolerance_word: String,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Gate {
	F32LinearMse {
		tensor: String,
		input_words: Vec<Vec<String>>,
		target_words: Vec<Vec<String>>,
		bias_words: Option<Vec<String>>,
		minimum_gain_word: String,
		preserve: Vec<Preserve>,
	},
	F64FrozenHiddenNdu {
		graph_wire_hex: String,
		graph_sha256: String,
		hidden_f64_le_hex: String,
		hidden_sha256: String,
		state_ids: Vec<String>,
		state_order_sha256: String,
		cache_binding_sha256: String,
		trunk_sha256: String,
		minimum_gain_word: String,
		require_all_states_nondecreasing: bool,
	},
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DualRow {
	pub multiplier_word: String,
	pub bound_word: String,
	pub coefficient_words: Vec<String>,
}
#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
	Inspect {
		checkpoint: Checkpoint,
	},
	#[serde(rename = "inspect_scalenet_center_heads3264")]
	InspectScaleNet3264 {
		checkpoint: crate::scalenet::Checkpoint,
	},
	#[serde(rename = "transact_scalenet_center_heads3264")]
	TransactScaleNet3264 {
		parent: crate::scalenet::Checkpoint,
		program: Vec<Instruction>,
		gate: Box<crate::scalenet::ExternalDevGate>,
	},
	#[serde(rename = "inspect_neuron_charge244")]
	InspectNeuronCharge244 {
		checkpoint: crate::full_network::FullCheckpoint,
	},
	#[serde(rename = "transact_neuron_charge244")]
	TransactNeuronCharge244 {
		parent: crate::full_network::FullCheckpoint,
		anchor: crate::full_network::FullCheckpoint,
		program: Vec<Instruction>,
		gate: Box<crate::full_network::FullGate>,
	},
	#[serde(rename = "plan_neuron_charge244_q147")]
	PlanNeuronCharge244Q147 {
		anchor: crate::full_network::FullCheckpoint,
		summary: Box<crate::full_network::planner::ConditionalQ147>,
	},
	#[serde(rename = "plan_transact_neuron_charge244_q147")]
	PlanTransactNeuronCharge244Q147 {
		anchor: crate::full_network::FullCheckpoint,
		objective_profile: String,
		planning_profile: String,
		summary: Box<crate::full_network::planner::ConditionalQ147>,
		gate: Box<crate::full_network::FullGate>,
	},
	#[serde(rename = "plan_strict_transact_neuron_charge244_q147")]
	PlanStrictTransactNeuronCharge244Q147 {
		anchor: crate::full_network::FullCheckpoint,
		objective_profile: String,
		planning_profile: String,
		goal_profile: String,
		gate: Box<crate::full_network::FullGate>,
	},
	#[serde(rename = "plan_strict_bundle_transact_neuron_charge244_q147")]
	PlanStrictBundleTransactNeuronCharge244Q147 {
		anchor: crate::full_network::FullCheckpoint,
		objective_profile: String,
		planning_profile: String,
		goal_profile: String,
		gates: Vec<crate::full_network::FullGate>,
	},
	#[serde(rename = "diagnose_neuron_charge244_fixed_b_q_family")]
	DiagnoseNeuronFixedBQFamily {
		baseline: crate::full_network::FullCheckpoint,
		current: crate::full_network::FullCheckpoint,
		anchor: crate::full_network::FullCheckpoint,
		evidence: Box<crate::full_network::diagnostic::Evidence>,
		include_component_plans: bool,
	},
	#[serde(rename = "compile_neuron_charge244_bump_floor")]
	CompileNeuronCharge244BumpFloor {
		baseline: crate::full_network::FullCheckpoint,
		anchor: crate::full_network::FullCheckpoint,
		evidence: Box<crate::full_network::bump_floor::Evidence>,
	},
	#[serde(rename = "compile_neuron_charge244_gpi")]
	CompileNeuronCharge244Gpi {
		baseline: crate::full_network::FullCheckpoint,
		component: crate::full_network::FullCheckpoint,
		anchor: crate::full_network::FullCheckpoint,
		evidence: Box<crate::full_network::gpi::Evidence>,
	},
	Transact {
		parent: Checkpoint,
		anchor: Checkpoint,
		radius_word: String,
		program: Vec<Instruction>,
		gate: Box<Gate>,
	},
	CertifyLinearFamily {
		checkpoint: Checkpoint,
		coordinates: Vec<usize>,
		radius_word: String,
		rows: Vec<DualRow>,
	},
}
pub fn parse(bytes: &[u8]) -> Result<Request> {
	ensure!(
		bytes.len() <= crate::MAX_INPUT_BYTES,
		"request exceeds native bound"
	);
	Ok(serde_json::from_value(json::parse(bytes)?)?)
}
