// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Profile-specific, source-bound circuit structure without a neural forward.
//! Algebraic symmetries are planning hints, never native floating-point proofs.

use super::*;
use serde_json::Value;

pub const PROFILE: &str = "hepta.joint-renewal.circuit-ir.v1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InputGroup {
	PublicStateAndSchedule,
	CurrentCausalMass,
	FixedDeadlinePredictiveBank,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InputCoordinate {
	pub index: usize,
	pub name: String,
	pub group: InputGroup,
	pub meaning: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "source", content = "id", rename_all = "snake_case")]
pub enum Dependency {
	CausalState,
	PublicSchedule,
	CheckpointLaw,
	Node(String),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Operator {
	PublicFeatures43,
	CausalMass33,
	FixedDeadlineBank9,
	Concatenate85,
	SequentialAffineThenTanh,
	SequentialAffine,
	ClampedBinary64Sigmoid,
	SixActionScores,
	LegalActionMask,
	FirstLegalStrictMaximum,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ParameterSpan {
	pub first_word: usize,
	pub word_count: usize,
	pub stride_words: usize,
	pub role: String,
	pub exact_word_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CircuitNode {
	pub id: String,
	pub operator: Operator,
	pub dependencies: Vec<Dependency>,
	pub output_width: usize,
	pub parameters: Vec<ParameterSpan>,
	pub semantics: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CircuitIRV1 {
	pub schema: String,
	pub profile: String,
	pub checkpoint_sha256: String,
	pub network_payload_sha256: String,
	pub target_contract_sha256: String,
	pub network_words: usize,
	pub parameter_dtype: String,
	pub flatten_order: String,
	pub inputs: Vec<InputCoordinate>,
	pub nodes: Vec<CircuitNode>,
	pub action_names: [String; 6],
	pub arithmetic_contract: String,
	pub sunk_charge_feature: usize,
	pub sunk_charge_weight_words: Vec<usize>,
	pub hidden_signed_permutation_scope: String,
	pub output_nullspace_is_hidden_rotation: bool,
	pub first_passage_operator_present: bool,
	pub reset_hit_operator_present: bool,
	pub transition_law_qualified: bool,
	pub native_forward_executed: bool,
}

fn coordinate(index: usize, name: String, group: InputGroup, meaning: String) -> InputCoordinate {
	InputCoordinate {
		index,
		name,
		group,
		meaning,
	}
}

fn inputs() -> Vec<InputCoordinate> {
	let mut result = Vec::with_capacity(85);
	for (name, meaning) in [
		("tick", "tick / 6"),
		("budget", "remaining budget / 3"),
		("elapsed", "actual elapsed / 9"),
		("sunk_charges", "actual path charges; teacher Key omits this feature, but native RN(next.charges - charges) fees retain rounding-path dependence"),
		("broken", "broken status converted through u8"),
		("pending", "pending request presence converted through u8"),
		("pending_delay", "remaining pending due_tick - tick divided by 2, or zero"),
		("last_symbol", "last observed symbol"),
		("last_reliability", "last observed reliability"),
		("latency_price", "public price per elapsed duration"),
		("repair_price", "public repair fee"),
		("failure_probability", "public request failure probability"),
	] {
		result.push(coordinate(result.len(), name.into(), InputGroup::PublicStateAndSchedule, meaning.into()));
	}
	for tick in 0..6 {
		for (name, meaning) in [
			("duration", "scheduled duration / 2"),
			("reliability", "scheduled observation reliability"),
			("read_price", "scheduled read price"),
			("read_delay", "scheduled read delay / 2"),
		] {
			result.push(coordinate(
				result.len(),
				format!("{name}_{tick}"),
				InputGroup::PublicStateAndSchedule,
				meaning.into(),
			));
		}
	}
	for tick in 0..6 {
		result.push(coordinate(
			result.len(),
			format!("drive_{tick}"),
			InputGroup::PublicStateAndSchedule,
			"scheduled drive converted to binary64".into(),
		));
	}
	result.push(coordinate(
		42,
		"prior_distance".into(),
		InputGroup::PublicStateAndSchedule,
		"public initial symmetric prior distance".into(),
	));
	for index in 0..33 {
		let meaning = if index < 31 {
			format!("current causal mass at coordinate -1 + {}/16", index + 1)
		} else {
			format!(
				"current causal mass at endpoint {}",
				if index == 31 { "-1" } else { "+1" }
			)
		};
		result.push(coordinate(
			43 + index,
			format!("mass_{index}"),
			InputGroup::CurrentCausalMass,
			meaning,
		));
	}
	for (horizon, horizon_name) in ["min(tick+1,6)", "min(tick+2,6)", "deadline6"]
		.iter()
		.enumerate()
	{
		for (threshold, threshold_name) in ["-0.5", "0", "0.5"].iter().enumerate() {
			let bank = 3 * horizon + threshold;
			result.push(coordinate(76 + bank, format!("bank_{bank}"),
				InputGroup::FixedDeadlinePredictiveBank,
				format!("raw native sum over predicted mass for no-new-observation X at {horizon_name} > {threshold_name}; strict endpoint event, not first-passage; this binary64 word need not equal the independently row-normalized probability")));
		}
	}
	result
}

fn node(
	id: &str,
	operator: Operator,
	dependencies: Vec<Dependency>,
	output_width: usize,
	parameters: Vec<ParameterSpan>,
	semantics: &str,
) -> CircuitNode {
	CircuitNode {
		id: id.into(),
		operator,
		dependencies,
		output_width,
		parameters,
		semantics: semantics.into(),
	}
}

fn dependency(id: &str) -> Dependency {
	Dependency::Node(id.into())
}

fn span(words: &[f64], first_word: usize, word_count: usize, role: &str) -> ParameterSpan {
	let raw: Vec<_> = words[first_word..first_word + word_count]
		.iter()
		.flat_map(|value| value.to_le_bytes())
		.collect();
	ParameterSpan {
		first_word,
		word_count,
		stride_words: 1,
		role: role.into(),
		exact_word_sha256: sha(&raw),
	}
}

/// This admission authenticates only the declared structure and finite network.
/// The separate policy guard must still admit the numerical transition law and
/// enumerate a world before it can certify any action or value improvement.
pub fn describe(checkpoint_json: &str) -> Result<CircuitIRV1> {
	ensure!(
		checkpoint_json.len() <= MAX_CHECKPOINT_BYTES,
		"circuit checkpoint byte budget"
	);
	let value: Value = crate::mcp::rea_evidence::parse_unique_json(checkpoint_json.as_bytes())?;
	let checkpoint: Checkpoint =
		serde_json::from_value(value.clone()).context("circuit checkpoint schema")?;
	ensure!(
		checkpoint.schema == "joint-policy-v1"
			&& checkpoint.family == "renewal"
			&& checkpoint.n_grid == 31
			&& checkpoint.public_dimensions == 43
			&& checkpoint.head_dimensions == [85, 48, 4]
			&& checkpoint.target == TARGET
			&& checkpoint.bank_semantics == BANK
			&& checkpoint.core.kind == "full_distribution_ctmc",
		"unsupported circuit profile or fixed-deadline target"
	);
	let coordinates: Vec<f64> = (1..32)
		.map(|i| -1. + i as f64 / 16.)
		.chain([-1., 1.])
		.collect();
	ensure!(
		checkpoint.coordinates == coordinates,
		"circuit coordinate order"
	);
	let admitted = policy::admit(value.clone(), value)?;
	let words = admitted.before;
	ensure!(words.len() == 4324, "circuit parameter width");
	let raw: Vec<_> = words.iter().flat_map(|value| value.to_le_bytes()).collect();
	let mut nodes = vec![
		node("public_features", Operator::PublicFeatures43, vec![Dependency::CausalState, Dependency::PublicSchedule], 43, vec![],
			"exact public_features(State, Public); feature 3 is actual sunk charges"),
		node("current_mass", Operator::CausalMass33, vec![Dependency::CausalState, Dependency::PublicSchedule, Dependency::CheckpointLaw], 33, vec![],
			"causal completed observations only; initial prior and supplied transition/emission law"),
		node("predictive_bank", Operator::FixedDeadlineBank9, vec![dependency("current_mass"), Dependency::CausalState, Dependency::PublicSchedule, Dependency::CheckpointLaw], 9, vec![],
			"horizons min(tick+1,6), min(tick+2,6), 6; thresholds -.5,0,.5; input83 = bank7 = raw native deadline6 positive-sign mass; independent row-normalized posterior qualification is separate"),
		node("encoder_input", Operator::Concatenate85, vec![dependency("public_features"), dependency("current_mass"), dependency("predictive_bank")], 85, vec![],
			"concatenate 43 + 33 + 9 without reordering"),
	];
	for hidden in 0..48 {
		nodes.push(node(&format!("hidden_{hidden}"), Operator::SequentialAffineThenTanh,
			vec![dependency("encoder_input")], 1,
			vec![span(&words, hidden * 85, 85, "w1 row"), span(&words, 4080 + hidden, 1, "b1")],
			"tanh(left-to-right binary64 fold of 85 separate products, then separate bias addition)"));
	}
	for (head, name) in ["Q_WAIT", "Q_READ", "Q_REPAIR", "BeliefLogit"]
		.iter()
		.enumerate()
	{
		nodes.push(node(
			name,
			Operator::SequentialAffine,
			(0..48)
				.map(|index| dependency(&format!("hidden_{index}")))
				.collect(),
			1,
			vec![
				span(&words, 4128 + head * 48, 48, "w2 row"),
				span(&words, 4320 + head, 1, "b2"),
			],
			"left-to-right binary64 fold of 48 separate products, then separate bias addition",
		));
	}
	nodes.push(node(
		"learned_belief",
		Operator::ClampedBinary64Sigmoid,
		vec![dependency("BeliefLogit")],
		1,
		vec![],
		"1 / (1 + exp(-clamp(logit,-700,700))); learned value is not privileged posterior",
	));
	nodes.push(node("scores", Operator::SixActionScores,
		vec![dependency("Q_WAIT"), dependency("Q_READ"), dependency("Q_REPAIR"), dependency("learned_belief")], 6, vec![],
		"[+0,Q_WAIT,Q_READ,Q_REPAIR,1-2*belief,2*belief-1], exact source order; PUT/CALL labels denote this binary sign reward, not pocket4 ACT/ESCALATE or actual option pricing"));
	nodes.push(node("legal", Operator::LegalActionMask, vec![Dependency::CausalState, Dependency::PublicSchedule], 6, vec![],
		"terminal State: all false; otherwise STOP and both terminal directions legal; WAIT iff tick<6; READ iff before deadline, budget>0, !broken, no pending and due<=6; REPAIR iff before deadline and broken"));
	nodes.push(node("action", Operator::FirstLegalStrictMaximum, vec![dependency("scores"), dependency("legal")], 1, vec![],
		"lowest legal action initializes winner; replace only on strictly greater score; equal numeric signed zeros tie"));
	Ok(CircuitIRV1 {
		schema: "hepta.weight.circuit-ir.v1".into(), profile: PROFILE.into(),
		checkpoint_sha256: sha(checkpoint_json.as_bytes()), network_payload_sha256: sha(&raw),
		target_contract_sha256: sha(include_bytes!("target_contract.json")), network_words: 4324,
		parameter_dtype: "IEEE754-binary64-little-endian".into(),
		flatten_order: "all w1 rows [0,4080); all b1 [4080,4128); all w2 rows [4128,4320); all b2 [4320,4324)".into(),
		inputs: inputs(), nodes,
		action_names: ["STOP","WAIT","READ","REPAIR","PUT_NEGATIVE","CALL_POSITIVE"].map(String::from),
		arithmetic_contract: "fixed scalar left-to-right separate multiply/add; no caller-selected BLAS or batch reduction; libm and floating-point environment remain runtime bindings".into(),
		sunk_charge_feature: 3, sunk_charge_weight_words: (0..48).map(|row| 85 * row + 3).collect(),
		hidden_signed_permutation_scope: "AlgebraicOnly: real tanh signed-permutation symmetry; reordered readout additions can change native binary64 words/actions/values, so actual guards remain mandatory".into(),
		output_nullspace_is_hidden_rotation: false, first_passage_operator_present: false,
		reset_hit_operator_present: false, transition_law_qualified: false, native_forward_executed: false,
	})
}
