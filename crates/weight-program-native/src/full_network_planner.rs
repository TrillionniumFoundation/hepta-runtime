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

//! Conditional Q147 planning on a complete original anchor and a supplied bounded
//! affine summary. Source commitments bind bytes; this module does not prove that
//! an external summary was derived from the physical graph or root objective.
//! No feature rows, hidden caches, candidate policies, paths or publication enter.
//! A numerical proposal is always subject to a later full-network transaction.

use super::{budget, clearance::StrictNumericalProblem, FullCheckpoint, FullImage, FAMILY};
use crate::{exact, json as encoding, request::Instruction};
use anyhow::{ensure, Context, Result};
use hepta_bounded_qr_planner::{solver, wire};
use hepta_exact_core::integer::Integer;
use hepta_wisa_typed_qualification::{rounding, Program, Runtime};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

pub const OPERATION: &str = "plan_neuron_charge244_q147";
pub const MAX_ROWS: usize = 2048;
pub const DIMENSIONS: usize = 147;
pub const MAX_SUMMARY_BYTES: usize = 16 + MAX_ROWS * (DIMENSIONS + 1) * 8;
pub const ZERO_CHARGE_PROFILE: &str = "zero-charge-column.fixed-B49.original-anchor-Q147-delta.v1";
pub const ORIGINAL_TRUNK_PROFILE: &str = "original-trunk.fixed-B49.q147.v1";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceReference {
	pub name: String,
	pub bytes: u64,
	pub sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionalQ147 {
	pub fixed_b_words: Vec<String>,
	pub problem_wire_hex: String,
	pub problem_sha256: String,
	pub sources: Vec<SourceReference>,
	pub summary_binding_sha256: String,
}

fn sources_binding(sources: &[SourceReference]) -> Result<String> {
	ensure!(
		!sources.is_empty() && sources.len() <= 32,
		"1..32 named source commitments required"
	);
	let mut names = BTreeSet::new();
	let mut records = Vec::with_capacity(sources.len());
	for source in sources {
		ensure!(
			!source.name.is_empty()
				&& source.name.len() <= 64
				&& source
					.name
					.bytes()
					.all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
				&& names.insert(source.name.clone()),
			"bounded unique source names required"
		);
		ensure!(
			source.bytes > 0 && source.bytes <= 1024 * 1024 * 1024,
			"source byte commitment outside bound"
		);
		ensure!(
			encoding::valid_sha(&source.sha256),
			"valid source SHA-256 required"
		);
		records.push(encoding::framed_sha(
			"hepta.weight.conditional-q147-source.v1",
			&[
				source.name.as_bytes(),
				&source.bytes.to_le_bytes(),
				source.sha256.as_bytes(),
			],
		));
	}
	let count = (sources.len() as u64).to_le_bytes();
	let mut parts: Vec<&[u8]> = vec![&count];
	parts.extend(records.iter().map(|record| record.as_bytes()));
	Ok(encoding::framed_sha(
		"hepta.weight.conditional-q147-sources.v1",
		&parts,
	))
}

fn bind_summary(
	anchor: &FullImage,
	summary: &ConditionalQ147,
	fixed_b: &[u64],
	problem: &solver::Problem,
	profile: &str,
) -> Result<(String, String)> {
	let source_sha = sources_binding(&summary.sources)?;
	let b_bytes: Vec<u8> = fixed_b.iter().flat_map(|word| word.to_le_bytes()).collect();
	let fixed_b_sha = encoding::sha(&b_bytes);
	let binding = encoding::framed_sha(
		"hepta.weight.conditional-q147-summary.v1",
		&[
			profile.as_bytes(),
			anchor.model.sha().as_bytes(),
			anchor.fixed_identity.as_bytes(),
			summary.problem_sha256.as_bytes(),
			fixed_b_sha.as_bytes(),
			source_sha.as_bytes(),
			&(problem.rows as u64).to_le_bytes(),
			&(problem.dimensions as u64).to_le_bytes(),
		],
	);
	ensure!(
		binding == summary.summary_binding_sha256,
		"conditional summary binding mismatch"
	);
	Ok((source_sha, fixed_b_sha))
}

/// Construct the existing bounded planner packet from an internal compiler.
/// This does not add a caller-facing path for inferred H, values or actions.
pub(super) fn bind_generated_summary(
	anchor: &FullImage,
	raw: Vec<u8>,
	sources: Vec<SourceReference>,
) -> Result<ConditionalQ147> {
	let problem = wire::decode(&raw).map_err(anyhow::Error::msg)?;
	ensure!(
		problem.dimensions == DIMENSIONS && problem.rows <= MAX_ROWS,
		"generated complete Q147 summary exceeds planner bounds"
	);
	let fixed_b = &anchor.parameters[1].words()[147..];
	let b_raw: Vec<u8> = fixed_b.iter().flat_map(|word| word.to_le_bytes()).collect();
	let problem_sha = encoding::sha(&raw);
	let source_sha = sources_binding(&sources)?;
	let binding = encoding::framed_sha(
		"hepta.weight.conditional-q147-summary.v1",
		&[
			ORIGINAL_TRUNK_PROFILE.as_bytes(),
			anchor.model.sha().as_bytes(),
			anchor.fixed_identity.as_bytes(),
			problem_sha.as_bytes(),
			encoding::sha(&b_raw).as_bytes(),
			source_sha.as_bytes(),
			&(problem.rows as u64).to_le_bytes(),
			&(DIMENSIONS as u64).to_le_bytes(),
		],
	);
	Ok(ConditionalQ147 {
		fixed_b_words: fixed_b.iter().map(|word| format!("{word:016x}")).collect(),
		problem_wire_hex: encoding::hex(&raw),
		problem_sha256: problem_sha,
		sources,
		summary_binding_sha256: binding,
	})
}

fn word(value: f64) -> String {
	format!("{:016x}", value.to_bits())
}

pub(super) fn program(point: &[f64], fixed_b: &[u64], profile: &str) -> Value {
	if profile == ORIGINAL_TRUNK_PROFILE {
		return json!([
			{"target":"readout","rect":[0,3,0,49],"operation":{"opcode":"add","alpha_word":word(1.),"delta_words":point.iter().map(|&x|word(x)).collect::<Vec<_>>()}}
		]);
	}
	json!([
		{"target":"charge_column","rect":[0,48,0,1],"operation":{"opcode":"scale","factor_word":word(0.)}},
		{"target":"charge_column","rect":[0,48,0,1],"operation":{"opcode":"add","alpha_word":word(1.),"delta_words":vec![word(0.);48]}},
		{"target":"readout","rect":[0,3,0,49],"operation":{"opcode":"add","alpha_word":word(1.),"delta_words":point.iter().map(|&x|word(x)).collect::<Vec<_>>()}},
		{"target":"readout","rect":[3,4,0,49],"operation":{"opcode":"scale","factor_word":word(0.)}},
		{"target":"readout","rect":[3,4,0,49],"operation":{"opcode":"add","alpha_word":word(1.),"delta_words":fixed_b.iter().map(|x|format!("{x:016x}")).collect::<Vec<_>>()}}
	])
}

/// A and b are exact admitted F64 numbers, and delta is the exact difference
/// between actual stored candidate and anchor words (not a rounded subtraction).
/// |delta| <= 16384, |A| <= 4 and n=147 imply |A delta-b| < 2^24.
/// The common coefficient scale 2^-2148 therefore needs fewer than 2173 bits.
pub(super) fn exact_slacks(
	problem: &solver::Problem,
	anchor: &[u64],
	candidate: &[u64],
) -> Result<Value> {
	ensure!(
		anchor.len() == 196 && candidate.len() == 196,
		"complete readout words required"
	);
	let delta =
		anchor[..147]
			.iter()
			.zip(&candidate[..147])
			.map(|(&a, &b)| {
				Ok(exact::scaled(f64::from_bits(b))?
					.checked_sub(&exact::scaled(f64::from_bits(a))?)?)
			})
			.collect::<Result<Vec<Integer>>>()?;
	let mut negative_rows = Vec::new();
	let mut zero_rows = 0usize;
	let mut minimum: Option<(usize, Integer)> = None;
	for (row, coefficients) in problem.matrix.chunks_exact(DIMENSIONS).enumerate() {
		let mut lhs = Integer::zero();
		for (&coefficient, difference) in coefficients.iter().zip(&delta) {
			if coefficient == 0. || difference.is_zero() {
				continue;
			}
			lhs = lhs.checked_add(&exact::scaled(coefficient)?.checked_mul(difference)?)?;
		}
		let rhs = exact::scaled(problem.rhs[row])?.checked_shl(1074)?;
		let slack = lhs.checked_sub(&rhs)?;
		if slack < Integer::zero() {
			negative_rows.push(row);
		}
		if slack.is_zero() {
			zero_rows += 1;
		}
		if minimum.as_ref().is_none_or(|(_, value)| slack < *value) {
			minimum = Some((row, slack));
		}
	}
	let (row, minimum) = minimum.context("nonempty affine summary required")?;
	Ok(json!({
		"rows_verified":problem.rows,
		"storage_delta":"exact difference of candidate and original anchor F64 words",
		"minimum_row":row,
		"minimum_slack":exact::scalar(&minimum,2148)?,
		"negative_rows":negative_rows,
		"negative_row_count":negative_rows.len(),
		"zero_row_count":zero_rows,
		"exact_stored_candidate_satisfies_supplied_halfspaces":negative_rows.is_empty(),
		"summary_derivation_from_model_or_graph_verified":false,
		"exact_optimizer_optimality_verified":false
	}))
}

pub(super) fn solver_report(outcome: &solver::Outcome, wall_seconds: f64) -> Value {
	json!({
		"algorithm":"bounded two-pass QR dual active-set proposal",
		"numerical_kkt_met":outcome.numerical_kkt_met,
		"abstention":outcome.abstention,
		"point_words":outcome.point.iter().map(|&x|word(x)).collect::<Vec<_>>(),
		"nonzero_multipliers":outcome.multipliers.iter().enumerate().filter(|(_,x)|**x!=0.)
			.map(|(row,&x)|json!({"row":row,"word":word(x)})).collect::<Vec<_>>(),
		"active_rows":outcome.active,
		"work":{
			"global_scans":outcome.work.scans,"pivots":outcome.work.pivots,
			"qr_factorizations":outcome.work.factorizations,
			"exact_identical_or_opposite_dependencies":outcome.work.exact_identical_row_dependencies,
			"row_additions":outcome.work.row_additions,"row_deletions":outcome.work.row_deletions,
			"counted_dot_and_scan_products":outcome.work.scalar_products
		},
		"trace":outcome.trace.iter().map(|t|json!({
			"scan":t.scan,"active":t.active,"maximum_violation":t.violation,
			"primal":t.primal,"dual":t.dual,"gap":t.gap
		})).collect::<Vec<_>>(),
		"internal_wall_seconds":wall_seconds,
		"internal_wall_limit_seconds":15,
		"exact_optimality_verified":false
	})
}

pub fn plan(anchor: FullCheckpoint, summary: ConditionalQ147) -> Result<Value> {
	plan_with_profile(anchor, summary, ZERO_CHARGE_PROFILE)
}

/// The existing entry point retains its original zero-charge interpretation.
/// The composed operation must explicitly select a bound representation profile.
pub fn plan_with_profile(
	anchor: FullCheckpoint,
	summary: ConditionalQ147,
	profile: &str,
) -> Result<Value> {
	plan_internal(anchor, summary, profile, None)
}

/// Only the native strict compiler can supply this non-deserializable P+ token.
/// The semantic summary and every stored-word slack remain bound to original P.
pub(super) fn plan_with_clearance(
	anchor: FullCheckpoint,
	summary: ConditionalQ147,
	numerical: StrictNumericalProblem,
) -> Result<Value> {
	plan_internal(anchor, summary, ORIGINAL_TRUNK_PROFILE, Some(numerical))
}

fn plan_internal(
	anchor: FullCheckpoint,
	summary: ConditionalQ147,
	profile: &str,
	numerical: Option<StrictNumericalProblem>,
) -> Result<Value> {
	ensure!(
		matches!(profile, ZERO_CHARGE_PROFILE | ORIGINAL_TRUNK_PROFILE),
		"unsupported conditional Q147 representation profile"
	);
	let anchor = FullImage::admit(&anchor)?;
	let before = rounding::check_numeric_profile()?;
	let raw = encoding::unhex(&summary.problem_wire_hex, MAX_SUMMARY_BYTES)?;
	encoding::bind(&raw, &summary.problem_sha256)?;
	let problem = wire::decode(&raw).map_err(anyhow::Error::msg)?;
	ensure!(
		problem.dimensions == DIMENSIONS && problem.rows <= MAX_ROWS,
		"MCP conditional Q147 summary dimensions"
	);
	ensure!(
		summary.fixed_b_words.len() == 49,
		"complete fixed B49 condition required"
	);
	let fixed_b = summary
		.fixed_b_words
		.iter()
		.map(|s| {
			let value = encoding::f64_word(s)?;
			ensure!(value.abs() <= 8192., "bounded fixed B condition required");
			Ok(value.to_bits())
		})
		.collect::<Result<Vec<_>>>()?;
	let preserve_trunk = profile == ORIGINAL_TRUNK_PROFILE;
	if preserve_trunk {
		ensure!(
			&anchor.parameters[1].words()[147..] == fixed_b.as_slice(),
			"original-trunk profile requires every original B49 storage word unchanged"
		);
	}
	let (sources_sha, fixed_b_sha) = bind_summary(&anchor, &summary, &fixed_b, &problem, profile)?;
	let solver_problem = match &numerical {
		Some(numerical) => {
			ensure!(
				preserve_trunk,
				"strict clearance requires the original trunk"
			);
			for expected in numerical.sources() {
				ensure!(
					summary
						.sources
						.iter()
						.filter(|source| source.name == expected.name
							&& source.bytes == expected.bytes
							&& source.sha256 == expected.sha256)
						.count() == 1,
					"strict P+ and clearance certificate are not bound to the semantic summary"
				);
			}
			numerical.for_semantic(&summary.problem_sha256)?
		}
		None => &problem,
	};
	let started = Instant::now();
	let outcome = solver::solve_with_limit(solver_problem, Duration::from_secs(15))
		.map_err(anyhow::Error::msg)?;
	let elapsed = started.elapsed().as_secs_f64();
	let mut report = json!({
		"schema":"hepta.weight.native-plan.v1","family":FAMILY,
		"status":"ABSTAINED","proposal_ready":false,"program_accepted":false,
		"anchor_checkpoint_sha256":anchor.model.sha(),
		"requires_session_parent_sha256":anchor.model.sha(),
		"fixed_noneditable_model_semantics_sha256":anchor.fixed_identity,
		"condition":profile,"representation_profile":profile,"fixed_b49_words_sha256":fixed_b_sha,
		"problem_sha256":summary.problem_sha256,"summary_binding_sha256":summary.summary_binding_sha256,
		"named_sources_sha256":sources_sha,"rows":problem.rows,"dimensions":problem.dimensions,
		"program":Value::Null,"program_sha256":Value::Null,"planned_candidate_sha256":Value::Null,
		"candidate_budget":Value::Null,"stored_candidate_halfspaces":Value::Null,
		"private_parameters_restored":true,"source_modified":false,"candidate_published":false,
		"policy_quality_verified":false,"production_eligible":false
	});
	report["solver"] = solver_report(&outcome, elapsed);
	if let Some(numerical) = &numerical {
		let reference = numerical.reference();
		report["solver"]["input_problem_sha256"] = reference["numerical_problem_sha256"].clone();
		report["solver"]["input_problem_role"] = json!("numerical_Pplus");
		report["solver"]["exact_Pplus_feasibility_verified"] = json!(false);
		report["numerical_planning"] = reference;
	}
	report["optimizer_invocations"] = json!(1);
	report["gradient_steps"] = json!(0);
	report["neural_forwards"] = json!(0);
	report["physical_source_or_summary_derivation_verified"] = json!(false);
	report["exact_nonconvex_global_optimality_verified"] = json!(false);
	report["requires_full_network_transaction"] = json!(true);
	report["original_trunk_and_b49_required_unchanged"] = json!(preserve_trunk);
	report["original_trunk_and_b49_storage_verified"] = json!(false);
	report["scope"] = json!(if preserve_trunk {
		"conditional numerical Q147-only proposal preserving the original complete trunk and B49 words; exact stored-word costs and supplied linear slacks only; no model-quality acceptance, automatic publication or physical-law proof"
	} else {
		"conditional numerical Q147 proposal with fixed B and zero-charge structure; exact stored-word costs and supplied linear slacks only; no model-quality acceptance, automatic publication or physical-law proof"
	});
	report["abstention"] = json!(outcome.abstention);
	if outcome.numerical_kkt_met {
		let program = program(&outcome.point, &fixed_b, profile);
		let instructions: Vec<Instruction> = serde_json::from_value(program.clone())?;
		let mut runtime = Runtime::new(anchor.parameters.clone())?;
		let compiled = Program::compile(
			&runtime,
			instructions
				.into_iter()
				.map(Instruction::compile)
				.collect::<Result<Vec<_>>>()?,
		)?;
		match runtime.execute(&compiled) {
			Err(failure) => {
				ensure!(
					failure.restored && runtime.parameters() == anchor.parameters,
					"planning ISA failure did not restore private words"
				);
				report["abstention"] = json!(failure.error.to_string());
			}
			Ok(executed) => {
				report["private_instructions_materialized"] = json!(executed.steps.len());
				let checked = (|| -> Result<()> {
					let candidate = anchor.candidate(runtime.parameters())?;
					if preserve_trunk {
						// FullImage::candidate also checks the complete protected typed
						// tree. Together with this exact charge-column equality, all
						// 48x85 W1 and 48 b1 words are unchanged, including zero signs.
						ensure!(
							candidate.parameters[0] == anchor.parameters[0],
							"original-trunk profile modified hidden storage words"
						);
					} else {
						ensure!(
							candidate.parameters[0].words().iter().all(|&w| w == 0),
							"planned charge condition must be canonical positive zero"
						);
					}
					ensure!(
						&candidate.parameters[1].words()[147..] == fixed_b.as_slice(),
						"fixed B storage condition changed during typed materialization"
					);
					report["original_trunk_and_b49_storage_verified"] = json!(preserve_trunk);
					let (costs, passes) = budget(&candidate.parameters, &anchor.parameters)?;
					report["candidate_budget"] = costs;
					ensure!(
						passes,
						"planned candidate exceeds an exact head or structure budget"
					);
					report["stored_candidate_halfspaces"] = exact_slacks(
						&problem,
						anchor.parameters[1].words(),
						candidate.parameters[1].words(),
					)?;
					report["status"] = json!("NUMERICAL_PROPOSAL");
					report["proposal_ready"] = json!(true);
					report["planned_candidate_sha256"] = json!(candidate.model.sha());
					report["program_sha256"] = json!(encoding::sha(&serde_json::to_vec(&program)?));
					report["program"] = program;
					report["abstention"] = Value::Null;
					Ok(())
				})();
				let restored = runtime.undo();
				ensure!(
					restored && runtime.parameters() == anchor.parameters,
					"planning temporary words did not restore to anchor"
				);
				if let Err(error) = checked {
					report["status"] = json!("ABSTAINED");
					report["proposal_ready"] = json!(false);
					report["program"] = Value::Null;
					report["program_sha256"] = Value::Null;
					report["planned_candidate_sha256"] = Value::Null;
					report["abstention"] = json!(error.to_string());
				}
			}
		}
	}
	let after = rounding::check_numeric_profile()?;
	ensure!(
		before.mxcsr_control == after.mxcsr_control,
		"planning numerical control drift"
	);
	report["numeric_profile"] = json!({"mxcsr_control":after.mxcsr_control,
        "separated_word":word(f64::from_bits(after.separated_word)),
        "fused_word":word(f64::from_bits(after.fused_word)),
        "underflow_word":word(f64::from_bits(after.underflow_word)),
        "tiny_add_word":word(f64::from_bits(after.tiny_add_word))});
	Ok(report)
}

#[cfg(test)]
#[path = "full_network_planner_tests.rs"]
mod tests;
