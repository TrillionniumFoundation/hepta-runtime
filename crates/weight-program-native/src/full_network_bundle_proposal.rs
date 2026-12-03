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

//! One bounded QR proposal and one live private ISA journal shared by both gates.
//! There is no per-graph parameter apply, publication, or durable pointer.
use super::{clearance, gate, planner, FullGate, FullImage, GRAPH_COUNT};
use crate::{json as encoding, request::Instruction};
use anyhow::{ensure, Result};
use hepta_bounded_qr_planner::{solver, wire};
use hepta_wisa_typed_qualification::{Program, Runtime};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

pub(super) struct PendingCandidate {
	pub(super) candidate: FullImage,
	pub(super) runtime: Runtime,
}

pub(super) struct Proposal {
	pub(super) report: Value,
	pub(super) pending: Option<PendingCandidate>,
}

fn restore(runtime: &mut Runtime, anchor: &FullImage) -> Result<()> {
	ensure!(
		runtime.undo() && runtime.parameters() == anchor.parameters,
		"shared proposal journal did not restore every original storage word"
	);
	Ok(())
}

/// A fresh private token is returned only after the original exact stored ball
/// and semantic P pass. Unlike the legacy inspection planner, its sole ISA
/// journal is held through verification rather than undone and applied again.
pub(super) fn propose(
	anchor: &FullImage,
	summary: &planner::ConditionalQ147,
	numerical: clearance::StrictNumericalProblem,
) -> Result<Proposal> {
	let raw = encoding::unhex(&summary.problem_wire_hex, planner::MAX_SUMMARY_BYTES)?;
	encoding::bind(&raw, &summary.problem_sha256)?;
	let semantic = wire::decode(&raw).map_err(anyhow::Error::msg)?;
	ensure!(
		semantic.dimensions == planner::DIMENSIONS && semantic.rows <= planner::MAX_ROWS,
		"complete bounded semantic union required"
	);
	let numerical_problem = numerical.for_semantic(&summary.problem_sha256)?;
	for expected in numerical.sources() {
		ensure!(summary.sources.iter().filter(|source| source.name == expected.name
			&& source.bytes == expected.bytes && source.sha256 == expected.sha256).count() == 1,
			"shared numerical problem and clearance certificate must bind the original semantic union");
	}
	let mut report = json!({
		"schema":"hepta.weight.native-strict-bundle-proposal.v1",
		"status":"ABSTAINED","proposal_ready":false,"optimizer_invocations":1,
		"problem_sha256":summary.problem_sha256,"summary_binding_sha256":summary.summary_binding_sha256,
		"numerical_planning":numerical.reference(),"solver":Value::Null,
		"program":Value::Null,"program_sha256":Value::Null,"planned_candidate_sha256":Value::Null,
		"candidate_q147_words":Value::Null,"candidate_budget":Value::Null,
		"stored_candidate_halfspaces":Value::Null,"candidate_materializations_started":0,
		"candidate_materializations_completed":0,"ISA_executions_started":0,"ISA_executions_completed":0,
		"private_parameters_restored":true,"full_value_gate_started":false,
		"original_trunk_and_b49_storage_verified":false,"candidate_published":false,
		"policy_quality_verified":false,"exact_optimizer_optimality_verified":false,
		"source_modified":false,"production_eligible":false,"gradient_steps":0,
	});
	let started = Instant::now();
	let outcome = solver::solve_with_limit(numerical_problem, Duration::from_secs(15))
		.map_err(anyhow::Error::msg)?;
	report["solver"] = planner::solver_report(&outcome, started.elapsed().as_secs_f64());
	report["solver"]["input_problem_sha256"] =
		report["numerical_planning"]["numerical_problem_sha256"].clone();
	report["solver"]["input_problem_role"] = json!("numerical_Pplus");
	report["abstention"] = json!(outcome.abstention);
	if !outcome.numerical_kkt_met {
		return Ok(Proposal {
			report,
			pending: None,
		});
	}
	let program = planner::program(
		&outcome.point,
		&anchor.parameters[1].words()[147..],
		planner::ORIGINAL_TRUNK_PROFILE,
	);
	ensure!(
		program
			.as_array()
			.is_some_and(|instructions| instructions.len() == 1),
		"shared proposal must contain only one Q147 add"
	);
	let instructions: Vec<Instruction> = serde_json::from_value(program.clone())?;
	let mut runtime = Runtime::new(anchor.parameters.clone())?;
	let compiled = Program::compile(
		&runtime,
		instructions
			.into_iter()
			.map(Instruction::compile)
			.collect::<Result<Vec<_>>>()?,
	)?;
	report["program_sha256"] = json!(encoding::sha(&serde_json::to_vec(&program)?));
	report["program"] = program;
	report["ISA_executions_started"] = json!(1);
	match runtime.execute(&compiled) {
		Err(failure) => {
			ensure!(
				failure.restored && runtime.parameters() == anchor.parameters,
				"failed shared ISA did not restore its own original words"
			);
			report["abstention"] = json!(failure.error.to_string());
			report["status"] = json!("ISA_ABSTAINED_PARENT_RETAINED");
			return Ok(Proposal {
				report,
				pending: None,
			});
		}
		Ok(executed) => {
			report["ISA_executions_completed"] = json!(1);
			report["instructions"] = json!(executed
				.steps
				.iter()
				.map(|step| json!({
					"index":step.index,"opcode":step.opcode,"target":step.target,
					"changed_words":step.changed_words,"changed_numeric":step.changed_numeric,
				}))
				.collect::<Vec<_>>());
		}
	}
	let checked = (|| -> Result<FullImage> {
		report["candidate_materializations_started"] = json!(1);
		let candidate = anchor.candidate(runtime.parameters())?;
		report["candidate_materializations_completed"] = json!(1);
		report["planned_candidate_sha256"] = json!(candidate.model.sha());
		report["candidate_q147_words"] = json!(candidate.parameters[1].words()[..147]
			.iter()
			.map(|word| format!("{word:016x}"))
			.collect::<Vec<_>>());
		anchor.model.same_fixed_family(&candidate.model)?;
		ensure!(
			candidate.parameters[0] == anchor.parameters[0]
				&& candidate.parameters[1].words()[147..] == anchor.parameters[1].words()[147..],
			"shared candidate modified the original complete trunk or B49 storage words"
		);
		report["original_trunk_and_b49_storage_verified"] = json!(true);
		let (cost, pass) = super::super::budget(&candidate.parameters, &anchor.parameters)?;
		report["candidate_budget"] = cost;
		ensure!(
			pass,
			"shared candidate exceeds the original exact storage ball"
		);
		let slacks = planner::exact_slacks(
			&semantic,
			anchor.parameters[1].words(),
			candidate.parameters[1].words(),
		)?;
		let pass = slacks["exact_stored_candidate_satisfies_supplied_halfspaces"] == true;
		report["stored_candidate_halfspaces"] = slacks;
		ensure!(
			pass,
			"shared actual stored delta does not satisfy every original semantic P row"
		);
		Ok(candidate)
	})();
	match checked {
		Err(error) => {
			restore(&mut runtime, anchor)?;
			report["status"] = json!("STORED_CANDIDATE_ABSTAINED_PARENT_RETAINED");
			report["abstention"] = json!(error.to_string());
			Ok(Proposal {
				report,
				pending: None,
			})
		}
		Ok(candidate) => {
			report["status"] = json!("ONE_SHARED_CANDIDATE_READY_FOR_ALL_GATES");
			report["proposal_ready"] = json!(true);
			report["private_parameters_restored"] = json!(false);
			report["abstention"] = Value::Null;
			Ok(Proposal {
				report,
				pending: Some(PendingCandidate { candidate, runtime }),
			})
		}
	}
}

/// Accept only after both complete gates. A normal first rejection does not
/// suppress the second observation; an errored subcall preserves its unknown
/// arithmetic work and cannot be relabelled as a completed policy evaluation.
pub(super) fn verify_and_decide(
	anchor: &FullImage,
	mut pending: PendingCandidate,
	prepared: Vec<(FullGate, gate::PreparedParent)>,
	goals: &[Value],
) -> Result<Value> {
	ensure!(
		prepared.len() == GRAPH_COUNT && goals.len() == GRAPH_COUNT,
		"both prepared graph gates are mandatory"
	);
	ensure!(
		pending.runtime.parameters() == pending.candidate.parameters,
		"shared candidate and live private ISA journal differ before verification"
	);
	let candidate_sha = pending.candidate.model.sha().to_owned();
	let mut reports = Vec::with_capacity(GRAPH_COUNT);
	let mut error = None;
	let mut started = 0usize;
	for (index, (params, parent)) in prepared.into_iter().enumerate() {
		started += 1;
		let checked = (|| -> Result<Value> {
			let gate_report =
				gate::verify_prepared(anchor, anchor, &pending.candidate, &params, parent)?;
			ensure!(
				gate_report["candidate_hidden_reused_from_current_parent"] == true
					&& gate_report["parent_hidden_f64_le_sha256"]
						== goals[index]["native_hidden_f64_le_sha256"]
					&& gate_report["parent_exact_values_trace_sha256"]
						== goals[index]["native_parent_exact_values_trace_sha256"],
				"shared candidate gate is detached from the native prepared parent"
			);
			if gate_report["accepted"] == true {
				ensure!(
					gate_report["internally_compiled_strict_family_membership_verified"] == true
						&& gate_report["internally_compiled_strict_root_bound_verified"] == true,
					"accepted shared gate lacks its native strict family and path lower bound"
				);
			}
			Ok(gate_report)
		})();
		match checked {
			Ok(gate_report) => reports.push(json!({"graph":index,"candidate_sha256":candidate_sha,
				"gate_request_binding_sha256":encoding::sha(&serde_json::to_vec(&params)?),
				"complete":true,"gate":gate_report})),
			Err(failure) => {
				error = Some(json!({"graph":index,"error":failure.to_string(),
					"unreturned_gate_work_unknown_not_zero":true}));
				break;
			}
		}
	}
	ensure!(
		pending.runtime.parameters() == pending.candidate.parameters,
		"verification changed shared candidate storage words"
	);
	let accepted = error.is_none()
		&& reports.len() == GRAPH_COUNT
		&& reports.iter().all(|r| r["gate"]["accepted"] == true);
	let mut rollback = false;
	if !accepted {
		restore(&mut pending.runtime, anchor)?;
		rollback = true;
	}
	let final_image = if accepted { &pending.candidate } else { anchor };
	Ok(json!({
		"schema":"hepta.weight.native-strict-bundle-decision.v1",
		"accepted":accepted,"status":if accepted {"ALL_GRAPHS_ACCEPTED_ONE_SHARED_CANDIDATE"}
			else if error.is_some() {"GATE_ERROR_ONE_SHARED_CANDIDATE_RESTORED"}
			else {"SOME_GRAPH_REJECTED_ONE_SHARED_CANDIDATE_RESTORED"},
		"candidate_sha256":candidate_sha,"gate_results":reports,"error":error,
		"gate_calls_started":started,"gate_calls_completed":reports.len(),
		"arithmetic_call_counts_complete":error.is_none(),"aggregate_decisions":1,
		"all_graphs_required":true,"per_graph_parameter_applications":0,
		"rollback_words_verified":rollback,"rollback_complete_source_bytes_verified":rollback,
		"parent_retained_complete_bytes_verified":rollback,
		"final_sha256":final_image.model.sha(),"final_checkpoint_hex":encoding::hex(final_image.model.bytes()),
		"original_parent_equals_norm_anchor":true,"candidate_published":false,
		"source_modified":false,"live_pointer_changed":false,"durable_receipt":false,
		"production_eligible":false,"unknown_execution_state_is_rollback":false,
	}))
}
