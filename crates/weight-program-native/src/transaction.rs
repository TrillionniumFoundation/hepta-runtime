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

//! One Rust-owned transaction: immutable parent/anchor, typed candidate, verification, rollback.
//! No pathname, network operation, persistent publication, or live activation is accepted here.
use crate::{
	admission::{Family, Model},
	exact, forward, json as encoding,
	request::{DualRow, Request},
};
use anyhow::{ensure, Context, Result};
use hepta_exact_core::certificate::{self, Certificate, Row};
use hepta_wisa_typed_qualification::{rounding, Program, Runtime};
use serde_json::{json, Value};

fn base_report(parent: &Model, anchor: &Model) -> Result<Value> {
	Ok(
		json!({"schema":"hepta.weight.native-transaction.v1","family":parent.family(),
  "session_parent_sha256":parent.sha(),"anchor_checkpoint_sha256":anchor.sha(),
  "fixed_trunk_sha256":parent.trunk_sha(),"fixed_nonhead_semantics_sha256":parent.fixed_identity()?,"source_modified":false,
  "durable_receipt":false,"interruption_recovery_verified":false,"live_pointer_changed":false,
  "production_eligible":false,"gradient_steps":0,"optimizer_steps":0,
  "scope":"single in-memory transaction returning complete artifact bytes; source paths and durable publication are outside this core"}),
	)
}
fn reject(
	mut report: Value,
	parent: &Model,
	runtime: &mut Runtime,
	error: Option<String>,
	gate: Value,
	candidate_sha: Option<String>,
) -> Result<Value> {
	runtime.undo();
	ensure!(
		runtime.parameters() == parent.parameters(),
		"native rollback word equality failed"
	);
	report["accepted"] = json!(false);
	report["outcome"] = json!("rejected_and_restored");
	report["rollback_words_verified"] = json!(true);
	report["rollback_complete_source_bytes_verified"] = json!(true);
	report["error"] = json!(error);
	report["gate"] = gate;
	report["candidate_sha256"] = json!(candidate_sha);
	report["final_sha256"] = json!(parent.sha());
	report["final_checkpoint_hex"] = json!(encoding::hex(parent.bytes()));
	Ok(report)
}
fn certify(
	checkpoint: Model,
	coordinates: Vec<usize>,
	radius_word: String,
	rows: Vec<DualRow>,
) -> Result<Value> {
	ensure!(
		checkpoint.family() == Family::HeptaNeuronF64FrozenHidden,
		"linear-family coordinate mapping requires F64 readout"
	);
	ensure!(
		!coordinates.is_empty() && coordinates.len() <= 196 && coordinates.iter().all(|i| *i < 196),
		"bounded readout coordinates"
	);
	let mut unique = coordinates.clone();
	unique.sort_unstable();
	ensure!(
		!unique.windows(2).any(|p| p[0] == p[1]),
		"duplicate linear-family coordinate"
	);
	let mut converted = Vec::with_capacity(rows.len());
	for row in rows {
		converted.push(Row {
			multiplier: encoding::f64_word(&row.multiplier_word)?,
			bound: encoding::f64_word(&row.bound_word)?,
			coefficients: row
				.coefficient_words
				.iter()
				.map(|s| encoding::f64_word(s))
				.collect::<Result<Vec<_>>>()?,
		});
	}
	let certificate = Certificate {
		dimensions: coordinates.len(),
		radius: encoding::f64_word(&radius_word)?,
		rows: converted,
	};
	let report = certificate::verify(&certificate)?;
	let pinned: Vec<_> = coordinates
		.iter()
		.map(
			|i| json!({"index":i,"word":format!("{:016x}",checkpoint.parameters()[0].words()[*i])}),
		)
		.collect();
	Ok(
		json!({"schema":"hepta.weight.native-linear-family.v1","source_sha256":checkpoint.sha(),"coordinates":pinned,
  "certificate":serde_json::from_str::<Value>(&report.json())?,"parameter_writes":0,"source_modified":false,
  "checkpoint_coordinate_mapping_verified":true,"constraint_derivation_from_neural_semantics_verified":false,
  "family_completeness_verified":false,"production_eligible":false}),
	)
}
pub fn run(request: Request) -> Result<Value> {
	match request {
		Request::CompileNeuronCharge244BumpFloor {
			baseline,
			anchor,
			evidence,
		} => crate::full_network::bump_floor::compile(baseline, anchor, *evidence),
		Request::CompileNeuronCharge244Gpi {
			baseline,
			component,
			anchor,
			evidence,
		} => crate::full_network::gpi::compile(baseline, component, anchor, *evidence),
		Request::DiagnoseNeuronFixedBQFamily {
			baseline,
			current,
			anchor,
			evidence,
			include_component_plans,
		} => crate::full_network::diagnostic::diagnose(
			baseline,
			current,
			anchor,
			*evidence,
			include_component_plans,
		),
		Request::InspectScaleNet3264 { checkpoint } => crate::scalenet::inspect(checkpoint),
		Request::TransactScaleNet3264 {
			parent,
			program,
			gate,
		} => crate::scalenet::transact(parent, program, *gate),
		Request::PlanNeuronCharge244Q147 { anchor, summary } => {
			crate::full_network::planner::plan(anchor, *summary)
		}
		Request::PlanTransactNeuronCharge244Q147 {
			anchor,
			objective_profile,
			planning_profile,
			summary,
			gate,
		} => crate::full_network::composed::plan_transact(
			anchor,
			objective_profile,
			planning_profile,
			*summary,
			*gate,
		),
		Request::PlanStrictTransactNeuronCharge244Q147 {
			anchor,
			objective_profile,
			planning_profile,
			goal_profile,
			gate,
		} => crate::full_network::strict::plan_transact(
			anchor,
			objective_profile,
			planning_profile,
			goal_profile,
			*gate,
		),
		Request::PlanStrictBundleTransactNeuronCharge244Q147 {
			anchor,
			objective_profile,
			planning_profile,
			goal_profile,
			gates,
		} => crate::full_network::bundle::plan_transact(
			anchor,
			objective_profile,
			planning_profile,
			goal_profile,
			gates,
		),
		Request::InspectNeuronCharge244 { checkpoint } => crate::full_network::inspect(checkpoint),
		Request::TransactNeuronCharge244 {
			parent,
			anchor,
			program,
			gate,
		} => crate::full_network::transact(parent, anchor, program, *gate),
		Request::Inspect { checkpoint } => {
			let parent = checkpoint.admit()?;
			let readmitted = parent.encode_candidate(parent.parameters())?;
			let mut report = parent.inspect()?;
			report["schema"] = json!("hepta.weight.native-inspection.v1");
			report["serialize_readmit_parameters_identical"] =
				json!(readmitted.parameters() == parent.parameters());
			report["serialize_readmit_nonhead_semantics_identical"] = json!(true);
			report["serialized_checkpoint_sha256"] = json!(readmitted.sha());
			report["serialized_checkpoint_hex"] = json!(encoding::hex(readmitted.bytes()));
			report["source_modified"] = json!(false);
			report["production_eligible"] = json!(false);
			Ok(report)
		}
		Request::CertifyLinearFamily {
			checkpoint,
			coordinates,
			radius_word,
			rows,
		} => certify(checkpoint.admit()?, coordinates, radius_word, rows),
		Request::Transact {
			parent,
			anchor,
			radius_word,
			program,
			gate,
		} => {
			let parent = parent.admit()?;
			let anchor = anchor.admit()?;
			parent.same_fixed_family(&anchor)?;
			let radius = encoding::f64_word(&radius_word)?;
			let limit = exact::radius_squared(radius)?;
			let parent_norm = exact::squared_distance(parent.parameters(), anchor.parameters())?;
			ensure!(
				parent_norm <= limit,
				"session parent already exceeds anchor budget"
			);
			let mut runtime = Runtime::new(parent.parameters().to_vec())?;
			let specs = program
				.into_iter()
				.map(|x| x.compile())
				.collect::<Result<Vec<_>>>()?;
			let program = Program::compile(&runtime, specs)?;
			let mut report = base_report(&parent, &anchor)?;
			report["radius_word"] = json!(radius_word);
			report["radius_squared"] = exact::scalar(&limit, 2148)?;
			report["parent_anchor_squared_distance"] = exact::scalar(&parent_norm, 2148)?;
			report["budget_scope"] = json!(
				if parent.family() == Family::HeptaNeuronF64FrozenHidden {
					"all 196 B/Q readout coordinates jointly; the separately admitted common fixed trunk is not an edit in this family"
				} else {
					"all admitted F32 stored parameter coordinates jointly; not effective BA or full model behavior"
				}
			);
			let executed = match runtime.execute(&program) {
				Ok(result) => result,
				Err(failure) => {
					ensure!(
						failure.restored && runtime.parameters() == parent.parameters(),
						"ISA error rollback not verified"
					);
					report["failed_instruction"] = json!(failure.failed_index);
					report["completed_instructions_before_failure"] =
						json!(failure.completed_steps.len());
					return reject(
						report,
						&parent,
						&mut runtime,
						Some(failure.error.to_string()),
						Value::Null,
						None,
					);
				}
			};
			report["instructions"]=json!(executed.steps.iter().map(|s|json!({"index":s.index,"opcode":s.opcode,"target":s.target,"changed_words":s.changed_words,"changed_numeric":s.changed_numeric})).collect::<Vec<_>>());
			let mut candidate_sha = None;
			let checked = (|| -> Result<(Model, Value)> {
				let candidate = parent.encode_candidate(runtime.parameters())?;
				candidate_sha = Some(candidate.sha().to_owned());
				let anchor_norm =
					exact::squared_distance(candidate.parameters(), anchor.parameters())?;
				let step_norm =
					exact::squared_distance(candidate.parameters(), parent.parameters())?;
				report["candidate_anchor_squared_distance"] = exact::scalar(&anchor_norm, 2148)?;
				report["candidate_parent_squared_distance"] = exact::scalar(&step_norm, 2148)?;
				report["anchor_budget_pass"] = json!(anchor_norm <= limit);
				ensure!(
					anchor_norm <= limit,
					"candidate exceeds exact joint anchor L2 budget"
				);
				let result = forward::verify(&parent, &candidate, &gate)?;
				let after = rounding::check_numeric_profile()?;
				ensure!(
					after.mxcsr_control == executed.profile.mxcsr_control,
					"numerical control drift"
				);
				report["numeric_profile"] = json!({"mxcsr_control":after.mxcsr_control,"separated_word":format!("{:016x}",after.separated_word),"fused_word":format!("{:016x}",after.fused_word),"underflow_word":format!("{:016x}",after.underflow_word),"tiny_add_word":format!("{:016x}",after.tiny_add_word)});
				Ok((candidate, result))
			})();
			match checked {
				Err(error) => reject(
					report,
					&parent,
					&mut runtime,
					Some(error.to_string()),
					Value::Null,
					candidate_sha,
				),
				Ok((candidate, gate)) => {
					let accepted = gate["accepted"]
						.as_bool()
						.context("typed verifier acceptance missing")?;
					if !accepted {
						return reject(report, &parent, &mut runtime, None, gate, candidate_sha);
					}
					report["accepted"] = json!(true);
					report["outcome"] = json!("accepted_on_supplied_evidence");
					report["rollback_words_verified"] = Value::Null;
					report["rollback_complete_source_bytes_verified"] = Value::Null;
					report["gate"] = gate;
					report["error"] = Value::Null;
					report["candidate_sha256"] = json!(candidate.sha());
					report["final_sha256"] = json!(candidate.sha());
					report["final_checkpoint_hex"] = json!(encoding::hex(candidate.bytes()));
					Ok(report)
				}
			}
		}
	}
}
