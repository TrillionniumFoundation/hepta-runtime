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
//! A bounded one-original research process; exec replaces Python, never spawns a child.
use anyhow::{ensure, Context, Result};
use hepta_renewal_fixed_b_proposal_research as proposal;
use proposal::cell::envelope::{complete_graph::generate_until, exact_envelope::evaluate_until};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::time::{Duration, Instant};
mod mcp;
mod owned_io;
mod source;

fn hash(raw: &[u8]) -> String {
	Sha256::digest(raw)
		.iter()
		.map(|x| format!("{x:02x}"))
		.collect()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn numeric() -> Result<Value> {
	#[link(name = "m")]
	unsafe extern "C" {
		fn fegetround() -> i32;
	}
	let mut csr = 0_u32;
	// One observation only; the process never changes rounding, FTZ or DAZ.
	unsafe {
		std::arch::asm!("stmxcsr [{ptr}]", ptr = in(reg) &mut csr, options(nostack, preserves_flags));
	}
	let rounding = unsafe { fegetround() };
	ensure!(
		csr & 0xe040 == 0 && rounding == 0,
		"native RN/gradual numeric premise"
	);
	Ok(json!({"mxcsr_hex":format!("{csr:08x}"),"fegetround":rounding,"rn_gradual_observed":true}))
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn numeric() -> Result<Value> {
	anyhow::bail!("fixed Linux x86_64 native profile")
}

fn phase(out: &mut owned_io::Output, ledger: &mut Value, name: &str, stage: u32) -> Result<()> {
	ledger["stage"] = json!(name);
	ledger["last_stage_ordinal"] = json!(stage);
	out.json(&format!("PHASE_{stage:02}.json"), ledger)?;
	Ok(())
}

fn science(
	source: &source::OriginalSource,
	out: &mut owned_io::Output,
	trial: &mut owned_io::Trial,
	ledger: &mut Value,
	deadline: Instant,
) -> Result<Value> {
	ledger["graph_attempts"] = json!(1);
	ledger["graph_work_complete"] = json!(false);
	phase(out, ledger, "NATIVE_COMPLETE_GRAPH", 1)?;
	let graph = generate_until(source.params(), deadline)?;
	ledger["graph_work"] = serde_json::to_value(graph.work())?;
	ledger["graph_work_complete"] = json!(true);
	out.json("NATIVE_GRAPH.json", &graph)?;
	ledger["exact_envelope_attempts"] = json!(1);
	ledger["exact_envelope_work_complete"] = json!(false);
	phase(out, ledger, "EXACT_FIXED_B_ENVELOPE", 2)?;
	let envelope = evaluate_until(&graph, deadline)?;
	ledger["envelope_work"] = serde_json::to_value(envelope.work())?;
	ledger["exact_envelope_work_complete"] = json!(true);
	out.json("EXACT_ENVELOPE.json", &envelope)?;
	phase(out, ledger, "DERIVE_SOURCE_OWNED_Q147_CELL", 3)?;
	let mut derivation = proposal::cell::Work::new(deadline);
	let derived_result = proposal::cell::derive(
		&[(&graph, &envelope)],
		source.params().checkpoint_json.as_bytes(),
		&mut derivation,
	);
	ledger["cell_work"] = serde_json::to_value(&derivation)?;
	out.json("CELL_WORK.json", &derivation)?;
	let derived = derived_result?;
	out.json("CELL_IDENTITY.json", derived.identity())?;
	out.write("PARENT_HEAD196.f64", &derived.parent_head_f64_le())?;
	phase(out, ledger, "ONE_NATIVE_Q147_PROPOSAL", 4)?;
	let mut proposal_work = proposal::ProposalWork::new(deadline);
	let generated_result = proposal::generate(&derived, &mut proposal_work);
	ledger["proposal_work"] = proposal_work.as_json();
	out.json("PROPOSAL_WORK.json", &proposal_work.as_json())?;
	if let Some(prefix) = proposal_work.candidate_prefix() {
		out.write("SERIALIZED_CANDIDATE_PREFIX.f64", prefix)?;
	}
	let generated = match generated_result {
		Ok(value) => value,
		Err(error) => {
			return Ok(
				json!({"candidate_accepted":false,"outcome":"PROPOSAL_REFUSED",
			"refusal":error.to_string(),"infeasibility_proved":false,"quality_improvement":false}),
			)
		}
	};
	out.write("ACCEPTED_HEAD196.f64", generated.head196_f64_le())?;
	out.json("GENERATED_IDENTITY.json", generated.identity())?;
	out.json(
		"STORED_FEASIBILITY.json",
		generated.stored_evidence().identity(),
	)?;
	phase(out, ledger, "MATERIALIZE_TYPED_CANDIDATE_GZIP", 5)?;
	let prepared = mcp::prepare(source, &generated)?;
	let candidate_pin = trial.install(&prepared, out)?;
	Ok(
		json!({"candidate_accepted":true,"outcome":"STORED_FEASIBLE_CANDIDATE_MATERIALIZED",
		"candidate_gzip":candidate_pin,"changed_q147_words":prepared.intent()["changed_q147_words"],
		"candidate_head196_sha256":hash(generated.head196_f64_le()),
		"native_verified_plan_consumed":false,"quality_improvement":false}),
	)
}

fn run(request: &source::Request, out: &mut owned_io::Output, ledger: &mut Value) -> Result<Value> {
	ensure!(
		request.schema == "hepta.renewal.fixed-b-native-exec-request.v1"
			&& request.preexec_pid == std::process::id(),
		"same science leader PID across Python execve"
	);
	let receipt = owned_io::read(&out.path("PRE_EXEC.json"), 64 * 1024)?;
	ensure!(
		hash(&receipt) == request.preexec_receipt_sha256,
		"pre-exec immutable receipt binding"
	);
	let observed_before = numeric()?;
	out.json("NATIVE_NUMERIC_BEFORE.json", &observed_before)?;
	if request.mode == source::CONTROL_MODE {
		ensure!(
			request.original_protocol_utf8.is_empty()
				&& request.checkpoint_gzip_hex.is_empty()
				&& request.graph_gzip_hex.is_empty(),
			"public process control has no model input"
		);
		return Ok(
			json!({"status":"COMPLETE","mode":request.mode,"public_exec_control_only":true,
			"python_preexec_pid":request.preexec_pid,"native_pid":std::process::id(),"same_pid":true,
			"original_checkpoints":0,"model_forwards":0,"optimizer_calls":0,
			"numeric_before":observed_before,"numeric_after":numeric()?,"quality_or_original_trial_qualification":false}),
		);
	}
	let source = source::admit(request)?;
	out.json("ADMITTED_SOURCE.json", source.identity())?;
	let mut trial = owned_io::Trial::reserve(&source, out)?;
	ledger["full_original_inverse_reserved"] = json!(true);
	let deadline = Instant::now() + Duration::from_secs(60);
	let result = (|| {
		phase(out, ledger, "INVERSE_RESERVED_BEFORE_ANY_CANDIDATE", 0)?;
		science(&source, out, &mut trial, ledger, deadline)
	})();
	// Compensation has no dependency on forward time, graph success or solver status.
	let inverse = trial.restore(out);
	let numeric_after = numeric();
	ledger["inverse_result"] = match &inverse {
		Ok(value) => value.clone(),
		Err(error) => json!({"unknown":true,"error":error.to_string()}),
	};
	ledger["numeric_after"] = match &numeric_after {
		Ok(value) => value.clone(),
		Err(error) => json!({"premise_failed":true,"error":error.to_string()}),
	};
	out.json("FINAL_WORK.json", ledger)?;
	let inverse = inverse?;
	let numeric_after = numeric_after?;
	let outcome = result?;
	ensure!(
		outcome["candidate_accepted"] != true || inverse["candidate_relation_verified"] == true,
		"published candidate must be read back before restored-success claim"
	);
	Ok(
		json!({"status":"COMPLETE","schema":"hepta.renewal.fixed-b-native-original-trial.v1",
		"mode":request.mode,"source":source.identity(),"outcome":outcome,"inverse":inverse,
		"work":ledger,"python_preexec_pid":request.preexec_pid,"native_pid":std::process::id(),"same_pid":true,
		"numeric_before":observed_before,"numeric_after":numeric_after,
		"original_source_paths_written":false,"same_native_numeric_profile_only":true,
		"old_numpy_strict_parity_status":"UNCHANGED_0_OF_5",
		"new_hidden_and_head_calls_are_in_graph_work":true,
		"native_verified_plan_consumed":false,"full_147_global_optimum_proved":false,
		"new_quality_or_generalization_qualification":false,"production_adoption_eligible":false,
		"restarted_process_recovery_qualified":false,"promotion":false}),
	)
}

fn main() -> std::process::ExitCode {
	let started = Instant::now();
	let mut args = std::env::args_os().skip(1);
	let parsed = (|| -> Result<_> {
		let request = PathBuf::from(args.next().context("request path")?);
		let expected = args
			.next()
			.context("request SHA")?
			.into_string()
			.map_err(|_| anyhow::anyhow!("UTF8 request digest"))?;
		let output = PathBuf::from(args.next().context("owned output path")?);
		ensure!(args.next().is_none(), "exact native argv");
		let raw = owned_io::read(&request, 2 * 1024 * 1024)?;
		ensure!(hash(&raw) == expected, "immutable native request bytes");
		let request: source::Request = serde_json::from_slice(&raw)?;
		Ok((request, owned_io::Output::open(output)?))
	})();
	let (request, mut out) = match parsed {
		Ok(value) => value,
		Err(error) => {
			eprintln!("native admission failed: {error:#}");
			return std::process::ExitCode::FAILURE;
		}
	};
	let mut ledger = json!({"stage":"ADMISSION","graph_attempts":0,"exact_envelope_attempts":0,
		"graph_work":null,"envelope_work":null,"cell_work":null,"proposal_work":null,
		"failed_started_stage_work_is_unknown_not_zero":true,"python_hidden_forwards":0,
		"neural_gradients":0,"legacy_40_cell_sweeps":0,"child_processes_spawned_by_native":0});
	let outcome = run(&request, &mut out, &mut ledger);
	let mut result = match outcome {
		Ok(value) => value,
		Err(error) => {
			json!({"status":"FAILED","schema":"hepta.renewal.fixed-b-native-original-trial.v1",
			"error":error.to_string(),"work":ledger,"candidate_accepted":false,
			"unknown_or_failed_is_not_infeasibility":true,"promotion":false})
		}
	};
	result["native_wall_seconds_before_final_record"] = json!(started.elapsed().as_secs_f64());
	result["native_output_bytes_attempted_before_final_record"] = json!(out.bytes_attempted());
	result["complete_cpu_and_process_cleanup_require_external_owner_receipt"] = json!(true);
	let complete = result["status"] == "COMPLETE";
	if let Err(error) = out.json("RESULT.json", &result) {
		eprintln!("native final record failed: {error:#}");
		return std::process::ExitCode::FAILURE;
	}
	if complete {
		std::process::ExitCode::SUCCESS
	} else {
		std::process::ExitCode::FAILURE
	}
}
