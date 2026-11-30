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
//! Owner-source-only bounded graph, exact single-bias planning and byte materialization.
//! The legacy arithmetic is a conditional profile; original NumPy parity stays false.
use super::rea_model::session::weight::renewal_source::Source;
use super::weight_renewal_bias_kernel::{bias, handoff, wire};
use super::weight_semantic::{complete_graph as graph, exact_envelope as exact};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

pub(super) const METHOD: &str = "renewal-gen0-read-bias-conditional-v1";

fn digest(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

pub(super) fn implementation() -> String {
	digest(include_bytes!("weight_renewal_bias_compile.rs"))
}

/// Independent of session wrapping, owner changes and rebuilt executable identity.
/// Every call still requires current source and owner authorization.
pub(super) fn semantic(source: &Source) -> Result<Value> {
	let receipt = source.receipt();
	Ok(json!({
		"schema":"hepta.renewal.gen0-bias.semantic-attempt.v1","method":METHOD,
		"original_protocol_sha256":receipt["original"]["protocol_sha256"],
		"original_gzip_sha256":digest(source.original_gzip()),
		"original_checkpoint_json_sha256":digest(source.checkpoint_json().as_bytes()),
		"original_graph_gzip_sha256":receipt["original"]["graph_gzip_sha256"],
		"public_json_sha256":digest(source.public_json().as_bytes()),
		"gen_list_index":0,"coordinate":"network.b2[1]","objective_weights":[1.0],
		"cohort_worlds":1,"relative_q147_radius":"1/2",
		"arithmetic_profile":graph::GRAPH_PROFILE,
		"native_numpy_parity_verified":false,"automatic_retry":false
	}))
}

/// No caller JSON or byte proposal can construct this capability.
pub(in crate::mcp) struct OwnedVerifiedBiasCandidate {
	source: Source,
	bytes: handoff::UnownedVerifiedCandidate,
	portable: Vec<u8>,
	report: Value,
}

impl OwnedVerifiedBiasCandidate {
	pub(in crate::mcp) fn source(&self) -> &Source {
		&self.source
	}
	pub(in crate::mcp) fn bytes(&self) -> &handoff::UnownedVerifiedCandidate {
		&self.bytes
	}
	pub(in crate::mcp) fn portable_plan(&self) -> &[u8] {
		&self.portable
	}
	pub(in crate::mcp) fn report(&self) -> &Value {
		&self.report
	}
}

pub(super) struct Computation {
	pub candidate: Option<OwnedVerifiedBiasCandidate>,
	pub report: Value,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn environment() -> Result<u32> {
	let mut word = 0_u32;
	unsafe {
		std::arch::asm!("stmxcsr [{p}]", p = in(reg) &mut word, options(nostack, preserves_flags));
	}
	ensure!(
		word & ((3 << 13) | (1 << 15) | (1 << 6)) == 0,
		"RN and gradual required"
	);
	Ok(word)
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn environment() -> Result<u32> {
	anyhow::bail!("fixed native bias profile requires Linux x86_64");
}

#[cfg(target_os = "linux")]
fn thread_cpu() -> Result<f64> {
	let mut value = libc::timespec {
		tv_sec: 0,
		tv_nsec: 0,
	};
	let status = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut value) };
	ensure!(
		status == 0 && value.tv_sec >= 0 && value.tv_nsec >= 0,
		"thread CPU unavailable"
	);
	Ok(value.tv_sec as f64 + value.tv_nsec as f64 * 1e-9)
}

#[cfg(not(target_os = "linux"))]
fn thread_cpu() -> Result<f64> {
	anyhow::bail!("thread CPU observation requires Linux");
}

/// The retained owner charges its immutable claim before calling this function.
/// Failure records an attempted phase and unknown internal prefix, never zero work.
pub(super) fn compile(source: Source, admitted_deadline: Instant) -> Computation {
	let started = Instant::now();
	let deadline = admitted_deadline.min(started + Duration::from_secs(60));
	let cpu_started = thread_cpu();
	let mut work = bias::Work::new(deadline);
	let mut byte_work = handoff::Work::new(deadline);
	let mut report = json!({
		"schema":"hepta.renewal.gen0-native-bias.execution.v1","method":METHOD,
		"stage":"admitted","graph_calls_attempted":0,"exact_envelopes_attempted":0,
		"graph_work":null,"exact_envelope_work":null,"bias_work":null,"byte_work":null,
		"source_authenticated_by_retained_owner":true,
		"original_five_pin_authentication":source.receipt()["original"]["manufactured_fixture"] != true,
		"native_generated_h_scores_and_graph_only":true,
		"caller_h_scores_upper_or_proof_accepted":false,
		"one_gen_world_only":true,"global_q147_optimum":false,
		"original_numpy_numeric_parity_verified":false,"independent_quality_verified":false,
		"live_model_mutation":false,"production_adoption":false,"automatic_retry":false
	});
	let computed = (|| -> Result<(handoff::UnownedVerifiedCandidate, Vec<u8>)> {
		ensure!(Instant::now() < deadline, "original native attempt expired");
		let cpu_before = *cpu_started
			.as_ref()
			.map_err(|_| anyhow::anyhow!("CPU observation failed"))?;
		let csr_before = environment()?;
		report["mxcsr_before_hex"] = json!(format!("{csr_before:08x}"));
		report["stage"] = json!("graph");
		report["graph_calls_attempted"] = json!(1);
		let params = graph::GraphParams {
			profile: graph::GRAPH_PROFILE.into(),
			checkpoint_json: source.checkpoint_json().into(),
			expected_checkpoint_sha256: digest(source.checkpoint_json().as_bytes()),
			public_json: source.public_json().into(),
			expected_public_sha256: digest(source.public_json().as_bytes()),
		};
		let graph = graph::generate_until(&params, deadline)?;
		report["graph_work"] = serde_json::to_value(graph.work())?;
		report["graph_identity"] = serde_json::to_value(graph.identity())?;
		report["stage"] = json!("exact_envelope");
		report["exact_envelopes_attempted"] = json!(1);
		let envelope = exact::evaluate_until(&graph, deadline)?;
		report["exact_envelope_work"] = serde_json::to_value(envelope.work())?;
		report["exact_envelope_identity"] = serde_json::to_value(envelope.identity())?;
		report["stage"] = json!("derive_sweep_verify");
		let program = bias::derive(
			&[(&graph, &envelope)],
			source.checkpoint_json().as_bytes(),
			bias::Action::Read,
			&[1.0],
			&mut work,
		)?;
		let plan = bias::sweep(&program, &mut work)?;
		let verified = bias::verify(&program, &plan, &mut work)?;
		let portable = wire::encode_verified(&verified)?;
		report["portable_plan_sha256"] = json!(portable.sha256());
		let evidence: Value = serde_json::from_slice(portable.as_bytes())?;
		let certificate = &evidence["certificate"];
		let summary = json!({
			"status":certificate["status"],"coordinate":certificate["coordinate"],
			"original_bias_f64_le_hex":certificate["original_bias_f64_le_hex"],
			"selected_bias_f64_le_hex":certificate["selected_bias_f64_le_hex"],
			"original_objective":certificate["original_objective"],
			"optimal_objective":certificate["optimal_objective"],
			"original_values":certificate["original_values"],
			"selected_values":certificate["selected_values"],
			"original_q_norm2":certificate["original_q_norm2"],
			"four_displacement2":certificate["four_displacement2"],
			"candidate_head_words_changed":certificate["candidate_head_words_changed"],
			"complete_coordinate_domain_covered":certificate["complete_coordinate_domain_covered"],
			"all_world_non_degradation":certificate["all_world_non_degradation"],
			"policy_cells":certificate["policy_cells"],"event_groups":certificate["event_groups"],
			"value_scope":"exact dyadic values of this one native represented graph",
			"global_q147_optimum":false,"independent_quality_verified":false
		});
		ensure!(
			serde_json::to_vec(&summary)?.len() <= 16 * 1024,
			"bounded agent-readable plan summary"
		);
		report["verified_coordinate_plan"] = summary;
		report["stage"] = json!("exact_byte_handoff");
		// The byte phase's ten-second sublimit begins here; the original deadline remains.
		byte_work = handoff::Work::new(deadline);
		let candidate =
			handoff::prepare_verified(source.original_gzip(), &verified, &mut byte_work)?;
		let restored = candidate.verify_candidate(candidate.candidate_gzip(), &mut byte_work)?;
		ensure!(
			restored == source.original_gzip(),
			"typed candidate inverse differs"
		);
		report["byte_handoff"] = candidate.receipt().clone();
		let csr_after = environment()?;
		ensure!(
			csr_before & !63 == csr_after & !63,
			"floating control changed"
		);
		report["mxcsr_after_hex"] = json!(format!("{csr_after:08x}"));
		report["native_thread_rn_gradual_verified"] = json!(true);
		ensure!(
			thread_cpu()? - cpu_before <= 60.0 && Instant::now() < deadline,
			"complete native plan budget exceeded"
		);
		report["stage"] = json!("complete");
		Ok((candidate, portable.as_bytes().to_vec()))
	})();
	report["bias_work"] = serde_json::to_value(&work).unwrap_or(Value::Null);
	report["byte_work"] = serde_json::to_value(&byte_work).unwrap_or(Value::Null);
	report["wall_seconds"] = json!(started.elapsed().as_secs_f64());
	report["thread_cpu_seconds"] = match (cpu_started, thread_cpu()) {
		(Ok(before), Ok(after)) if after >= before => json!(after - before),
		_ => Value::Null,
	};
	match computed {
		Ok((bytes, portable)) => {
			report["complete"] = json!(true);
			report["failed_phase_internal_work_unknown"] = json!(false);
			let candidate = OwnedVerifiedBiasCandidate {
				source,
				bytes,
				portable,
				report: report.clone(),
			};
			Computation {
				candidate: Some(candidate),
				report,
			}
		}
		Err(error) => {
			report["complete"] = json!(false);
			report["error_sha256"] = json!(digest(error.to_string().as_bytes()));
			report["failed_phase_internal_work_unknown"] = json!(true);
			Computation {
				candidate: None,
				report,
			}
		}
	}
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[path = "weight_renewal_bias_compile_tests.rs"]
mod tests;
