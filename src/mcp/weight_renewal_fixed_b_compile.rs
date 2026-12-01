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
//! Current owner source to one internally certified fixed-B147 research candidate.
use super::rea_model::session::weight::renewal_source::Source;
use anyhow::{ensure, Result};
use hepta_renewal_fixed_b_source_bridge_research as bridge;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

pub(super) use bridge::NumericProfile;
pub(super) const METHOD: &str = bridge::METHOD;

pub(super) fn method(profile: NumericProfile) -> &'static str {
	bridge::method(profile)
}
pub(super) fn profile_for_method(value: &Value) -> Result<NumericProfile> {
	bridge::profile_for_method(
		value
			.as_str()
			.ok_or_else(|| anyhow::anyhow!("fixed-B method"))?,
	)
}

/// Retained source commitments remain valid for inverse recovery after code updates.
/// This validates the version and commitment shape; it does not regenerate numerical proof.
pub(super) fn validate_retained_numeric(value: &Value, profile: NumericProfile) -> Result<()> {
	if profile == NumericProfile::FusedTanhExp235V2 {
		ensure!(
			value["graph_profile"] == profile.graph_profile()
				&& value["math_source_sha256"]
					.as_str()
					.is_some_and(crate::mcp::weight_config::valid_sha256)
				&& value["math_source_not_executable_attestation"] == true
				&& value["full_head_consumes_trace_six_words"] == true
				&& value["tanh_selected_variant"] == "fused"
				&& value["unfused_tanh_diagnostic_retained"] == true
				&& value["tanh_fused_and_unfused_rounds_each"] == 16
				&& value["encoder_or_raw4_parity_verified"] == false
				&& value["five_parent_numpy_gate_verified"] == false,
			"retained exp235 terminal profile commitment"
		);
	} else {
		ensure!(
			value.is_null(),
			"legacy attempt has no exp235 numeric binding"
		);
	}
	Ok(())
}
pub(super) fn numeric_binding(profile: NumericProfile) -> Value {
	match profile {
		NumericProfile::LegacyV1 => Value::Null,
		NumericProfile::FusedTanhExp235V2 => json!({
			"graph_profile":profile.graph_profile(),
			"math_source_sha256":bridge::numeric_math_source_sha256(),
			"math_source_not_executable_attestation":true,
			"full_head_consumes_trace_six_words":true,
			"tanh_selected_variant":"fused",
			"unfused_tanh_diagnostic_retained":true,
			"tanh_fused_and_unfused_rounds_each":16,
			"encoder_or_raw4_parity_verified":false,
			"five_parent_numpy_gate_verified":false
		}),
	}
}
pub(super) const VALUE_UNITS: &str = "original Renewal law terminal reward minus stored action charges; exact represented-graph expectation";

fn digest(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

pub(super) fn implementation() -> String {
	let mut value = Sha256::new();
	value.update(b"hepta.fixed-b-registered-profile-source-not-elf.v1\0");
	for bytes in [
		include_bytes!("weight_renewal_fixed_b_compile.rs").as_slice(),
		include_bytes!("weight_artifact_renewal_fixed_b.rs").as_slice(),
		include_bytes!("weight_artifact_renewal_fixed_b_model.rs").as_slice(),
		include_bytes!("rea_model_session_renewal_fixed_b.rs").as_slice(),
		include_bytes!("rea_model_session_renewal_source.rs").as_slice(),
		include_bytes!("../../Cargo.toml").as_slice(),
		include_bytes!("../../Cargo.lock").as_slice(),
	] {
		value.update((bytes.len() as u64).to_le_bytes());
		value.update(bytes);
	}
	value
		.finalize()
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

/// Ownership and executable changes cannot create a fresh budget for the same source/method.
pub(super) fn semantic(source: &Source) -> Result<Value> {
	let receipt = source.receipt();
	Ok(json!({
		"schema":"hepta.renewal.gen0-fixed-b.semantic-attempt.v1","method":METHOD,
		"original_protocol_sha256":receipt["original"]["protocol_sha256"],
		"original_gzip_sha256":digest(source.original_gzip()),
		"original_checkpoint_json_sha256":digest(source.checkpoint_json().as_bytes()),
		"original_graph_gzip_sha256":receipt["original"]["graph_gzip_sha256"],
		"public_json_sha256":digest(source.public_json().as_bytes()),
		"gen_list_index":0,"cohort_worlds":1,"relative_q147_radius":"1/2",
		"target":"canonical fixed-learned-B envelope initial policy value",
		"value_units":VALUE_UNITS,"fixed_b49_preserved":true,
		"arithmetic_profile":bridge::proposal::cell::envelope::complete_graph::GRAPH_PROFILE,
		"native_numpy_parity_verified":false,"automatic_retry":false
	}))
}

/// The new method has a separate semantic attempt. Rebuilding its executable or
/// source files does not reset that method's once-only budget; complete source
/// commitments are retained in the claim, execution and generated certificate.
pub(super) fn semantic_with_profile(source: &Source, profile: NumericProfile) -> Result<Value> {
	let mut value = semantic(source)?;
	if profile == NumericProfile::FusedTanhExp235V2 {
		value["method"] = json!(method(profile));
		value["arithmetic_profile"] = json!(profile.graph_profile());
		value["numeric_contract"] = json!("fused-tanh-exp235-trace19-six-score-consumer-v2");
	}
	Ok(value)
}

/// Not a single-bias VerifiedPlan, caller proposal, generic edit grant or adoption permission.
pub(in crate::mcp) struct OwnedCertifiedFixedBCandidate {
	source: Source,
	bytes: bridge::PreparedCertifiedCandidate,
	evidence: Vec<u8>,
	report: Value,
}

impl OwnedCertifiedFixedBCandidate {
	pub(in crate::mcp) fn source(&self) -> &Source {
		&self.source
	}
	pub(in crate::mcp) fn bytes(&self) -> &bridge::PreparedCertifiedCandidate {
		&self.bytes
	}
	pub(in crate::mcp) fn evidence_bytes(&self) -> &[u8] {
		&self.evidence
	}
	pub(in crate::mcp) fn report(&self) -> &Value {
		&self.report
	}
}

pub(super) struct Computation {
	pub candidate: Option<OwnedCertifiedFixedBCandidate>,
	pub report: Value,
}

#[cfg(target_os = "linux")]
fn thread_cpu() -> Result<f64> {
	let mut value = libc::timespec {
		tv_sec: 0,
		tv_nsec: 0,
	};
	let status = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut value) };
	ensure!(
		status == 0 && value.tv_sec >= 0 && (0..1_000_000_000).contains(&value.tv_nsec),
		"thread CPU unavailable"
	);
	Ok(value.tv_sec as f64 + value.tv_nsec as f64 * 1e-9)
}

#[cfg(not(target_os = "linux"))]
fn thread_cpu() -> Result<f64> {
	anyhow::bail!("thread CPU observation requires Linux")
}

/// The retained journal charges before calling this. Failed/unknown work is never a retry.
pub(super) fn compile(source: Source, admitted_deadline: Instant) -> Computation {
	compile_with_profile(source, admitted_deadline, NumericProfile::LegacyV1)
}

pub(super) fn compile_with_profile(
	source: Source,
	admitted_deadline: Instant,
	profile: NumericProfile,
) -> Computation {
	let started = Instant::now();
	let deadline = admitted_deadline.min(started + Duration::from_secs(60));
	let cpu_started = thread_cpu();
	let mut work = bridge::Work::with_profile(deadline, profile);
	let mut report = json!({
		"schema":"hepta.renewal.gen0-native-fixed-b.execution.v1","method":method(profile),
		"stage":"source_reauthentication","source_authenticated_by_retained_owner":true,
		"original_source_receipt_sha256":Value::Null,
		"native_generated_h_scores_graph_cell_only":true,
		"caller_h_scores_upper_matrix_candidate_or_proof_accepted":false,
		"one_gen_world_only":true,"value_units":VALUE_UNITS,
		"native_verified_plan_consumed":false,"independent_quality_verified":false,
		"original_numpy_numeric_parity_verified":false,"global_q147_minimum_edit_proved":false,
		"global_ndu_optimum_proved":false,"live_model_mutation":false,
		"production_adoption":false,"automatic_retry":false
	});
	if profile == NumericProfile::FusedTanhExp235V2 {
		report["numeric_profile"] = numeric_binding(profile);
	}
	let computed = (|| -> Result<(bridge::PreparedCertifiedCandidate, Vec<u8>)> {
		ensure!(Instant::now() < deadline, "charged fixed-B attempt expired");
		let cpu_before = *cpu_started
			.as_ref()
			.map_err(|_| anyhow::anyhow!("CPU observation failed"))?;
		let (protocol, parent, graph) = source.original_inputs();
		let authenticated = bridge::authenticate(protocol, parent, graph)?;
		ensure!(
			*authenticated.receipt() == source.receipt(),
			"same retained source receipt"
		);
		report["original_source_receipt_sha256"] = json!(authenticated.receipt_sha256());
		report["stage"] = json!("graph_envelope_cell_proposal_stored_attainment");
		let candidate = bridge::compile(&authenticated, &mut work)?;
		ensure!(
			candidate.parent() == source.original_gzip() && candidate.profile() == profile,
			"same complete original gzip"
		);
		validate_retained_numeric(&candidate.evidence()["numeric_profile"], profile)?;
		if profile == NumericProfile::FusedTanhExp235V2 {
			ensure!(
				candidate.evidence()["numeric_profile"] == report["numeric_profile"],
				"same complete terminal math source binding"
			);
		}
		let evidence = serde_json::to_vec(candidate.evidence())?;
		ensure!(
			evidence.len() <= bridge::MAX_RECEIPT_BYTES
				&& digest(&evidence) == candidate.evidence_sha256(),
			"exact bounded generated certificate bytes"
		);
		report["certificate_sha256"] = json!(candidate.evidence_sha256());
		report["attainment"] = candidate.evidence()["attainment"].clone();
		report["generated"] = candidate.evidence()["generated"].clone();
		report["byte_relation"] = candidate.byte_relation().clone();
		ensure!(
			thread_cpu()? - cpu_before <= 60.0 && Instant::now() < deadline,
			"complete fixed-B CPU/wall budget"
		);
		report["stage"] = json!("complete");
		Ok((candidate, evidence))
	})();
	report["work"] = work.report();
	report["wall_seconds"] = json!(started.elapsed().as_secs_f64());
	report["thread_cpu_seconds"] = match (cpu_started, thread_cpu()) {
		(Ok(before), Ok(after)) if after >= before => json!(after - before),
		_ => Value::Null,
	};
	let computed = computed.and_then(|value| {
		ensure!(
			serde_json::to_vec(&report)?.len() <= 480 * 1024,
			"execution journal bound"
		);
		Ok(value)
	});
	match computed {
		Ok((bytes, evidence)) => {
			report["complete"] = json!(true);
			report["failed_phase_internal_work_unknown"] = json!(false);
			let candidate = OwnedCertifiedFixedBCandidate {
				source,
				bytes,
				evidence,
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
			// If the diagnostic itself hits the journal cap, retain its exact commitment
			// and known outer counts. Elision cannot create a successful candidate.
			if let Ok(raw) = serde_json::to_vec(&report) {
				if raw.len() > 480 * 1024 {
					let prior = report;
					report = json!({"schema":"hepta.renewal.gen0-native-fixed-b.execution.v1",
						"method":method(profile),"complete":false,"stage":"execution_record_cap",
						"oversized_prefix_sha256":digest(&raw),"oversized_prefix_bytes":raw.len(),
						"work_counts":prior["work"]["counts"],"wall_seconds":prior["wall_seconds"],
						"thread_cpu_seconds":prior["thread_cpu_seconds"],"error_sha256":prior["error_sha256"],
						"failed_phase_internal_work_unknown":true,"automatic_retry":false});
				}
			}
			Computation {
				candidate: None,
				report,
			}
		}
	}
}

/// Full immutable execution stays in the journal; only a bounded projection crosses MCP.
pub(super) fn summary(report: &Value) -> Result<Value> {
	let mut out = json!({"execution_record_sha256":digest(&serde_json::to_vec(report)?),
		"complete":report["complete"],"stage":report["stage"],"method":report["method"],
		"numeric_profile":report["numeric_profile"],
		"wall_seconds":report["wall_seconds"],"thread_cpu_seconds":report["thread_cpu_seconds"],
		"error_sha256":report["error_sha256"],"failed_phase_internal_work_unknown":report["failed_phase_internal_work_unknown"],
		"certificate_sha256":report["certificate_sha256"],"attainment":report["attainment"],
		"generated":report["generated"],"work_counts":report["work"]["counts"],
		"graph_work":report["work"]["phases"]["graph"],
		"full_execution_record_returned":false,"scope":"same native one-world initial value; no independent quality or adoption"});
	if report["stage"] == "execution_record_cap" {
		out["oversized_prefix_sha256"] = report["oversized_prefix_sha256"].clone();
		out["oversized_prefix_bytes"] = report["oversized_prefix_bytes"].clone();
		out["work_counts"] = report["work_counts"].clone();
	}
	ensure!(
		serde_json::to_vec(&out)?.len() <= 24 * 1024,
		"native summary cap"
	);
	Ok(out)
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[path = "weight_renewal_fixed_b_compile_tests.rs"]
mod tests;
