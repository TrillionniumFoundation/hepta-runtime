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
//! Internally generated graph -> exact cell -> one proposal -> stored proof -> gzip.
use super::{PreparedCertifiedCandidate, Source, weight_renewal_q147 as bytes};
use crate::{NumericProfile, Work, method, proposal, sha, source_sha};
use anyhow::{Result, ensure};
use cell::envelope::{
	complete_graph::{GraphParams, generate_until},
	exact_envelope::evaluate_until,
};
use proposal::cell;
use serde_json::{Value, json};

fn numeric_environment(profile: NumericProfile) -> Result<u32> {
	#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
	{
		let mut value = 0_u32;
		// Read the calling worker's actual control register; never change its environment.
		unsafe {
			std::arch::asm!("stmxcsr [{0}]", in(reg) &mut value, options(nostack, preserves_flags));
		}
		ensure!(
			value & 0xe040 == 0,
			"native RN/gradual/no-DAZ profile required"
		);
		profile.admit()?;
		Ok(value)
	}
	#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
	anyhow::bail!("fixed source bridge requires the Linux x86-64 numeric profile")
}

pub(super) fn run(source: &Source, work: &mut Work) -> Result<PreparedCertifiedCandidate> {
	work.charge("source_binding_checks_attempted")?;
	ensure!(
		sha(&serde_json::to_vec(&source.receipt)?) == source.receipt_sha256,
		"immutable authenticated source receipt"
	);
	let before = numeric_environment(work.profile)?;
	let params = GraphParams {
		profile: work.profile.graph_profile().into(),
		checkpoint_json: source.inner.checkpoint_json().to_string(),
		public_json: source.inner.public_json().to_string(),
		expected_checkpoint_sha256: sha(source.inner.checkpoint_json().as_bytes()),
		expected_public_sha256: sha(source.inner.public_json().as_bytes()),
	};
	work.charge("complete_graph_calls_attempted")?;
	let graph = generate_until(&params, work.deadline)?;
	work.phases
		.insert("graph", serde_json::to_value(graph.work())?);
	work.charge("complete_graph_calls_returned")?;
	work.charge("exact_envelope_calls_attempted")?;
	let envelope = evaluate_until(&graph, work.deadline)?;
	work.phases
		.insert("envelope", serde_json::to_value(envelope.work())?);
	work.charge("exact_envelope_calls_returned")?;
	let mut exact = cell::Work::new(work.deadline);
	exact.lower_caps(cell::Caps {
		rows: proposal::MAX_PROPOSAL_ROWS,
		..cell::Caps::default()
	})?;
	work.charge("cell_derivations_attempted")?;
	let derived = cell::derive(
		&[(&graph, &envelope)],
		params.checkpoint_json.as_bytes(),
		&mut exact,
	);
	work.phases.insert("cell", serde_json::to_value(&exact)?);
	let derived = derived?;
	work.charge("cell_derivations_returned")?;
	let mut optimizer = proposal::ProposalWork::new(work.deadline);
	work.charge("proposal_calls_attempted")?;
	let generated = proposal::generate(&derived, &mut optimizer);
	work.phases.insert("proposal", optimizer.as_json());
	let generated = generated?;
	work.charge("proposal_calls_returned")?;
	let mut proof_work = cell::Work::new(work.deadline);
	work.charge("attainment_checks_attempted")?;
	let proof =
		cell::certify_initial_attainment(&derived, generated.stored_evidence(), &mut proof_work);
	work.phases
		.insert("attainment", serde_json::to_value(&proof_work)?);
	let proof = proof?;
	work.charge("attainment_checks_returned")?;
	let generated_id = serde_json::to_value(generated.identity())?;
	let proof_id = serde_json::to_value(proof.identity())?;
	let head = generated.head196_f64_le();
	ensure!(
		head.len() == 196 * 8
			&& generated_id["checkpoint_json_sha256"] == params.expected_checkpoint_sha256
			&& generated_id["candidate_head196_f64_le_sha256"] == sha(head)
			&& generated_id["final_exact_and_observed_stored_gates_passed"] == true
			&& proof_id["candidate_head196_f64_le_sha256"] == sha(head)
			&& proof_id["attains_bound_fixed_b_initial_upper"] == true,
		"same source and final stored candidate attainment binding"
	);
	work.charge("canonical_byte_materializations_attempted")?;
	let original = bytes::authenticate_original(source.inner.original_gzip())?;
	let inner = bytes::prepare_research(original, &head[..bytes::Q_BYTES])?;
	ensure!(
		inner.parent() == source.inner.original_gzip()
			&& inner.binding()["candidate_head196_f64_le_sha256"] == sha(head)
			&& inner.binding()["parent_head196_f64_le_sha256"]
				== generated_id["parent_head196_f64_le_sha256"],
		"canonical complete gzip preserves exact196 final words and original"
	);
	let after = numeric_environment(work.profile)?;
	let mut evidence: Value = json!({
		"schema":"hepta.renewal.source-certified-fixed-b-candidate.v1","method":method(work.profile),
		"source":source.receipt,"source_receipt_sha256":source.receipt_sha256,
		"bridge_algorithm_source_sha256":source_sha(),
		"graph":graph.identity(),"envelope":envelope.identity(),
		"cell":derived.identity(),"generated":generated_id,
		"generated_evidence_sha256":generated.evidence_sha256(),
		"stored":generated.stored_evidence().identity(),
		"attainment":proof_id,"attainment_evidence_sha256":proof.evidence_sha256(),
		"byte_relation":inner.binding(),"mxcsr_before_hex":format!("{before:08x}"),
		"mxcsr_after_hex":format!("{after:08x}"),
		"conditional_initial_attainment_certificate_consumed":true,
		"native_verified_plan_consumed":false,"current_rn_gradual_environment_checked":true,
		"original_numpy_parity_authenticated":false,"external_source_owner_authenticated":false,
		"complete_executable_closure_authenticated":false,"quality_verified":false,
		"global_q147_minimum_edit_proved":false,"global_ndu_optimum_proved":false,
		"model_write_authority_granted":false,"promotion":false
	});
	if work.profile == NumericProfile::FusedTanhExp235V2 {
		evidence["numeric_profile"] = json!({
			"graph_profile":work.profile.graph_profile(),
			"math_source_sha256":crate::numeric_math_source_sha256(),
			"math_source_not_executable_attestation":true,
			"full_head_consumes_trace_six_words":true,
			"tanh_selected_variant":"fused",
			"unfused_tanh_diagnostic_retained":true,
			"tanh_fused_and_unfused_rounds_each":16,
			"encoder_or_raw4_parity_verified":false,
			"five_parent_numpy_gate_verified":false
		});
	}
	let raw = serde_json::to_vec(&evidence)?;
	ensure!(raw.len() <= work.receipt_cap, "final bridge receipt cap");
	let result = PreparedCertifiedCandidate {
		profile: work.profile,
		inner,
		head196_f64_le: head.to_vec(),
		evidence,
		evidence_sha256: sha(&raw),
	};
	work.charge("independent_gzip_readback_attempted")?;
	result.verify_materialization(result.candidate(), result.evidence())?;
	ensure!(
		result.reserved_original()? == result.parent(),
		"reserved original inverse"
	);
	work.charge("independent_gzip_readback_returned")?;
	work.charge("final_budget_checks_attempted")?;
	work.completed = true;
	Ok(result)
}
