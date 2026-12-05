// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One authenticated native capture, exact construction, and independent proof.
//! The opaque result is consumed by the immutable publication path.

use super::*;
use crate::mcp::weight_global_program::{self as owner, ConstructParams};
use crate::mcp::weight_global_program_capture::AuthenticatedModel;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

#[derive(Default)]
pub(in crate::mcp) struct ConstructionProgress {
	construction_started: AtomicBool,
	verification_started: AtomicBool,
	graph_work: OnceLock<u64>,
	construction: OnceLock<Value>,
	verification: OnceLock<Value>,
}
impl ConstructionProgress {
	pub(in crate::mcp) fn snapshot(&self) -> Value {
		json!({
			"graph_arithmetic_work":self.graph_work.get(),
			"construction_started":self.construction_started.load(Ordering::Relaxed),
			"construction_partial_stats":self.construction.get(),
			"construction_partial_stats_available":self.construction.get().is_some(),
			"verification_started":self.verification_started.load(Ordering::Relaxed),
			"verification_partial_stats":self.verification.get(),
			"verification_partial_stats_available":self.verification.get().is_some(),
			"work_limits_are_separate_phase_limits":true,
			"shared_absolute_deadline":true
		})
	}
}

/// No public fields, Clone, Deserialize, or caller-facing constructor. Only
/// successful internal capture + construction + verification can mint this.
pub(in crate::mcp) struct VerifiedConstructed {
	certificate: Vec<u8>,
	network: Vec<u8>,
	table: Vec<u8>,
	source: Value,
	program: Value,
	receipt: Value,
}
impl VerifiedConstructed {
	pub(in crate::mcp) fn check_source(
		&self,
		params: &ConstructParams,
		original: &[u8],
	) -> Result<()> {
		ensure!(
			sha(original) == params.source.expected_sha256
				&& self.source == source_manifest(params)
				&& params.profile == owner::CONSTRUCT_PROFILE
				&& params.expected_implementation_sha256 == owner::implementation_sha256(),
			"verified construction source or compiled owner binding differs"
		);
		Ok(())
	}
	pub(in crate::mcp) fn members(&self) -> [&[u8]; 3] {
		[&self.certificate, &self.network, &self.table]
	}
	pub(in crate::mcp) fn source_manifest(&self) -> &Value {
		&self.source
	}
	pub(in crate::mcp) fn program_manifest(&self) -> &Value {
		&self.program
	}
	/// Publication consumes this capability after it copies the bound members.
	pub(in crate::mcp) fn into_receipt(self) -> Value {
		self.receipt
	}
}

fn source_manifest(params: &ConstructParams) -> Value {
	json!({
		"compiled_implementation_sha256":owner::implementation_sha256(),
		"original_container_sha256":params.source.expected_sha256,
		"original_checkpoint_sha256":params.source.expected_checkpoint_sha256,
		"reference_sha256":params.environment_reference.expected_packet_sha256,
		"public_sha256":params.world.expected_public_sha256
	})
}

pub(in crate::mcp) fn construct_verified(
	model: AuthenticatedModel,
	params: &ConstructParams,
	counts: &global_capture::CaptureCounters,
	progress: &ConstructionProgress,
	deadline: Instant,
) -> Result<VerifiedConstructed> {
	ensure!(
		Instant::now() < deadline,
		"construction shared proof deadline"
	);
	ensure!(
		params.profile == owner::CONSTRUCT_PROFILE
			&& params.expected_implementation_sha256 == owner::implementation_sha256()
			&& model.container_sha256() == params.source.expected_sha256
			&& model.checkpoint_sha256() == params.source.expected_checkpoint_sha256,
		"native construction authenticated source/request identity differs"
	);
	ensure!(
		!progress.construction_started.load(Ordering::Relaxed)
			&& !progress.verification_started.load(Ordering::Relaxed)
			&& progress.graph_work.get().is_none(),
		"construction progress cannot be reused"
	);
	let reference = ReferenceLaw::admit(
		&params.environment_reference.packet_json,
		&params.environment_reference.expected_packet_sha256,
	)?;
	let capture = global_capture::capture(
		&model,
		&reference,
		global_capture::CaptureInput {
			public_json: &params.world.public_json,
			expected_public_sha256: &params.world.expected_public_sha256,
			compiled_implementation_sha256: &owner::implementation_sha256(),
			historical_graph_sha256: &params.construction.historical_graph_sha256,
			expected_state_count: params.expected_state_count,
		},
		counts,
		deadline,
	)?;
	let count = capture.baseline_encode_calls;
	let law = capture.reference_report.clone();
	let graph = capture.into_graph();
	progress
		.graph_work
		.set(graph.arithmetic_work())
		.map_err(|_| anyhow::anyhow!("graph progress repeated"))?;
	let binding = graph.source_binding_sha256().to_owned();
	let mut construction = global_q32::ConstructionStats::default();
	progress.construction_started.store(true, Ordering::Relaxed);
	let built = global_q32::construct(
		&graph,
		&params.construction.historical_proof_sha256,
		deadline,
		&mut construction,
	);
	// Store ordinary failure accounting before propagating the failure. A panic
	// leaves the explicit started/available distinction visible to the owner.
	progress
		.construction
		.set(serde_json::to_value(&construction)?)
		.map_err(|_| anyhow::anyhow!("construction progress repeated"))?;
	let built = built?;
	let member_total = built
		.certificate
		.len()
		.checked_add(built.network.len())
		.and_then(|n| n.checked_add(built.table.len()))
		.context("constructed member total overflow")?;
	ensure!(
		member_total <= 16 * 1024 * 1024,
		"constructed three-member total exceeds 16 MiB"
	);
	let mut verification = global_q32::VerificationStats::default();
	progress.verification_started.store(true, Ordering::Relaxed);
	let verified = global_q32::verify_with_stats(
		graph,
		&binding,
		&built.certificate,
		&built.network,
		&built.table,
		deadline,
		&mut verification,
	);
	progress
		.verification
		.set(serde_json::to_value(&verification)?)
		.map_err(|_| anyhow::anyhow!("verification progress repeated"))?;
	let verified = verified?;
	let mut dry_sessions = Vec::with_capacity(params.dry_sessions.len());
	for input in &params.dry_sessions {
		ensure!(
			Instant::now() < deadline,
			"constructed dry-session shared deadline"
		);
		let mut session = verified.session(input.state_index, input.cost_q32)?;
		let mut decisions = vec![serde_json::to_value(session.decide()?)?];
		let mut observations = Vec::with_capacity(input.occurrences.len());
		for &occurrence in &input.occurrences {
			ensure!(
				Instant::now() < deadline,
				"constructed dry-session shared deadline"
			);
			observations.push(serde_json::to_value(session.observe(occurrence)?)?);
			decisions.push(serde_json::to_value(session.decide()?)?);
		}
		let final_decision = session.decide()?;
		dry_sessions.push(json!({
			"initial_state":input.state_index,"initial_cost_q32":input.cost_q32,
			"decisions":decisions,"observations":observations,
			"control_terminal_reached":matches!(final_decision.action,0|4|5),
			"external_actions_performed":false,"realized_episode_reward_observed":false
		}));
	}
	ensure!(
		Instant::now() < deadline,
		"constructed proof completion deadline"
	);
	let partitions_sha256 = sha(&built.partitions);
	let program = json!({
		"source_binding_sha256":binding,
		"historical_graph_sha256":params.construction.historical_graph_sha256,
		"historical_proof_sha256":params.construction.historical_proof_sha256,
		"certificate_sha256":sha(&built.certificate),
		"network_sha256":sha(&built.network),
		"table_sha256":sha(&built.table),
		"partition_document_sha256":partitions_sha256,
		"partition_document_bytes":built.partitions.len(),
		"partition_document_stored_as_member":false,
		"native_construction":true,
		"caller_candidate_members_accepted":false
	});
	let mut receipt = json!({
		"schema":"hepta.global-q32.native-construction-and-proof.v1",
		"profile":owner::CONSTRUCT_PROFILE,"accepted":true,
		"mathematical_proof":verified.receipt(),
		"construction":construction,"verification":verification,
		"progress":progress.snapshot(),"program":program,
		"baseline_encode_calls":count,
		"baseline_encode_attempts":counts.counts().0,
		"baseline_encode_completions":counts.counts().1,
		"candidate_encode_calls":0,"law":law,"dry_sessions":dry_sessions
	});
	receipt["full_state_graph_recomputed_in_native_rust"] = json!(true);
	receipt["caller_graph_or_scores_accepted"] = json!(false);
	receipt["caller_candidate_members_accepted"] = json!(false);
	receipt["native_neural_weight_construction_performed"] = json!(true);
	receipt["source_fd_final_reverification_still_required"] = json!(true);
	receipt["source_descriptor_authenticated"] = json!(false);
	receipt["actual_published_members_exactly_equal_verified_members"] = json!(false);
	receipt["global_gain_requires_complete_legal_episode"] = json!(true);
	receipt["baseline_fallback"] = json!(false);
	receipt["market_observation_authenticated"] = json!(false);
	receipt["production_eligible"] = json!(false);
	receipt["incumbent_adoption"] = json!(false);
	Ok(VerifiedConstructed {
		certificate: built.certificate,
		network: built.network,
		table: built.table,
		source: source_manifest(params),
		program,
		receipt,
	})
}
