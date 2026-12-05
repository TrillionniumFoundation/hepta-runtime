// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Native original-model capture, exact program proof and bounded dry sessions.

use super::*;
use crate::mcp::{
	weight_global_program::{self as owner, Params},
	weight_global_program_capture::AuthenticatedModel,
};

pub(in crate::mcp) fn verify(
	model: AuthenticatedModel,
	params: &Params,
	certificate: &[u8],
	network: &[u8],
	table: &[u8],
	counters: &global_capture::CaptureCounters,
	deadline: Instant,
) -> Result<Value> {
	ensure!(Instant::now() < deadline, "global shared proof deadline");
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
			historical_graph_sha256: &params.program.historical_graph_sha256,
			expected_state_count: params.expected_state_count,
		},
		counters,
		deadline,
	)?;
	let count = capture.baseline_encode_calls;
	let reference_report = capture.reference_report.clone();
	let graph = capture.into_graph();
	let program = global_q32::verify(
		graph,
		&params.program.expected_source_binding_sha256,
		certificate,
		network,
		table,
		deadline,
	)?;
	let mut dry_sessions = Vec::with_capacity(params.dry_sessions.len());
	for input in &params.dry_sessions {
		ensure!(
			Instant::now() < deadline,
			"global dry-session shared deadline"
		);
		let mut session = program.session(input.state_index, input.cost_q32)?;
		let mut decisions = vec![serde_json::to_value(session.decide()?)?];
		let mut observations = Vec::with_capacity(input.occurrences.len());
		for &occurrence in &input.occurrences {
			ensure!(
				Instant::now() < deadline,
				"global dry-session shared deadline"
			);
			observations.push(serde_json::to_value(session.observe(occurrence)?)?);
			decisions.push(serde_json::to_value(session.decide()?)?);
		}
		let final_decision = session.decide()?;
		dry_sessions.push(
			json!({"initial_state":input.state_index,"initial_cost_q32":input.cost_q32,
			"decisions":decisions,"observations":observations,
			"control_terminal_reached":matches!(final_decision.action,0|4|5),
			"external_actions_performed":false,"realized_episode_reward_observed":false}),
		);
	}
	ensure!(
		Instant::now() < deadline,
		"global shared proof completion deadline"
	);
	Ok(
		json!({"schema":"hepta.global-q32.native-proof-and-dry-session.v1","accepted":true,
		"mathematical_proof":program.receipt(),"baseline_encode_calls":count,
		"baseline_encode_attempts":counters.counts().0,"baseline_encode_completions":counters.counts().1,
		"candidate_encode_calls":0,"law":reference_report,"dry_sessions":dry_sessions,
		"full_state_graph_recomputed_in_native_rust":true,"caller_graph_or_scores_accepted":false,
		"source_fd_final_reverification_still_required":true,
		"global_gain_requires_complete_legal_episode":true,"baseline_fallback":false,
		"market_observation_authenticated":false,"incumbent_adoption":false,"production_eligible":false}),
	)
}
