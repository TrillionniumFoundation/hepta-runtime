// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual original-model graph capture; no caller-supplied graph authority.

use super::*;
use crate::mcp::{
	rea_evidence::parse_unique_json, weight_global_program_capture::AuthenticatedModel,
};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
pub(in crate::mcp) struct CaptureCounters {
	attempted: AtomicUsize,
	completed: AtomicUsize,
}
impl CaptureCounters {
	pub(super) fn before_call(&self) {
		self.attempted.fetch_add(1, Ordering::Relaxed);
	}
	pub(super) fn completed_call(&self) {
		self.completed.fetch_add(1, Ordering::Relaxed);
	}
	pub(in crate::mcp) fn counts(&self) -> (usize, usize) {
		(
			self.attempted.load(Ordering::Relaxed),
			self.completed.load(Ordering::Relaxed),
		)
	}
}

/// A private result of the original encoder plus the independently fixed law.
/// Its constructor requires the descriptor-minted complete-model capability.
pub(in crate::mcp) struct BaselineCapture {
	graph: global_q32::Graph,
	pub(super) baseline_encode_calls: usize,
	pub(super) reference_report: Value,
}

impl BaselineCapture {
	pub(super) fn into_graph(self) -> global_q32::Graph {
		self.graph
	}
}

pub(super) struct CaptureInput<'a> {
	pub public_json: &'a str,
	pub expected_public_sha256: &'a str,
	pub compiled_implementation_sha256: &'a str,
	pub historical_graph_sha256: &'a str,
	pub expected_state_count: usize,
}

pub(super) fn capture(
	source: &AuthenticatedModel,
	reference: &ReferenceLaw,
	input: CaptureInput<'_>,
	counters: &CaptureCounters,
	deadline: Instant,
) -> Result<BaselineCapture> {
	let CaptureInput {
		public_json,
		expected_public_sha256,
		compiled_implementation_sha256,
		historical_graph_sha256,
		expected_state_count,
	} = input;
	ensure!(
		Instant::now() < deadline,
		"global shared capture/proof deadline"
	);
	ensure!(
		counters.counts() == (0, 0),
		"native capture counters cannot be reused"
	);
	ensure!(
		public_json.len() <= 16 * 1024 && sha(public_json.as_bytes()) == expected_public_sha256,
		"global native schedule identity differs"
	);
	let public_value = parse_unique_json(public_json.as_bytes())?;
	let public: Public = serde_json::from_value(public_value).context("global native schedule")?;
	let checkpoint = parse_unique_json(source.checkpoint_json().as_bytes())?;
	let original = admit(checkpoint.clone(), checkpoint)?;
	let control = BaselineCaptureControl {
		expected_states: expected_state_count,
		counters,
	};
	let (nodes, report) = nodes_impl(
		&original,
		public.clone(),
		deadline,
		1024,
		true,
		Some(reference),
		AuditRetention::Omit,
		Some(control),
	)?;
	let expected_environment = reference_graph_sha256(&nodes)?;
	let count = nodes.len();
	ensure!(
		counters.counts() == (count, count),
		"native baseline encode counters differ"
	);
	let mut rows = Vec::with_capacity(count);
	for node in nodes {
		ensure!(
			Instant::now() < deadline,
			"global native graph conversion deadline"
		);
		ensure!(
			node.before_action == node.after_action
				&& same_words(&node.before_scores, &node.after_scores),
			"baseline-only capture performed an unexpected candidate transformation"
		);
		let mut branches = Vec::new();
		for (index, edges) in node.edges.iter().enumerate() {
			for edge in edges {
				branches.push(global_q32::NativeBranch {
					action: index + 1,
					next: edge.next,
					probability: [edge.mass.lo, edge.mass.hi],
					fee: edge.fee,
				});
			}
		}
		rows.push(global_q32::NativeRow {
			key: b49::full_key(&node.state)?,
			tick: u8::try_from(node.state.tick)?,
			legal: legal(&public, &node.state),
			baseline_scores: node.before_scores,
			baseline_action: node.before_action,
			endpoint: [node.endpoint_band.lo, node.endpoint_band.hi],
			branches,
		});
	}
	let binding = global_q32::NativeBinding {
		checkpoint_sha256: source.checkpoint_sha256().to_owned(),
		container_sha256: source.container_sha256().to_owned(),
		public_sha256: expected_public_sha256.to_owned(),
		reference_sha256: super::super::policy_reference::PACKET_SHA256.to_owned(),
		implementation_sha256: compiled_implementation_sha256.to_owned(),
		historical_graph_sha256: historical_graph_sha256.to_owned(),
	};
	// The mathematical core does not mint FD authority. The outer owner must
	// reverify the retained AuthenticatedModel after this worker returns, and alone
	// may issue the separate descriptor-authenticated admission receipt.
	let graph = global_q32::Graph::from_native(rows, binding, deadline)?;
	ensure!(
		graph.environment_sha256() == expected_environment,
		"native graph projection changed environment words"
	);
	Ok(BaselineCapture {
		graph,
		baseline_encode_calls: count,
		reference_report: report.context("global reference law report absent")?,
	})
}
