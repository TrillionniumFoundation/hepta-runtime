// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact verification of a supplied cost-dependent global-gain program.
//! Only the parent native-policy module can mint graph inputs. No caller graph
//! or alleged hidden representation is a production admission interface.

use anyhow::{ensure, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::time::Instant;

#[path = "policy_global_q32_rational.rs"]
mod rational;
use rational::Rat;
#[path = "policy_global_q32_curve.rs"]
mod curve;
#[path = "policy_global_q32_graph.rs"]
mod graph;
pub(super) use graph::{Graph, NativeBinding, NativeBranch, NativeRow};
#[path = "policy_global_q32_certificate.rs"]
mod certificate;
#[path = "policy_global_q32_construct.rs"]
mod construct;
#[path = "policy_global_q32_json.rs"]
mod json;
#[path = "policy_global_q32_network.rs"]
mod network;
#[path = "policy_global_q32_session.rs"]
mod session;
#[path = "policy_global_q32_table.rs"]
mod table;
pub(super) use construct::{construct, ConstructionStats};
pub(super) use session::Session;

pub const PROFILE: &str = "hepta.joint-renewal.fixed-reference.global-gain-q32.v1";
const SCALE: u64 = 1_u64 << 32;
const CAP: u64 = 2 * SCALE;
const MAX_STATES: usize = 1024;
const MAX_DOCUMENT: usize = 8 * 1024 * 1024;

pub(super) struct Budget {
	deadline: Instant,
	work: u64,
	segments: usize,
}
impl Budget {
	fn new(deadline: Instant) -> Self {
		Self {
			deadline,
			work: 0,
			segments: 0,
		}
	}
	fn charge(&mut self, n: u64) -> Result<()> {
		self.work = self
			.work
			.checked_add(n)
			.ok_or_else(|| anyhow::anyhow!("work overflow"))?;
		ensure!(
			self.work <= 8_000_000 && Instant::now() < self.deadline,
			"global proof budget exhausted"
		);
		Ok(())
	}
	fn segments(&mut self, n: usize) -> Result<()> {
		self.segments = self
			.segments
			.checked_add(n)
			.ok_or_else(|| anyhow::anyhow!("segment overflow"))?;
		ensure!(self.segments <= 65_536, "global segment budget exhausted");
		self.charge(n as u64)
	}
}

pub(super) fn digest_hex(raw: &[u8]) -> String {
	const DIGITS: &[u8; 16] = b"0123456789abcdef";
	let mut out = String::with_capacity(raw.len() * 2);
	for &byte in raw {
		out.push(char::from(DIGITS[usize::from(byte >> 4)]));
		out.push(char::from(DIGITS[usize::from(byte & 15)]));
	}
	out
}
fn sha(raw: &[u8]) -> String {
	digest_hex(&Sha256::digest(raw))
}
fn valid_sha(s: &str) -> bool {
	s.len() == 64
		&& s.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Default, Serialize)]
pub(super) struct VerificationStats {
	pub calls_started: u64,
	pub calls_completed: u64,
	pub arithmetic_work: u64,
	pub materialized_segments: usize,
}

#[derive(Serialize)]
pub(super) struct VerificationReceipt {
	pub profile: &'static str,
	pub graph_sha256: String,
	pub baseline_sha256: String,
	pub source_binding_sha256: String,
	pub certificate_sha256: String,
	pub network_sha256: String,
	pub table_sha256: String,
	pub states: usize,
	pub graph_arithmetic_work: u64,
	pub proof_arithmetic_work: u64,
	pub certificate_segments: usize,
	pub verified_grid_ranges: u64,
	pub verified_integer_pairs: String,
	pub root_baseline_lower: String,
	pub root_baseline_upper: String,
	pub root_gain_lower: String,
	pub worst_optimality_gap_upper: String,
	pub global_certificate_recomputed_in_rust: bool,
	pub native_checkpoint_authority: bool,
	pub market_observation_authenticated: bool,
	pub production_eligible: bool,
	pub incumbent_adoption: bool,
}

/// Internal capability: its fields and constructor are not deserializable.
pub(super) struct VerifiedProgram {
	graph: Graph,
	table: table::VerifiedTable,
	receipt: VerificationReceipt,
}
impl VerifiedProgram {
	pub fn receipt(&self) -> &VerificationReceipt {
		&self.receipt
	}
	pub fn session(&self, state: usize, initial_cost: u64) -> Result<Session<'_>> {
		Session::admit(self, state, initial_cost)
	}
}

/// All bytes are read from one bounded immutable owner capture by the caller.
/// A qualification fixture may call this from its isolated parent module;
/// that fixture must not claim native checkpoint authentication.
pub(super) fn verify(
	graph: Graph,
	expected_binding: &str,
	certificate: &[u8],
	network: &[u8],
	table: &[u8],
	deadline: Instant,
) -> Result<VerifiedProgram> {
	let mut stats = VerificationStats::default();
	verify_with_stats(
		graph,
		expected_binding,
		certificate,
		network,
		table,
		deadline,
		&mut stats,
	)
}

pub(super) fn verify_with_stats(
	graph: Graph,
	expected_binding: &str,
	certificate: &[u8],
	network: &[u8],
	table: &[u8],
	deadline: Instant,
	stats: &mut VerificationStats,
) -> Result<VerifiedProgram> {
	ensure!(
		stats.calls_started == 0,
		"verification receipt is single use"
	);
	stats.calls_started += 1;
	let mut budget = Budget::new(deadline);
	let result = (|| -> Result<VerifiedProgram> {
		budget.charge(1)?;
		ensure!(
			valid_sha(expected_binding) && expected_binding == graph.binding_sha,
			"program manifest source binding differs"
		);
		for raw in [certificate, network, table] {
			ensure!(
				!raw.is_empty() && raw.len() <= MAX_DOCUMENT,
				"global proof document budget"
			);
		}
		let certified = certificate::verify(&graph, certificate, &mut budget)?;
		network::verify(&graph, &certified, network, &mut budget)?;
		let admitted_table = table::verify(&graph, &certified, table, &sha(network), &mut budget)?;
		let root = &certified.states[0];
		let zero = Rat::integer(0);
		let receipt = VerificationReceipt {
			profile: PROFILE,
			graph_sha256: graph.environment_sha.clone(),
			baseline_sha256: graph.baseline_sha.clone(),
			source_binding_sha256: graph.binding_sha.clone(),
			certificate_sha256: sha(certificate),
			network_sha256: sha(network),
			table_sha256: sha(table),
			states: graph.rows.len(),
			graph_arithmetic_work: graph.arithmetic_work,
			proof_arithmetic_work: budget.work,
			certificate_segments: budget.segments,
			verified_grid_ranges: admitted_table.checked_ranges,
			verified_integer_pairs: (graph.rows.len() as u128 * (CAP as u128 + 1)).to_string(),
			root_baseline_lower: root.baseline_lower.value(&zero)?.text(),
			root_baseline_upper: root.baseline_upper.value(&zero)?.text(),
			root_gain_lower: root.gain.value(&zero)?.text(),
			worst_optimality_gap_upper: certified.maximum_gap.text(),
			global_certificate_recomputed_in_rust: true,
			native_checkpoint_authority: false,
			market_observation_authenticated: false,
			production_eligible: false,
			incumbent_adoption: false,
		};
		budget.charge(1)?;
		Ok(VerifiedProgram {
			graph,
			table: admitted_table,
			receipt,
		})
	})();
	stats.arithmetic_work = budget.work;
	stats.materialized_segments = budget.segments;
	if result.is_ok() {
		stats.calls_completed += 1;
	}
	result
}

#[cfg(test)]
#[path = "policy_global_q32_tests.rs"]
mod tests;

#[cfg(test)]
mod verification_stats_tests {
	use super::*;
	use std::time::Duration;

	fn graph() -> Graph {
		Graph::from_native(
			vec![NativeRow {
				key: b"anonymous".to_vec(),
				tick: 0,
				legal: [true, false, false, false, true, true],
				baseline_scores: [1., 0., 0., 0., 0., 0.],
				baseline_action: 0,
				endpoint: [0.5, 0.5],
				branches: vec![],
			}],
			NativeBinding {
				checkpoint_sha256: "1".repeat(64),
				container_sha256: "2".repeat(64),
				public_sha256: "3".repeat(64),
				reference_sha256: "4".repeat(64),
				implementation_sha256: "5".repeat(64),
				historical_graph_sha256: "6".repeat(64),
			},
			Instant::now() + Duration::from_secs(5),
		)
		.unwrap()
	}

	#[test]
	fn verification_failure_retains_partial_work_without_refreshing_deadline() {
		let mut stats = VerificationStats::default();
		let captured = graph();
		let binding = captured.source_binding_sha256().to_owned();
		let expired = Instant::now() - Duration::from_secs(1);
		let error = verify_with_stats(captured, &binding, b"{}", b"{}", b"{}", expired, &mut stats)
			.err()
			.unwrap();
		assert!(error.to_string().contains("global proof budget exhausted"));
		assert_eq!(stats.calls_started, 1);
		assert_eq!(stats.calls_completed, 0);
		assert_eq!(stats.arithmetic_work, 1);
		assert_eq!(stats.materialized_segments, 0);
		let error = verify_with_stats(
			graph(),
			&binding,
			b"{}",
			b"{}",
			b"{}",
			Instant::now() + Duration::from_secs(5),
			&mut stats,
		)
		.err()
		.unwrap();
		assert!(error
			.to_string()
			.contains("verification receipt is single use"));
		assert_eq!(stats.calls_started, 1);
		assert_eq!(stats.arithmetic_work, 1);
	}
}
