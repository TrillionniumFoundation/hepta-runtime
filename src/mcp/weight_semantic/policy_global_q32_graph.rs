// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Private native graph capture types and explicit environment/baseline identities.

use super::{curve, digest_hex, sha, valid_sha, Budget, Rat, MAX_STATES};
use anyhow::{ensure, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::time::Instant;

/// Parent policy code supplies the authenticated complete FD and source pins.
/// The historical graph digest is provenance, never the graph authority.
#[derive(Serialize)]
pub(in super::super) struct NativeBinding {
	pub checkpoint_sha256: String,
	pub container_sha256: String,
	pub public_sha256: String,
	pub reference_sha256: String,
	pub implementation_sha256: String,
	pub historical_graph_sha256: String,
}

pub(in super::super) struct NativeBranch {
	pub action: usize,
	pub next: usize,
	pub probability: [f64; 2],
	pub fee: f64,
}
pub(in super::super) struct NativeRow {
	pub key: Vec<u8>,
	pub tick: u8,
	pub legal: [bool; 6],
	pub baseline_scores: [f64; 6],
	pub baseline_action: usize,
	pub endpoint: [f64; 2],
	pub branches: Vec<NativeBranch>,
}

pub(super) struct Edge {
	pub action: usize,
	pub next: usize,
	pub fee: Rat,
	pub fee_q32: u64,
	pub occurrence: usize,
	pub probability: (Rat, Rat),
}
pub(super) struct Row {
	pub id: String,
	pub tick: u8,
	pub legal: [bool; 6],
	pub baseline: usize,
	pub endpoint: (Rat, Rat),
	pub edges: Vec<Edge>,
	pub corners: [Vec<Vec<Rat>>; 3],
}
pub(in super::super) struct Graph {
	pub(super) rows: Vec<Row>,
	pub(super) environment_sha: String,
	pub(super) baseline_sha: String,
	pub(super) binding_sha: String,
	pub(super) provenance_sha: String,
	pub(super) arithmetic_work: u64,
}

fn probability(raw: [f64; 2]) -> Result<(Rat, Rat)> {
	let lo = Rat::from_f64(raw[0])?;
	let hi = Rat::from_f64(raw[1])?;
	ensure!(lo <= hi, "inverted native probability envelope");
	// The admitted native reference kernel supplies probability enclosures.
	// Intersection expresses that premise; it is not arbitrary input repair.
	let lo = lo.max(Rat::integer(0));
	let hi = hi.min(Rat::integer(1));
	ensure!(lo <= hi, "native probability envelope excludes [0,1]");
	Ok((lo, hi))
}

impl Graph {
	pub fn environment_sha256(&self) -> &str {
		&self.environment_sha
	}
	pub fn source_binding_sha256(&self) -> &str {
		&self.binding_sha
	}
	pub fn arithmetic_work(&self) -> u64 {
		self.arithmetic_work
	}
	pub fn from_native(
		rows: Vec<NativeRow>,
		binding: NativeBinding,
		deadline: Instant,
	) -> Result<Self> {
		ensure!(
			(1..=MAX_STATES).contains(&rows.len()),
			"global native state cap"
		);
		for pin in [
			&binding.checkpoint_sha256,
			&binding.container_sha256,
			&binding.public_sha256,
			&binding.reference_sha256,
			&binding.implementation_sha256,
			&binding.historical_graph_sha256,
		] {
			ensure!(valid_sha(pin), "native binding SHA format");
		}
		let binding_sha = sha(&serde_json::to_vec(&binding)?);
		let mut budget = Budget::new(deadline);
		let mut environment = Sha256::new();
		environment.update(b"hepta.fit53.reference-law-full-state-graph.v1\0");
		let mut baseline = Sha256::new();
		baseline.update(b"hepta.global-gain.native-baseline-score-action.v1\0");
		baseline.update(binding.public_sha256.as_bytes());
		let mut keys = BTreeSet::new();
		let mut admitted = Vec::with_capacity(rows.len());
		for (index, row) in rows.iter().enumerate() {
			budget.charge(1)?;
			ensure!(
				row.tick <= 6 && !row.key.is_empty() && row.key.len() <= 16 * 1024,
				"native state/tick bound"
			);
			ensure!(keys.insert(row.key.clone()), "duplicate native State key");
			ensure!(
				row.baseline_action < 6 && row.legal[row.baseline_action],
				"illegal native baseline"
			);
			ensure!(
				row.baseline_scores.iter().all(|v| v.is_finite()),
				"nonfinite native score"
			);
			let mut winner: Option<usize> = None;
			for action in 0..6 {
				if row.legal[action]
					&& winner
						.is_none_or(|old| row.baseline_scores[action] > row.baseline_scores[old])
				{
					winner = Some(action);
				}
			}
			ensure!(
				winner == Some(row.baseline_action),
				"native score/action lexical binding"
			);
			for hash in [&mut environment, &mut baseline] {
				hash.update((index as u64).to_le_bytes());
				hash.update((row.key.len() as u64).to_le_bytes());
				hash.update(&row.key);
			}
			for flag in row.legal {
				baseline.update([u8::from(flag)]);
			}
			for score in row.baseline_scores {
				baseline.update(score.to_le_bytes());
			}
			baseline.update((row.baseline_action as u64).to_le_bytes());
			environment.update(row.endpoint[0].to_le_bytes());
			environment.update(row.endpoint[1].to_le_bytes());
			ensure!(row.branches.len() <= 9, "native branch cap");
			let mut edges = Vec::with_capacity(row.branches.len());
			let mut corners: [Vec<Vec<Rat>>; 3] = std::array::from_fn(|_| Vec::new());
			let mut previous_action = 0;
			for e in &row.branches {
				ensure!(
					(1..=3).contains(&e.action)
						&& row.legal[e.action]
						&& e.action >= previous_action
						&& e.next < rows.len(),
					"native branch identity"
				);
				ensure!(
					rows[e.next].tick > row.tick,
					"native graph is not strict tick DAG"
				);
				previous_action = e.action;
				let mass = probability(e.probability)?;
				ensure!(mass.1 > Rat::integer(0), "zero-support native branch");
				let fee_q32 = Rat::round_q32_fee(e.fee)?;
				edges.push(Edge {
					action: e.action,
					next: e.next,
					fee: Rat::q32(fee_q32)?,
					fee_q32,
					occurrence: edges.len(),
					probability: mass,
				});
			}
			for action in 1..=3 {
				let selected: Vec<_> = row.branches.iter().filter(|e| e.action == action).collect();
				ensure!(
					selected.len() <= 3 && selected.is_empty() != row.legal[action],
					"native legal branch inventory"
				);
				environment.update((action as u64).to_le_bytes());
				environment.update((selected.len() as u64).to_le_bytes());
				for e in &selected {
					environment.update((e.next as u64).to_le_bytes());
					for p in e.probability {
						environment.update(p.to_le_bytes());
					}
					environment.update(e.fee.to_le_bytes());
				}
				if !selected.is_empty() {
					let masses: Vec<_> = edges
						.iter()
						.filter(|e| e.action == action)
						.map(|e| e.probability.clone())
						.collect();
					corners[action - 1] = curve::vertices(&masses, &mut budget)?;
				}
			}
			admitted.push(Row {
				id: sha(&row.key),
				tick: row.tick,
				legal: row.legal,
				baseline: row.baseline_action,
				endpoint: probability(row.endpoint)?,
				edges,
				corners,
			});
		}
		let mut reached = BTreeSet::from([0]);
		let mut pending = vec![0];
		let mut cursor = 0;
		while cursor < pending.len() {
			budget.charge(1)?;
			for e in &admitted[pending[cursor]].edges {
				if reached.insert(e.next) {
					pending.push(e.next);
				}
			}
			cursor += 1;
		}
		ensure!(
			reached.len() == admitted.len(),
			"native graph omits or adds unreachable state"
		);
		Ok(Self {
			rows: admitted,
			environment_sha: digest_hex(&environment.finalize()),
			baseline_sha: digest_hex(&baseline.finalize()),
			binding_sha,
			provenance_sha: binding.historical_graph_sha256,
			arithmetic_work: budget.work,
		})
	}
}
