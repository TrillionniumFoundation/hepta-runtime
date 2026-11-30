// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Finite shared-alpha partitions of typed necessary candidate windows.
//! This module grants no source, model, DP, mutation or adoption authority.
use super::{AlphaDomain, CandidateWindow, ONE_KEY};
use crate::{algorithm_sha, hex, Work};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
pub const EVENT_PROFILE: &str = "hepta.renewal.common-alpha-events.v1";

#[derive(Clone, Copy, Debug)]
pub struct EventLimits {
	max_rows: usize,
	max_changes: usize,
	max_cells: usize,
	max_evidence_bytes: usize,
}
impl EventLimits {
	pub fn new(rows: usize, changes: usize, cells: usize, evidence_bytes: usize) -> Result<Self> {
		ensure!((1..=65536).contains(&rows), "bounded nonempty event rows");
		ensure!(changes <= 786432, "bounded event changes");
		ensure!(
			(1..=786433).contains(&cells),
			"bounded nonempty event cells"
		);
		ensure!(
			(1..=8 * 1024 * 1024).contains(&evidence_bytes),
			"bounded evidence bytes"
		);
		Ok(Self {
			max_rows: rows,
			max_changes: changes,
			max_cells: cells,
			max_evidence_bytes: evidence_bytes,
		})
	}
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct EventChange {
	pub state_index: u32,
	pub action: u8,
	pub allowed: bool,
}
#[derive(Debug, Serialize)]
pub struct EventCell {
	alpha_f64_le_hex: [String; 2],
	changes: Vec<EventChange>,
	#[serde(skip)]
	keys: [u64; 2],
}
impl EventCell {
	pub fn words(&self) -> [f64; 2] {
		self.keys.map(f64::from_bits)
	}
	pub fn changes(&self) -> &[EventChange] {
		&self.changes
	}
}
#[derive(Debug, Serialize)]
pub struct EventPlan {
	profile: &'static str,
	parent_domain: AlphaDomain,
	input_windows_sha256: String,
	algorithm_source_sha256: String,
	hash_scope: &'static str,
	initial_masks: Vec<u8>,
	cells: Vec<EventCell>,
	nonempty_state_masks_in_every_cell: bool,
	nonempty_is_only_necessary: bool,
	model_and_graph_sources_authenticated: bool,
	numerical_premises_authenticated: bool,
	same_model_endpoints_across_states_authenticated: bool,
	actual_common_head_feasibility_proven: bool,
	source_or_pruning_authority: bool,
	#[serde(skip)]
	evidence_cap: usize,
}
impl EventPlan {
	pub fn initial_masks(&self) -> &[u8] {
		&self.initial_masks
	}
	pub fn cells(&self) -> &[EventCell] {
		&self.cells
	}
	pub fn canonical_evidence(&self, work: &mut Work) -> Result<Vec<u8>> {
		work.add("event_evidence_encodings_attempted")?;
		let raw = serde_json::to_vec(self)?;
		ensure!(raw.len() <= self.evidence_cap, "event evidence byte cap");
		work.check()?;
		Ok(raw)
	}
}
fn insert_change(
	events: &mut BTreeMap<u64, Vec<EventChange>>,
	key: u64,
	change: EventChange,
	count: &mut usize,
	limits: EventLimits,
	work: &mut Work,
) -> Result<()> {
	work.add("event_changes_attempted")?;
	*count = count
		.checked_add(1)
		.context("event change count overflow")?;
	ensure!(*count <= limits.max_changes, "event change cap");
	events.entry(key).or_default().push(change);
	ensure!(events.len() < limits.max_cells, "event cell cap");
	Ok(())
}

/// Some is required for every legal action, including an empty necessary window.
/// Illegal actions must be None. Opaque candidate objects are not deserializable.
/// Domain, state identity, algorithm identity, action and legal mask must agree
/// within each row. A construction hash is not a checkpoint authentication.
pub fn build_event_plan(
	domain: &AlphaDomain,
	rows: &[[Option<CandidateWindow>; 6]],
	limits: EventLimits,
	work: &mut Work,
) -> Result<EventPlan> {
	work.add("event_plans_attempted")?;
	ensure!(
		!rows.is_empty() && rows.len() <= limits.max_rows,
		"event row cap"
	);
	let [left, right] = domain.keys;
	ensure!(
		left <= right && right <= ONE_KEY,
		"canonical represented alpha domain"
	);
	let stop = right.checked_add(1).context("event sentinel overflow")?;
	let mut digest = Sha256::new();
	digest.update(EVENT_PROFILE.as_bytes());
	digest.update(left.to_le_bytes());
	digest.update(right.to_le_bytes());
	digest.update((rows.len() as u64).to_le_bytes());
	let mut initial = Vec::with_capacity(rows.len());
	let mut events = BTreeMap::new();
	let mut change_count = 0;
	for (state, row) in rows.iter().enumerate() {
		work.add("event_rows_attempted")?;
		let anchor = row
			.iter()
			.flatten()
			.next()
			.context("one typed legal candidate")?;
		let mut mask = 0_u8;
		ensure!(
			anchor.original_domain.keys == domain.keys,
			"original common domain"
		);
		digest.update((state as u64).to_le_bytes());
		digest.update(anchor.state_input_f64_le_sha256.as_bytes());
		digest.update(anchor.algorithm_source_sha256.as_bytes());
		digest.update(anchor.legal.map(u8::from));
		for (action, item) in row.iter().enumerate() {
			ensure!(
				item.is_some() == anchor.legal[action],
				"complete original legal candidate set"
			);
			digest.update([action as u8]);
			let Some(candidate) = item else {
				digest.update([0]);
				continue;
			};
			ensure!(
				candidate.action as usize == action
					&& candidate.legal == anchor.legal
					&& candidate.state_input_f64_le_sha256 == anchor.state_input_f64_le_sha256
					&& candidate.algorithm_source_sha256 == anchor.algorithm_source_sha256
					&& candidate.original_domain.keys == domain.keys,
				"same state, algorithm, domain and action binding"
			);
			let Some(window) = candidate.window.as_ref() else {
				digest.update([1]);
				continue;
			};
			let [lo, hi] = window.keys;
			ensure!(
				left <= lo && lo <= hi && hi <= right,
				"window contained in original domain"
			);
			digest.update([2]);
			digest.update(lo.to_le_bytes());
			digest.update(hi.to_le_bytes());
			if lo == left {
				mask |= 1 << action;
			} else {
				insert_change(
					&mut events,
					lo,
					EventChange {
						state_index: state as u32,
						action: action as u8,
						allowed: true,
					},
					&mut change_count,
					limits,
					work,
				)?;
			}
			if hi < right {
				insert_change(
					&mut events,
					hi + 1,
					EventChange {
						state_index: state as u32,
						action: action as u8,
						allowed: false,
					},
					&mut change_count,
					limits,
					work,
				)?;
			}
		}
		ensure!(mask != 0, "no empty state mask in first cell");
		initial.push(mask);
	}
	let mut boundaries = Vec::with_capacity(events.len() + 2);
	boundaries.push(left);
	boundaries.extend(events.keys().copied());
	boundaries.push(stop);
	let mut masks = initial.clone();
	let mut cells = Vec::with_capacity(boundaries.len() - 1);
	for pair in boundaries.windows(2) {
		work.add("event_cells_attempted")?;
		let lo = pair[0];
		let hi = pair[1] - 1;
		ensure!(lo <= hi && hi <= right, "complete nonempty event cell");
		let changes = events.remove(&lo).unwrap_or_default();
		let mut touched = Vec::with_capacity(changes.len());
		// Same-key events are simultaneous, including removal and addition.
		for change in &changes {
			let row = change.state_index as usize;
			let bit = 1_u8 << change.action;
			ensure!(
				(masks[row] & bit != 0) != change.allowed,
				"actual membership transition"
			);
			if change.allowed {
				masks[row] |= bit;
			} else {
				masks[row] &= !bit;
			}
			touched.push(row);
		}
		touched.sort_unstable();
		touched.dedup();
		ensure!(
			touched.iter().all(|row| masks[*row] != 0),
			"no empty state mask in any cell"
		);
		cells.push(EventCell {
			alpha_f64_le_hex: [
				crate::word_hex(f64::from_bits(lo)),
				crate::word_hex(f64::from_bits(hi)),
			],
			changes,
			keys: [lo, hi],
		});
	}
	ensure!(
		events.is_empty() && cells.len() <= limits.max_cells,
		"complete event coverage"
	);
	let mut algorithm = Sha256::new();
	algorithm.update(algorithm_sha().as_bytes());
	algorithm.update(include_bytes!("joint_events.rs"));
	let plan = EventPlan {
		profile: EVENT_PROFILE, parent_domain: domain.clone(),
		input_windows_sha256: hex(&digest.finalize()), algorithm_source_sha256: hex(&algorithm.finalize()),
		hash_scope: "parent four-body algorithm hash plus this event source; not toolchain or source authority",
		initial_masks: initial, cells, nonempty_state_masks_in_every_cell: true, nonempty_is_only_necessary: true,
		model_and_graph_sources_authenticated: false, numerical_premises_authenticated: false,
		same_model_endpoints_across_states_authenticated: false, actual_common_head_feasibility_proven: false,
		source_or_pruning_authority: false, evidence_cap: limits.max_evidence_bytes,
	};
	plan.canonical_evidence(work)?;
	work.check()?;
	let completed = work
		.count("event_plans_completed")
		.checked_add(1)
		.context("completed event plan count overflow")?;
	work.counts.insert("event_plans_completed", completed);
	Ok(plan)
}
#[cfg(test)]
#[path = "joint_event_tests.rs"]
mod tests;
