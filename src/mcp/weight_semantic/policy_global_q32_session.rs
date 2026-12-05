// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Private pending decisions preserve the recursively certified successor policy.

use super::{VerifiedProgram, CAP};
use anyhow::{ensure, Context, Result};
use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(in super::super) struct Decision {
	pub state: usize,
	pub state_sha256: String,
	pub cost_q32: u64,
	pub action: usize,
	pub table_sha256: String,
	pub source_binding_sha256: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(in super::super) struct Observation {
	pub previous_state: usize,
	pub state: usize,
	pub fee_q32: u64,
	pub cost_q32: u64,
	pub occurrence: usize,
	pub steps: u8,
}
pub(in super::super) struct Session<'a> {
	program: &'a VerifiedProgram,
	state: usize,
	cost: u64,
	steps: u8,
	pending: Option<Decision>,
}

impl<'a> Session<'a> {
	pub(super) fn admit(program: &'a VerifiedProgram, state: usize, cost: u64) -> Result<Self> {
		ensure!(state < program.graph.rows.len(), "unknown session state");
		Ok(Self {
			program,
			state,
			cost: cost.min(CAP),
			steps: 0,
			pending: None,
		})
	}
	pub fn decide(&mut self) -> Result<Decision> {
		if let Some(pending) = &self.pending {
			return Ok(pending.clone());
		}
		let cells = &self.program.table.states[self.state];
		let index = cells.partition_point(|cell| cell.last < self.cost);
		let cell = cells.get(index).context("verified table lost coverage")?;
		ensure!(
			cell.first <= self.cost && self.cost <= cell.last,
			"verified table inconsistent"
		);
		let decision = Decision {
			state: self.state,
			state_sha256: self.program.graph.rows[self.state].id.clone(),
			cost_q32: self.cost,
			action: cell.action,
			table_sha256: self.program.receipt.table_sha256.clone(),
			source_binding_sha256: self.program.graph.binding_sha.clone(),
		};
		self.pending = Some(decision.clone());
		Ok(decision)
	}
	pub fn observe(&mut self, occurrence: usize) -> Result<Observation> {
		let pending = self
			.pending
			.as_ref()
			.context("observation has no pending decision")?;
		ensure!(
			(1..=3).contains(&pending.action),
			"terminal decision cannot consume observation"
		);
		let row = &self.program.graph.rows[self.state];
		let edge = row
			.edges
			.get(occurrence)
			.context("unknown observation occurrence")?;
		ensure!(
			edge.occurrence == occurrence && edge.action == pending.action,
			"occurrence belongs to another action"
		);
		ensure!(
			self.steps < 6 && self.program.graph.rows[edge.next].tick > row.tick,
			"session strict-depth bound"
		);
		let cost = self.cost.saturating_add(edge.fee_q32).min(CAP);
		let report = Observation {
			previous_state: self.state,
			state: edge.next,
			fee_q32: edge.fee_q32,
			cost_q32: cost,
			occurrence,
			steps: self.steps + 1,
		};
		// All checks precede all mutations. No caller action, fee or child is used.
		self.state = edge.next;
		self.cost = cost;
		self.steps += 1;
		self.pending = None;
		Ok(report)
	}
	#[cfg(test)]
	pub fn snapshot(&self) -> (usize, u64, u8, Option<Decision>) {
		(self.state, self.cost, self.steps, self.pending.clone())
	}
}
