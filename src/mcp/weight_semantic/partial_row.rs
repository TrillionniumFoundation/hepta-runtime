// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Research-only partial evaluation over external captured features.
//!
//! These calculations are not a policy guard or an authenticated State encoder.
//! The complete original4324 guard must recompute a proposed model independently.

use super::{b49, bounded, dot, matrix_ok, sigmoid, Checkpoint, Network};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use serde_json::Value;

pub const PROFILE: &str = "hepta.original4324.analytic-single-row.partial-research.v1";
pub const KAPPA: f64 = 2.;
pub const BELIEF_SCALE: f64 = 2.;
pub const BETA_LIMIT: f64 = 0.125;

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Counters {
	pub hidden_dot_requested: u64,
	pub hidden_dot_returned: u64,
	pub hidden_affine_additions: u64,
	pub tanh_requested: u64,
	pub tanh_returned: u64,
	pub head_dot_requested: u64,
	pub head_dot_returned: u64,
	pub head_bias_additions: u64,
	pub parameter_bias_additions: u64,
	pub sigmoid_requested: u64,
	pub sigmoid_returned: u64,
}

pub struct Model {
	network: Network,
}

/// Private fields prevent constructing a different analytic coefficient family.
pub struct Family {
	row: usize,
	q_bias: [f64; 3],
}

impl Family {
	pub fn row(&self) -> usize {
		self.row
	}

	pub fn q_bias(&self) -> [f64; 3] {
		self.q_bias
	}
}

pub struct HiddenRow {
	pub dot: f64,
	pub affine: f64,
	pub hidden: f64,
}

pub struct Readouts {
	pub before_heads: [f64; 4],
	pub before_scores: [f64; 6],
	pub candidate_dots: [f64; 4],
	pub candidate_heads: [f64; 4],
	pub candidate_scores: [f64; 6],
}

pub fn admit(checkpoint: Value) -> Result<Model> {
	let model: Checkpoint =
		serde_json::from_value(checkpoint).context("partial original checkpoint")?;
	let n = &model.network;
	ensure!(
		matrix_ok(&n.w1, 48, 85)
			&& matrix_ok(&n.w2, 4, 48)
			&& n.b1.len() == 48
			&& n.b2.len() == 4
			&& n.b1.iter().chain(&n.b2).all(|x| bounded(*x, -1e6, 1e6)),
		"partial helper requires the original finite85/48/4 layout"
	);
	b49::numerical_admission(&model)?;
	let normal = std::hint::black_box(f64::MIN_POSITIVE);
	let half = std::hint::black_box(0.5_f64);
	ensure!(
		(normal * half).to_bits() == 1_u64 << 51,
		"partial helper requires gradual subnormal products"
	);
	Ok(Model {
		network: model.network,
	})
}

impl Model {
	pub fn family(&self, row: usize, beta: f64, counters: &mut Counters) -> Result<Family> {
		ensure!(row < 48, "selected row outside the fixed48");
		ensure!(
			bounded(beta, -BETA_LIMIT, BETA_LIMIT),
			"beta outside the frozen box"
		);
		let mut q_bias = [0.; 3];
		for (index, value) in q_bias.iter_mut().enumerate() {
			counters.parameter_bias_additions += 1;
			*value = self.network.b2[index] + beta;
			ensure!(
				bounded(*value, -1e6, 1e6),
				"serialized Q bias exceeds native admission"
			);
		}
		Ok(Family { row, q_bias })
	}

	pub fn readouts(
		&self,
		family: &Family,
		before_hidden: &[f64; 48],
		new_hidden: f64,
		counters: &mut Counters,
	) -> Result<Readouts> {
		ensure!(
			before_hidden.iter().all(|x| bounded(*x, -1., 1.)) && bounded(new_hidden, -1., 1.),
			"captured hidden words must be finite within[-1,1]"
		);
		let mut after_hidden = *before_hidden;
		after_hidden[family.row] = new_hidden;
		let mut before_heads = [0.; 4];
		let mut candidate_dots = [0.; 4];
		let mut candidate_heads = [0.; 4];
		let mut belief = [0.; 48];
		belief[family.row] = BELIEF_SCALE;
		for (index, ((before, candidate_dot), candidate_head)) in before_heads
			.iter_mut()
			.zip(candidate_dots.iter_mut())
			.zip(candidate_heads.iter_mut())
			.enumerate()
		{
			*before = readout(
				&self.network.w2[index],
				before_hidden,
				self.network.b2[index],
				counters,
			)?
			.1;
			let (weights, bias): (&[f64], f64) = if index < 3 {
				(&self.network.w2[index], family.q_bias[index])
			} else {
				(&belief, 0.)
			};
			let (value, head) = readout(weights, &after_hidden, bias, counters)?;
			*candidate_dot = value;
			*candidate_head = head;
		}
		Ok(Readouts {
			before_heads,
			before_scores: scores(&before_heads, counters)?,
			candidate_dots,
			candidate_heads,
			candidate_scores: scores(&candidate_heads, counters)?,
		})
	}

	pub fn realize_bias(
		&self,
		family: &Family,
		candidate_q_dots: &[f64; 3],
		candidate_belief_logit: f64,
		counters: &mut Counters,
	) -> Result<([f64; 4], [f64; 6])> {
		ensure!(
			candidate_q_dots.iter().all(|x| x.is_finite()) && candidate_belief_logit.is_finite(),
			"partial bias inputs must be finite"
		);
		let mut heads = [0.; 4];
		for (index, dot_value) in candidate_q_dots.iter().enumerate() {
			counters.head_bias_additions += 1;
			heads[index] = dot_value + family.q_bias[index];
			ensure!(heads[index].is_finite(), "nonfinite realized Q head");
		}
		heads[3] = candidate_belief_logit;
		Ok((heads, scores(&heads, counters)?))
	}
}

/// Zero products are represented explicitly and use the same original dot body.
/// Finite omitted feature values only change zero-product signs; a +0 starting
/// sum under nearest-even makes those signs immaterial before the single term.
pub fn common_hidden(bank7: f64, counters: &mut Counters) -> Result<HiddenRow> {
	ensure!(
		bank7.is_finite() && bank7 >= 0.,
		"raw bank7 must be finite and nonnegative"
	);
	let mut row = [0.; 85];
	let mut input = [0.; 85];
	row[83] = KAPPA;
	input[83] = bank7;
	counters.hidden_dot_requested += 1;
	let dot_value = dot(&row, &input);
	counters.hidden_dot_returned += 1;
	ensure!(dot_value.is_finite(), "nonfinite inserted-row product");
	counters.hidden_affine_additions += 1;
	let affine = dot_value + -1.;
	ensure!(affine.is_finite(), "nonfinite inserted-row affine");
	counters.tanh_requested += 1;
	let hidden = affine.tanh();
	counters.tanh_returned += 1;
	ensure!(
		bounded(hidden, -1., 1.),
		"nonfinite or out-of-range inserted tanh"
	);
	Ok(HiddenRow {
		dot: dot_value,
		affine,
		hidden,
	})
}

fn readout(
	weights: &[f64],
	hidden: &[f64; 48],
	bias: f64,
	counters: &mut Counters,
) -> Result<(f64, f64)> {
	ensure!(weights.len() == 48, "fixed48-term readout");
	counters.head_dot_requested += 1;
	let value = dot(weights, hidden);
	counters.head_dot_returned += 1;
	ensure!(value.is_finite(), "nonfinite partial dot");
	counters.head_bias_additions += 1;
	let head = value + bias;
	ensure!(head.is_finite(), "nonfinite partial readout");
	Ok((value, head))
}

fn scores(heads: &[f64; 4], counters: &mut Counters) -> Result<[f64; 6]> {
	ensure!(
		heads.iter().all(|x| x.is_finite()),
		"nonfinite partial head input"
	);
	counters.sigmoid_requested += 1;
	let belief = sigmoid(heads[3]);
	counters.sigmoid_returned += 1;
	let scores = [
		0.,
		heads[0],
		heads[1],
		heads[2],
		1. - 2. * belief,
		2. * belief - 1.,
	];
	ensure!(
		scores.iter().all(|x| x.is_finite()),
		"nonfinite partial scores"
	);
	Ok(scores)
}

pub fn action(scores: &[f64; 6], legal: &[bool; 6]) -> Result<usize> {
	ensure!(
		legal[0] && legal[4] && legal[5],
		"fixed STOP/terminal legality required"
	);
	ensure!(
		scores.iter().all(|x| x.is_finite()),
		"finite scores required"
	);
	Ok(b49::chosen(scores, legal))
}

#[cfg(test)]
#[path = "partial_row_tests.rs"]
mod tests;
