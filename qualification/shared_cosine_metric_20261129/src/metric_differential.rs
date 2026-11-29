// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One score context, one target CE gradient, and at most sixteen exact JVPs.

use super::{Context, Input, Matrix, Result, check, multiply, to_weight};
use std::time::{Duration, Instant};

pub struct Prepared<'a> {
	context: Context<'a>,
	deadline: Instant,
	gradients: usize,
	jvps: usize,
}

impl<'a> Prepared<'a> {
	pub fn new(input: &'a Input) -> Result<Self> {
		let deadline = Instant::now() + Duration::from_secs(30);
		input.validate()?;
		let metric = multiply(&input.weights, &input.weights.transpose(), deadline)?;
		let context = Context::new(input, &metric, deadline)?;
		Ok(Self {
			context,
			deadline,
			gradients: 0,
			jvps: 0,
		})
	}
	pub fn probabilities(&self) -> &Matrix {
		&self.context.probabilities
	}
	pub fn consumed(&self) -> (usize, usize) {
		(self.gradients, self.jvps)
	}
	/// The parent-distribution KL and delta penalty have zero gradient at the parent.
	pub fn target_ce_gradient(&mut self, boundary: usize) -> Result<Matrix> {
		check(self.deadline)?;
		let input = self.context.input;
		let count = input
			.labels
			.iter()
			.filter(|label| **label < boundary)
			.count();
		if self.gradients != 0 || count == 0 || count == input.labels.len() {
			return Err("one nonempty target/protected gradient partition is required".into());
		}
		self.gradients += 1;
		let mut cotangent = Matrix::zero(input.keys.rows, input.text.rows);
		for (i, label) in input.labels.iter().enumerate() {
			if *label < boundary {
				for j in 0..input.text.rows {
					let k = i * input.text.rows + j;
					cotangent.values[k] = (self.context.probabilities.values[k]
						- if j == *label { 1.0 } else { 0.0 })
						/ count as f64;
				}
			}
		}
		let gradient = self.context.vjp(&cotangent, self.deadline)?;
		to_weight(&gradient, &input.weights, self.deadline)
	}
	pub fn weight_jvp(&mut self, direction: &Matrix) -> Result<Matrix> {
		check(self.deadline)?;
		let weights = &self.context.input.weights;
		if self.jvps >= 16
			|| direction.rows != weights.rows
			|| direction.cols != weights.cols
			|| direction.rows.checked_mul(direction.cols) != Some(direction.values.len())
		{
			return Err("sixteen exact fixed-shape JVP budget exceeded".into());
		}
		direction.finite()?;
		self.jvps += 1;
		let product = multiply(direction, &weights.transpose(), self.deadline)?;
		let mut metric_direction = product.clone();
		for i in 0..product.rows {
			for j in 0..product.cols {
				metric_direction.values[i * product.cols + j] +=
					product.values[j * product.cols + i];
			}
		}
		self.context.jvp(&metric_direction, self.deadline)
	}
}

#[cfg(test)]
#[path = "metric_differential_tests.rs"]
mod tests;
