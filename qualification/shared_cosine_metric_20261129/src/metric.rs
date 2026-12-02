// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact shared-head cosine quotient and its analytic differential.
//!
//! The immutable inputs are preprojection features and the shared parent W.
//! This is a pure numerical kernel: it does not publish, accept, or edit a model.

use std::time::{Duration, Instant};

pub type Result<T> = std::result::Result<T, String>;
pub const EPS: f64 = 1e-12;
pub const SCALE: f64 = 12.0;
const MAX_WORK: u64 = 1_500_000_000;

#[derive(Clone)]
pub struct Matrix {
	pub rows: usize,
	pub cols: usize,
	pub values: Vec<f64>,
}

impl Matrix {
	pub fn new(rows: usize, cols: usize, values: Vec<f64>) -> Result<Self> {
		if rows.checked_mul(cols) != Some(values.len()) || values.iter().any(|x| !x.is_finite()) {
			return Err("matrix requires exact shape and finite values".into());
		}
		Ok(Self { rows, cols, values })
	}

	fn zero(rows: usize, cols: usize) -> Self {
		Self {
			rows,
			cols,
			values: vec![0.0; rows * cols],
		}
	}

	fn transpose(&self) -> Self {
		let mut result = Self::zero(self.cols, self.rows);
		for i in 0..self.rows {
			for j in 0..self.cols {
				result.values[j * self.rows + i] = self.values[i * self.cols + j];
			}
		}
		result
	}

	fn symmetric(&mut self) -> Result<()> {
		if self.rows != self.cols {
			return Err("symmetry requires a square matrix".into());
		}
		for i in 0..self.rows {
			for j in 0..i {
				let value =
					0.5 * self.values[i * self.cols + j] + 0.5 * self.values[j * self.cols + i];
				self.values[i * self.cols + j] = value;
				self.values[j * self.cols + i] = value;
			}
		}
		self.finite()
	}

	fn finite(&self) -> Result<()> {
		if self.values.iter().any(|x| !x.is_finite()) {
			return Err("nonfinite numerical result".into());
		}
		Ok(())
	}
}

fn check(deadline: Instant) -> Result<()> {
	if Instant::now() >= deadline {
		return Err("native cosine kernel exceeded its compute deadline".into());
	}
	Ok(())
}

fn multiply(a: &Matrix, b: &Matrix, deadline: Instant) -> Result<Matrix> {
	if a.cols != b.rows {
		return Err("matrix product dimensions differ".into());
	}
	let mut result = Matrix::zero(a.rows, b.cols);
	for i in 0..a.rows {
		check(deadline)?;
		let row = &mut result.values[i * b.cols..(i + 1) * b.cols];
		for k in 0..a.cols {
			let value = a.values[i * a.cols + k];
			for (destination, right) in row.iter_mut().zip(&b.values[k * b.cols..(k + 1) * b.cols])
			{
				*destination += value * *right;
			}
		}
	}
	result.finite()?;
	Ok(result)
}

fn row_products(a: &Matrix, b: &Matrix) -> Result<Vec<f64>> {
	if a.rows != b.rows || a.cols != b.cols {
		return Err("row product dimensions differ".into());
	}
	let result: Vec<f64> = a
		.values
		.chunks_exact(a.cols)
		.zip(b.values.chunks_exact(b.cols))
		.map(|(x, y)| x.iter().zip(y).map(|(u, v)| u * v).sum())
		.collect();
	if result.iter().any(|x| !x.is_finite()) {
		return Err("nonfinite row product".into());
	}
	Ok(result)
}

pub struct Input {
	pub weights: Matrix,
	pub keys: Matrix,
	pub text: Matrix,
	pub direction: Matrix,
	pub labels: Vec<usize>,
}

impl Input {
	fn validate(&self) -> Result<u64> {
		let (n, c, d, o) = (
			self.keys.rows,
			self.text.rows,
			self.weights.rows,
			self.weights.cols,
		);
		if !(1..=8192).contains(&n)
			|| !(2..=128).contains(&c)
			|| !(1..=128).contains(&d)
			|| !(1..=512).contains(&o)
			|| self.keys.cols != d
			|| self.text.cols != d
			|| self.direction.rows != d
			|| self.direction.cols != o
			|| self.labels.len() != n
			|| self.labels.iter().any(|label| *label >= c)
		{
			return Err("cosine kernel shape or target domain exceeded".into());
		}
		for value in [&self.weights, &self.keys, &self.text, &self.direction] {
			if value.rows.checked_mul(value.cols) != Some(value.values.len()) {
				return Err("matrix storage shape changed".into());
			}
			value.finite()?;
		}
		let (n, c, d, o) = (n as u64, c as u64, d as u64, o as u64);
		// Forward, one JVP, two VJPs, CE and two mappings to W. Conservative bound.
		let work = 4 * d * d * o + 12 * (n + c) * d * d + 12 * n * c * d + 32 * n * c;
		if work > MAX_WORK {
			return Err("cosine kernel scalar-work budget exceeded".into());
		}
		Ok(work)
	}
}

pub struct Output {
	pub loss: f64,
	pub scores: Matrix,
	pub gradient_metric: Matrix,
	pub gradient_weights: Matrix,
	pub score_jvp: Matrix,
	pub ggn_weights: Matrix,
	pub metric: Matrix,
	pub scalar_work_upper_bound: u64,
	pub compute_seconds: f64,
}

/// Forward-only verification avoids all gradient, JVP, VJP and GGN work.
pub fn scores_only(input: &Input) -> Result<(f64, Matrix)> {
	let deadline = Instant::now() + Duration::from_secs(30);
	input.validate()?;
	let metric = multiply(&input.weights, &input.weights.transpose(), deadline)?;
	let context = Context::new(input, &metric, deadline)?;
	check(deadline)?;
	Ok((context.loss, context.scores))
}

struct Context<'a> {
	input: &'a Input,
	scores: Matrix,
	a: Vec<f64>,
	b: Vec<f64>,
	probabilities: Matrix,
	loss: f64,
}

impl<'a> Context<'a> {
	fn new(input: &'a Input, metric: &Matrix, deadline: Instant) -> Result<Self> {
		let hm = multiply(&input.keys, metric, deadline)?;
		let tm = multiply(&input.text, metric, deadline)?;
		let a = row_products(&hm, &input.keys)?;
		let b = row_products(&tm, &input.text)?;
		// The quotient is deliberately restricted to smooth, nonzero norm states.
		// Near-zero/cancelled metric norms abstain instead of changing clamp semantics.
		if a.iter().chain(&b).any(|value| *value <= EPS * EPS) {
			return Err(
				"metric quotient requires all norms strictly above normalization epsilon".into(),
			);
		}
		let mut scores = multiply(&hm, &input.text.transpose(), deadline)?;
		let c = input.text.rows;
		for (i, row) in scores.values.chunks_exact_mut(c).enumerate() {
			for (j, value) in row.iter_mut().enumerate() {
				*value *= SCALE / (a[i].sqrt() * b[j].sqrt());
			}
		}
		scores.finite()?;
		let mut probabilities = Matrix::zero(input.keys.rows, c);
		let mut loss = 0.0;
		for (i, row) in scores.values.chunks_exact(c).enumerate() {
			check(deadline)?;
			let maximum = row.iter().copied().fold(f64::NEG_INFINITY, f64::max);
			let probability = &mut probabilities.values[i * c..(i + 1) * c];
			for (value, score) in probability.iter_mut().zip(row) {
				*value = (score - maximum).exp();
			}
			let sum: f64 = probability.iter().sum();
			loss += maximum + sum.ln() - row[input.labels[i]];
			for value in probability {
				*value /= sum;
			}
		}
		loss /= input.keys.rows as f64;
		if !loss.is_finite() {
			return Err("nonfinite cross entropy".into());
		}
		Ok(Self {
			input,
			scores,
			a,
			b,
			probabilities,
			loss,
		})
	}

	fn jvp(&self, direction: &Matrix, deadline: Instant) -> Result<Matrix> {
		let hd = multiply(&self.input.keys, direction, deadline)?;
		let td = multiply(&self.input.text, direction, deadline)?;
		let da = row_products(&hd, &self.input.keys)?;
		let db = row_products(&td, &self.input.text)?;
		let mut result = multiply(&hd, &self.input.text.transpose(), deadline)?;
		let c = self.input.text.rows;
		for i in 0..self.input.keys.rows {
			check(deadline)?;
			for j in 0..c {
				let k = i * c + j;
				result.values[k] = SCALE * result.values[k] / (self.a[i].sqrt() * self.b[j].sqrt())
					- 0.5 * self.scores.values[k] * (da[i] / self.a[i] + db[j] / self.b[j]);
			}
		}
		result.finite()?;
		Ok(result)
	}

	fn vjp(&self, cotangent: &Matrix, deadline: Instant) -> Result<Matrix> {
		let (n, c, d) = (
			self.input.keys.rows,
			self.input.text.rows,
			self.input.keys.cols,
		);
		if cotangent.rows != n || cotangent.cols != c {
			return Err("cotangent shape differs".into());
		}
		let mut scaled = Matrix::zero(n, c);
		let mut first = vec![0.0; n];
		let mut second = vec![0.0; c];
		for i in 0..n {
			check(deadline)?;
			for j in 0..c {
				let k = i * c + j;
				scaled.values[k] =
					SCALE * cotangent.values[k] / (self.a[i].sqrt() * self.b[j].sqrt());
				let product = cotangent.values[k] * self.scores.values[k];
				first[i] += -0.5 * product / self.a[i];
				second[j] += -0.5 * product / self.b[j];
			}
		}
		let cross = multiply(&scaled, &self.input.text, deadline)?;
		let mut result = multiply(&self.input.keys.transpose(), &cross, deadline)?;
		result.symmetric()?;
		for (rows, coefficients) in [(&self.input.keys, &first), (&self.input.text, &second)] {
			let mut weighted = rows.clone();
			for (i, row) in weighted.values.chunks_exact_mut(d).enumerate() {
				for value in row {
					*value *= coefficients[i];
				}
			}
			let addition = multiply(&rows.transpose(), &weighted, deadline)?;
			for (value, add) in result.values.iter_mut().zip(addition.values) {
				*value += add;
			}
		}
		result.symmetric()?;
		Ok(result)
	}
}

fn to_weight(covector: &Matrix, weights: &Matrix, deadline: Instant) -> Result<Matrix> {
	let mut result = multiply(covector, weights, deadline)?;
	for value in &mut result.values {
		*value *= 2.0;
	}
	result.finite()?;
	Ok(result)
}

/// CE score, exact shared-factor gradient, directional score derivative and GGN.
/// The GGN is J^T H_CE J and intentionally excludes the nonlinear score Hessian.
pub fn evaluate(input: &Input) -> Result<Output> {
	let started = Instant::now();
	let deadline = started + Duration::from_secs(30);
	let work = input.validate()?;
	let metric = multiply(&input.weights, &input.weights.transpose(), deadline)?;
	let context = Context::new(input, &metric, deadline)?;
	let mut cotangent = context.probabilities.clone();
	for (i, label) in input.labels.iter().enumerate() {
		cotangent.values[i * input.text.rows + label] -= 1.0;
	}
	for value in &mut cotangent.values {
		*value /= input.keys.rows as f64;
	}
	let gradient_metric = context.vjp(&cotangent, deadline)?;
	let gradient_weights = to_weight(&gradient_metric, &input.weights, deadline)?;
	let product = multiply(&input.direction, &input.weights.transpose(), deadline)?;
	let mut metric_direction = product.clone();
	for i in 0..product.rows {
		for j in 0..product.cols {
			metric_direction.values[i * product.cols + j] += product.values[j * product.cols + i];
		}
	}
	let score_jvp = context.jvp(&metric_direction, deadline)?;
	let c = input.text.rows;
	let mut hvalue = Matrix::zero(input.keys.rows, c);
	for i in 0..input.keys.rows {
		let probabilities = &context.probabilities.values[i * c..(i + 1) * c];
		let value = &score_jvp.values[i * c..(i + 1) * c];
		let average: f64 = probabilities.iter().zip(value).map(|(p, x)| p * x).sum();
		for j in 0..c {
			hvalue.values[i * c + j] =
				probabilities[j] * (value[j] - average) / input.keys.rows as f64;
		}
	}
	let ggn_weights = to_weight(&context.vjp(&hvalue, deadline)?, &input.weights, deadline)?;
	check(deadline)?;
	Ok(Output {
		loss: context.loss,
		scores: context.scores,
		gradient_metric,
		gradient_weights,
		score_jvp,
		ggn_weights,
		metric,
		scalar_work_upper_bound: work,
		compute_seconds: started.elapsed().as_secs_f64(),
	})
}

#[cfg(test)]
#[path = "metric_tests.rs"]
mod tests;

#[path = "metric_differential.rs"]
pub mod differential;
