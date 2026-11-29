// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Bounded pure compilation of the fixed affine regenerative-control reference law.
//!
//! The returned boundary solves one admitted scalar problem; it is not an arbitrary
//! model-weight editor, a transition-law estimator, or a production MCP operation.

mod fixtures;
pub use fixtures::{FIXTURES, Fixture};

use std::fmt::{Display, Formatter};

const MIN_GAP: f64 = 1e-4;
const MAX_GAP: f64 = 8.0;
const MAX_BISECTIONS: usize = 256;

/// Parameter order matches the three original Hepta Neuron reference tasks.
#[derive(Clone, Copy, Debug)]
pub struct Parameters {
	pub mu: f64,
	pub sigma: f64,
	pub discount: f64,
	pub log_reset: f64,
	pub refractory: f64,
	pub gain: f64,
	pub maintenance: f64,
	pub spike_cost: f64,
}

impl Parameters {
	pub const fn from_array(values: [f64; 8]) -> Self {
		Self {
			mu: values[0],
			sigma: values[1],
			discount: values[2],
			log_reset: values[3],
			refractory: values[4],
			gain: values[5],
			maintenance: values[6],
			spike_cost: values[7],
		}
	}
}

/// Failed solves retain their arithmetic work instead of reporting a free retry.
#[derive(Clone, Copy, Debug, Default)]
pub struct Work {
	pub residual_evaluations: usize,
	pub bisections: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct CompileError {
	pub reason: &'static str,
	pub work: Work,
}

impl Display for CompileError {
	fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
		write!(
			formatter,
			"{} ({} residual evaluations, {} bisections)",
			self.reason, self.work.residual_evaluations, self.work.bisections
		)
	}
}

impl std::error::Error for CompileError {}

type Result<T> = std::result::Result<T, CompileError>;

fn error(reason: &'static str, work: Work) -> CompileError {
	CompileError { reason, work }
}

#[derive(Clone, Copy, Debug)]
struct Law {
	parameters: Parameters,
	slope: f64,
	kappa: f64,
	amplitude: f64,
	eta: f64,
	one_minus_eta: f64,
	p_reset: f64,
	derivative_lower_bound: f64,
}

impl Law {
	fn new(parameters: Parameters) -> Result<Self> {
		let p = parameters;
		let values = [
			p.mu,
			p.sigma,
			p.discount,
			p.log_reset,
			p.refractory,
			p.gain,
			p.maintenance,
			p.spike_cost,
		];
		let reset = p.log_reset.exp();
		if values.iter().any(|x| !x.is_finite())
			|| p.mu.abs() > 2.0
			|| !(0.05..=2.0).contains(&p.sigma)
			|| !(0.001..=4.0).contains(&p.discount)
			|| !(reset.is_finite() && reset > 0.0)
			|| !(p.refractory > 0.0 && p.refractory <= 2.0)
			|| p.gain <= 0.0
			|| p.maintenance < 0.0
			|| p.spike_cost <= 0.0
		{
			return Err(error(
				"parameters outside the original admitted law",
				Work::default(),
			));
		}
		let slope = p.gain / p.discount;
		let discriminant = p.mu.hypot((2.0 * p.discount).sqrt() * p.sigma);
		// The conjugate expression avoids cancellation for a negative drift.
		let kappa = if p.mu >= 0.0 {
			(discriminant + p.mu) / (p.sigma * p.sigma)
		} else {
			2.0 * p.discount / (discriminant - p.mu)
		};
		let amplitude = slope / kappa;
		let eta = (-p.discount * p.refractory).exp();
		let one_minus_eta = -(-p.discount * p.refractory).exp_m1();
		let p_reset = slope * p.log_reset + p.gain * p.mu / (p.discount * p.discount)
			- p.maintenance / p.discount;
		let derivative_lower_bound =
			slope * -(-p.discount * p.refractory - kappa * MIN_GAP).exp_m1();
		let components = [
			slope,
			kappa,
			amplitude,
			eta,
			one_minus_eta,
			p_reset,
			derivative_lower_bound,
		];
		if components.iter().any(|x| !x.is_finite())
			|| slope <= 0.0
			|| kappa <= 0.0
			|| derivative_lower_bound <= 0.0
		{
			return Err(error(
				"derived law is not numerically representable",
				Work::default(),
			));
		}
		Ok(Self {
			parameters,
			slope,
			kappa,
			amplitude,
			eta,
			one_minus_eta,
			p_reset,
			derivative_lower_bound,
		})
	}

	fn residual(&self, boundary: f64, work: &mut Work) -> Result<f64> {
		work.residual_evaluations += 1;
		let p = self.parameters;
		// Combine near-unit exponentials before subtraction.
		let residual = self.one_minus_eta * self.p_reset
			+ self.slope * (boundary - p.log_reset)
			+ self.amplitude
				* -(-p.discount * p.refractory - self.kappa * (p.log_reset - boundary)).exp_m1()
			+ p.spike_cost;
		if !residual.is_finite() {
			return Err(error("nonfinite boundary residual", *work));
		}
		Ok(residual)
	}

	fn active_value(&self, boundary: f64, state: f64) -> f64 {
		self.p_reset
			+ self.slope * (state - self.parameters.log_reset)
			+ self.amplitude * (-self.kappa * (state - boundary)).exp()
	}
}

/// Sample of the represented policy. Values are floating-point diagnostics.
#[derive(Clone, Copy, Debug)]
pub struct Sample {
	pub value: f64,
	pub first_derivative: f64,
	pub second_derivative: f64,
	pub pde_residual: f64,
	pub obstacle_gap: f64,
	pub continuing: bool,
}

/// Fields defining the law are private so callers cannot mutate a qualified solve.
#[derive(Clone, Copy, Debug)]
pub struct Solution {
	law: Law,
	boundary: f64,
	reset_value: f64,
	stopped_value: f64,
	final_bracket: [f64; 2],
	residual: f64,
	work: Work,
}

impl Solution {
	pub fn boundary(&self) -> f64 {
		self.boundary
	}

	pub fn reset_value(&self) -> f64 {
		self.reset_value
	}

	pub fn stopped_value(&self) -> f64 {
		self.stopped_value
	}

	pub fn final_bracket(&self) -> [f64; 2] {
		self.final_bracket
	}

	pub fn residual(&self) -> f64 {
		self.residual
	}

	pub fn work(&self) -> Work {
		self.work
	}

	pub fn derivative_lower_bound(&self) -> f64 {
		self.law.derivative_lower_bound
	}

	/// Exact-arithmetic theorem evaluated in F64, not a rigorous interval bound.
	pub fn numerical_root_error_estimate(&self) -> f64 {
		self.residual.abs() / self.law.derivative_lower_bound
	}

	pub fn analytic_stop_residual_at_boundary(&self) -> f64 {
		-0.5 * self.law.parameters.sigma.powi(2) * self.law.slope * self.law.kappa
	}

	pub fn sample(&self, state: f64) -> Result<Sample> {
		if !state.is_finite() {
			return Err(error("nonfinite state", self.work));
		}
		let p = self.law.parameters;
		let continuing = state > self.boundary;
		let (value, first_derivative, second_derivative) = if continuing {
			let decay = (-self.law.kappa * (state - self.boundary)).exp();
			(
				self.law.active_value(self.boundary, state),
				self.law.slope * -(-self.law.kappa * (state - self.boundary)).exp_m1(),
				self.law.slope * self.law.kappa * decay,
			)
		} else {
			(self.stopped_value, 0.0, 0.0)
		};
		let pde_residual = p.mu * first_derivative + 0.5 * p.sigma.powi(2) * second_derivative
			- p.discount * value
			+ p.gain * state
			- p.maintenance;
		let obstacle_gap = value - self.stopped_value;
		if [
			value,
			first_derivative,
			second_derivative,
			pde_residual,
			obstacle_gap,
		]
		.iter()
		.any(|x| !x.is_finite())
		{
			return Err(error("nonfinite policy sample", self.work));
		}
		Ok(Sample {
			value,
			first_derivative,
			second_derivative,
			pde_residual,
			obstacle_gap,
			continuing,
		})
	}
}

/// Return the unique admitted lower intervention boundary; never clip a missing root.
pub fn compile(parameters: Parameters) -> Result<Solution> {
	let law = Law::new(parameters)?;
	let mut work = Work::default();
	let mut lower = parameters.log_reset - MAX_GAP;
	let mut upper = parameters.log_reset - MIN_GAP;
	let low_residual = law.residual(lower, &mut work)?;
	let high_residual = law.residual(upper, &mut work)?;
	if !(lower < upper && low_residual < 0.0 && high_residual > 0.0) {
		return Err(error(
			"no strictly interior root in the original bracket",
			work,
		));
	}
	let mut terminated = false;
	for _ in 0..MAX_BISECTIONS {
		let middle = lower + (upper - lower) * 0.5;
		if middle == lower || middle == upper {
			terminated = true;
			break;
		}
		work.bisections += 1;
		let residual = law.residual(middle, &mut work)?;
		if residual == 0.0 {
			lower = middle;
			upper = middle;
			terminated = true;
			break;
		}
		if residual < 0.0 {
			lower = middle;
		} else {
			upper = middle;
		}
	}
	if !terminated {
		return Err(error("bounded bisection budget exhausted", work));
	}
	let boundary = lower + (upper - lower) * 0.5;
	let residual = law.residual(boundary, &mut work)?;
	let reset_value = law.active_value(boundary, parameters.log_reset);
	let stopped_value = law.eta * reset_value - parameters.spike_cost;
	if !reset_value.is_finite() || !stopped_value.is_finite() {
		return Err(error("nonfinite compiled value", work));
	}
	Ok(Solution {
		law,
		boundary,
		reset_value,
		stopped_value,
		final_bracket: [lower, upper],
		residual,
		work,
	})
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod lib_tests;
