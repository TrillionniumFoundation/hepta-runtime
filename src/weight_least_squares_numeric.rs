// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded full-column-rank least squares. The Cholesky solve is numerical;
//! the convex supporting bound is recomputed from the original input rows.

use super::{f64_hash, reject, FrozenLeastSquaresDesign, LeastSquaresSolution, Result};

const MAX_CONDITION_INF: f64 = 1e12;
const MAX_BISECTIONS: u32 = 96;

fn finite(x: f64) -> Result<f64> {
	if x.is_finite() {
		Ok(x)
	} else {
		Err(reject("nonfinite least-squares arithmetic"))
	}
}

fn norm(values: &[f64]) -> f64 {
	values.iter().copied().fold(0.0, f64::hypot)
}

// Neumaier accumulation reduces cancellation without making an exactness claim.
fn sum(iter: impl Iterator<Item = f64>) -> Result<f64> {
	let (mut s, mut correction) = (0.0_f64, 0.0_f64);
	for x in iter {
		let next = s + x;
		correction += if s.abs() >= x.abs() {
			(s - next) + x
		} else {
			(x - next) + s
		};
		s = next;
	}
	finite(s + correction)
}

fn dot(left: &[f64], right: &[f64]) -> Result<f64> {
	sum(left.iter().zip(right).map(|(a, b)| a * b))
}

fn cholesky(gram: &[f64], n: usize, eta: f64) -> Result<Vec<f64>> {
	let mut l = vec![0.0; n * n];
	for i in 0..n {
		for j in 0..=i {
			if gram[i * n + j].to_bits() != gram[j * n + i].to_bits() {
				return Err(reject("internal Gram matrix is not symmetric"));
			}
			let a = gram[i * n + j] - dot(&l[i * n..i * n + j], &l[j * n..j * n + j])?;
			l[i * n + j] = if i == j {
				let pivot = finite(a + eta)?;
				if pivot <= 0.0 {
					return Err(reject("rank-deficient or nonpositive Cholesky pivot"));
				}
				pivot.sqrt()
			} else {
				finite(a / l[j * n + j])?
			};
		}
	}
	Ok(l)
}

fn triangular(l: &[f64], rhs: &[f64]) -> Result<Vec<f64>> {
	let n = rhs.len();
	let mut x = rhs.to_vec();
	for i in 0..n {
		x[i] = finite((x[i] - dot(&l[i * n..i * n + i], &x[..i])?) / l[i * n + i])?;
	}
	for i in (0..n).rev() {
		let tail = sum((i + 1..n).map(|j| l[j * n + i] * x[j]))?;
		x[i] = finite((x[i] - tail) / l[i * n + i])?;
	}
	Ok(x)
}

pub(super) fn form_normal_equations(
	n: usize,
	x: &[f64],
	b: &[f64],
) -> Result<(Vec<f64>, Vec<f64>, f64)> {
	let mut gram = vec![0.0; n * n];
	let mut rhs = vec![0.0; n];
	for i in 0..n {
		rhs[i] = sum(x.chunks_exact(n).zip(b).map(|(row, y)| row[i] * y))?;
		for j in 0..=i {
			let element = sum(x.chunks_exact(n).map(|row| row[i] * row[j]))?;
			gram[i * n + j] = element;
			gram[j * n + i] = element;
		}
	}
	let l = cholesky(&gram, n, 0.0)?;
	let matrix_inf = gram
		.chunks_exact(n)
		.map(|row| row.iter().map(|x| x.abs()).sum::<f64>())
		.fold(0.0, f64::max);
	let mut inverse_sums = vec![0.0; n];
	for j in 0..n {
		let mut unit = vec![0.0; n];
		unit[j] = 1.0;
		for (s, value) in inverse_sums.iter_mut().zip(triangular(&l, &unit)?) {
			*s += value.abs();
		}
	}
	let condition = finite(matrix_inf * inverse_sums.into_iter().fold(0.0, f64::max))?;
	if condition > MAX_CONDITION_INF || condition <= 0.0 {
		return Err(reject(
			"ill-conditioned Gram matrix outside the frozen solver profile",
		));
	}
	Ok((gram, rhs, condition))
}

// Outward enclosures for finite binary64 operands on the qualified IEEE host.
// Each nontrivial elementary result is widened by one representable value.
// An overflow at either endpoint fails the request; no NaN is admitted.
#[derive(Clone, Copy)]
struct Range {
	lo: f64,
	hi: f64,
}

fn up(value: f64) -> Result<f64> {
	finite(finite(value)?.next_up())
}
fn down(value: f64) -> Result<f64> {
	finite(finite(value)?.next_down())
}

impl Range {
	fn point(value: f64) -> Self {
		Self {
			lo: value,
			hi: value,
		}
	}
	fn zero(self) -> bool {
		self.lo == 0.0 && self.hi == 0.0
	}
	fn add(self, rhs: Self) -> Result<Self> {
		if self.zero() {
			return Ok(rhs);
		}
		if rhs.zero() {
			return Ok(self);
		}
		Ok(Self {
			lo: down(self.lo + rhs.lo)?,
			hi: up(self.hi + rhs.hi)?,
		})
	}
	fn scale(self, value: f64) -> Result<Self> {
		if self.zero() || value == 0.0 {
			return Ok(Self::point(0.0));
		}
		let (lo, hi) = if value > 0.0 {
			(self.lo, self.hi)
		} else {
			(self.hi, self.lo)
		};
		Ok(Self {
			lo: down(lo * value)?,
			hi: up(hi * value)?,
		})
	}
	fn max_abs(self) -> f64 {
		self.lo.abs().max(self.hi.abs())
	}
	fn square(self) -> Result<Self> {
		if self.zero() {
			return Ok(Self::point(0.0));
		}
		let min_abs = if self.lo <= 0.0 && self.hi >= 0.0 {
			0.0
		} else {
			self.lo.abs().min(self.hi.abs())
		};
		Ok(Self {
			lo: down(min_abs * min_abs)?.max(0.0),
			hi: up(self.max_abs() * self.max_abs())?,
		})
	}
}

fn norm_upper(values: impl Iterator<Item = f64>) -> Result<f64> {
	let mut sum = 0.0;
	for x in values {
		if x != 0.0 {
			sum = up(sum + up(x * x)?)?;
		}
	}
	if sum == 0.0 {
		Ok(0.0)
	} else {
		up(sum.sqrt())
	}
}

struct Certificate {
	objective_diagnostic: f64,
	objective: Range,
	gradient_norm_upper: f64,
	gap_upper: f64,
}

fn certify(design: &FrozenLeastSquaresDesign, x: &[f64], radius: f64) -> Result<Certificate> {
	let mut objective = Range::point(0.0);
	let mut gradient = vec![Range::point(0.0); x.len()];
	let mut squares = Vec::with_capacity(design.row_count());
	for (row, target) in design.rows.chunks_exact(design.rank).zip(&design.residual) {
		let diagnostic = finite(dot(row, x)? - target)?;
		squares.push(diagnostic * diagnostic);
		let mut residual = Range::point(-target);
		for (&entry, &coefficient) in row.iter().zip(x) {
			residual = residual.add(Range::point(entry).scale(coefficient)?)?;
		}
		objective = objective.add(residual.square()?)?;
		for (g, &entry) in gradient.iter_mut().zip(row) {
			*g = g.add(residual.scale(entry)?)?;
		}
	}
	objective = objective.scale(0.5)?;
	let mut projection = Range::point(0.0);
	for (&g, &coefficient) in gradient.iter().zip(x) {
		projection = projection.add(g.scale(coefficient)?)?;
	}
	let gradient_norm_upper = norm_upper(gradient.iter().map(|g| g.max_abs()))?;
	// Convexity: f(x) - min_{||z||<=r} f(z) <= xᵀgrad + r||grad||.
	let gap_upper = up(projection.hi + up(radius * gradient_norm_upper)?)?.max(0.0);
	Ok(Certificate {
		objective_diagnostic: finite(0.5 * sum(squares.into_iter())?)?,
		objective,
		gradient_norm_upper,
		gap_upper,
	})
}

pub(super) fn original_ball_gap(solution: &LeastSquaresSolution, original: f64) -> Result<f64> {
	if original < solution.continuous_radius {
		return Err(reject("original ball is smaller than the solved ball"));
	}
	if original == solution.continuous_radius {
		return Ok(solution.convex_gap_upper);
	}
	up(solution.convex_gap_upper
		+ up(up(original - solution.continuous_radius)? * solution.gradient_norm_upper)?)
}

pub(super) fn solve(
	design: &FrozenLeastSquaresDesign,
	radius: f64,
) -> Result<LeastSquaresSolution> {
	if !radius.is_finite()
		|| radius <= 0.0
		|| !(radius * radius).is_finite()
		|| radius * radius == 0.0
	{
		return Err(reject(
			"least-squares radius must be finite, positive and representable",
		));
	}
	let solve_eta = |eta| triangular(&cholesky(&design.gram, design.rank, eta)?, &design.rhs);
	let mut x = solve_eta(0.0)?;
	let mut eta = 0.0;
	let mut iterations = 0;
	if norm_upper(x.iter().copied())? > radius {
		let mut lo = 0.0;
		let mut hi = finite(norm(&design.rhs) / radius)?.max(1.0);
		x = solve_eta(hi)?;
		if norm_upper(x.iter().copied())? > radius {
			hi = finite(hi * 2.0)?;
			x = solve_eta(hi)?;
		}
		if norm_upper(x.iter().copied())? > radius {
			return Err(reject("unable to bracket a feasible trust-region solution"));
		}
		for _ in 0..MAX_BISECTIONS {
			let middle = lo + 0.5 * (hi - lo);
			if middle == lo || middle == hi {
				break;
			}
			let candidate = solve_eta(middle)?;
			iterations += 1;
			if norm_upper(candidate.iter().copied())? > radius {
				lo = middle;
			} else {
				hi = middle;
				x = candidate;
			}
		}
		eta = hi;
	}
	let n = design.rank;
	let normal_residual = (0..n)
		.map(|i| finite(dot(&design.gram[i * n..(i + 1) * n], &x)? + eta * x[i] - design.rhs[i]))
		.collect::<Result<Vec<_>>>()?;
	let norm_diagnostic = finite(norm(&x))?;
	let norm_upper = norm_upper(x.iter().copied())?;
	let stationarity = finite(norm(&normal_residual))?;
	let complementarity = finite(0.5 * eta * (radius * radius - dot(&x, &x)?).abs())?;
	let scale = finite(1.0 + norm(&design.rhs))?;
	if norm_upper > radius || stationarity > 1e-9 * scale || complementarity > 1e-9 * scale {
		return Err(reject(
			"infeasible or numerically unresolved KKT conditions",
		));
	}
	let certificate = certify(design, &x, radius)?;
	let lower = certificate.objective.lo.max(0.0);
	let supporting_lower_bound = down(lower - certificate.gap_upper)?.max(0.0);
	Ok(LeastSquaresSolution {
		coefficients_sha256: f64_hash(&x),
		coefficients: x,
		continuous_radius: radius,
		norm_diagnostic,
		norm_upper,
		dual_eta: eta,
		stationarity_l2_diagnostic: stationarity,
		complementarity_abs_diagnostic: complementarity,
		objective_diagnostic: certificate.objective_diagnostic,
		objective_lower: lower,
		objective_upper: certificate.objective.hi,
		convex_gap_upper: certificate.gap_upper,
		supporting_lower_bound,
		gradient_norm_upper: certificate.gradient_norm_upper,
		condition_inf_diagnostic: design.condition_inf_diagnostic,
		bisection_iterations: iterations,
	})
}
