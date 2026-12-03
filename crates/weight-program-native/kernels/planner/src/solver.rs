// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Bounded dual active-set proposals, using two-pass QR instead of LAPACK SVD.
//! A numerical KKT return is never an exact feasibility or policy-value certificate.
use std::time::{Duration, Instant};
pub const MAX_ROWS: usize = 20_000;
pub const MAX_DIMENSIONS: usize = 147;
pub const MAX_SCANS: usize = 512;
pub const MAX_PIVOTS: usize = 2048;
pub const MAX_FACTORIZATIONS: usize = 2048;
pub const FEASIBILITY_TOL: f64 = 1e-10;
const GAP_TOL: f64 = 1e-9;
const RANK_RATIO: f64 = 1e-10;

#[derive(Clone, Debug)]
pub struct Problem {
	pub rows: usize,
	pub dimensions: usize,
	pub matrix: Vec<f64>,
	pub rhs: Vec<f64>,
}
impl Problem {
	pub fn validate(&self) -> Result<(), &'static str> {
		if self.rows == 0
			|| self.rows > MAX_ROWS
			|| self.dimensions == 0
			|| self.dimensions > MAX_DIMENSIONS
			|| self.matrix.len() != self.rows * self.dimensions
			|| self.rhs.len() != self.rows
		{
			return Err("bounded complete matrix dimensions required");
		}
		if self.matrix.iter().any(|x| !x.is_finite() || x.abs() > 4.)
			|| self.rhs.iter().any(|x| !x.is_finite() || x.abs() > 256.)
		{
			return Err("finite declared affine domain required");
		}
		Ok(())
	}
	fn row(&self, index: usize) -> &[f64] {
		&self.matrix[index * self.dimensions..(index + 1) * self.dimensions]
	}
}
#[derive(Clone, Debug, Default)]
pub struct Work {
	pub scans: usize,
	pub pivots: usize,
	pub factorizations: usize,
	pub exact_identical_row_dependencies: usize,
	pub row_additions: usize,
	pub row_deletions: usize,
	pub scalar_products: u64,
}
#[derive(Clone, Debug)]
pub struct Trace {
	pub scan: usize,
	pub active: usize,
	pub violation: f64,
	pub primal: f64,
	pub dual: f64,
	pub gap: f64,
}
#[derive(Clone, Debug)]
pub struct Outcome {
	pub numerical_kkt_met: bool,
	pub abstention: Option<&'static str>,
	pub point: Vec<f64>,
	pub multipliers: Vec<f64>,
	pub active: Vec<usize>,
	pub work: Work,
	pub trace: Vec<Trace>,
}
struct Budget {
	started: Instant,
	maximum: Duration,
}
impl Budget {
	fn check(&self) -> Result<(), &'static str> {
		if self.started.elapsed() > self.maximum {
			Err("fixed planner wall budget exceeded")
		} else {
			Ok(())
		}
	}
}
#[inline(never)]
fn separate(x: f64, y: f64, z: f64) -> f64 {
	let product = x * y;
	product + z
}
pub fn check_profile() -> Result<(), &'static str> {
	let one = std::hint::black_box(1.);
	let half = std::hint::black_box(2f64.powi(-53));
	let quarter = std::hint::black_box(2f64.powi(-54));
	let tiny = std::hint::black_box(f64::MIN_POSITIVE);
	let a = std::hint::black_box(1. + 2f64.powi(-27));
	let b = std::hint::black_box(1. - 2f64.powi(-27));
	if one + half != one
		|| one - quarter != one
		|| separate(tiny, 0.5, 0.).to_bits() != 1u64 << 51
		|| separate(std::hint::black_box(f64::from_bits(1u64 << 51)), 2., 0.).to_bits()
			!= f64::MIN_POSITIVE.to_bits()
		|| separate(a, b, -1.).to_bits() != 0
	{
		return Err("round-to-nearest, gradual-underflow and separated arithmetic required");
	}
	Ok(())
}
fn dot(a: &[f64], b: &[f64], work: &mut Work) -> f64 {
	work.scalar_products += a.len() as u64;
	let mut sum = 0.;
	for (x, y) in a.iter().zip(b) {
		let product = x * y;
		sum += product;
	}
	sum
}
fn norm(a: &[f64], work: &mut Work) -> f64 {
	dot(a, a, work).sqrt()
}
fn reconstruct(problem: &Problem, multipliers: &[f64], work: &mut Work) -> Vec<f64> {
	let mut point = vec![0.; problem.dimensions];
	for (row, multiplier) in multipliers.iter().enumerate() {
		for (x, a) in point.iter_mut().zip(problem.row(row)) {
			let product = a * multiplier;
			*x += product;
		}
	}
	work.scalar_products += (problem.rows * problem.dimensions) as u64;
	point
}
struct Qr {
	q: Vec<Vec<f64>>,
	r: Vec<Vec<f64>>,
}
fn triangular(r: &[Vec<f64>], y: &[f64]) -> Result<Vec<f64>, &'static str> {
	let mut c = y.to_vec();
	for i in (0..r.len()).rev() {
		let mut total = 0.;
		for (j, value) in c.iter().enumerate().skip(i + 1) {
			let product = r[i][j] * value;
			total += product;
		}
		c[i] = (c[i] - total) / r[i][i];
	}
	if c.iter().any(|x| !x.is_finite()) {
		Err("nonfinite QR triangular solve")
	} else {
		Ok(c)
	}
}
impl Qr {
	fn factor(
		problem: &Problem,
		active: &[usize],
		work: &mut Work,
		budget: &Budget,
	) -> Result<Self, &'static str> {
		if work.factorizations >= MAX_FACTORIZATIONS {
			return Err("fixed QR factorization cap");
		}
		work.factorizations += 1;
		let k = active.len();
		if k > problem.dimensions {
			return Err("active numerical independence exceeds dimension");
		}
		let mut q: Vec<Vec<f64>> = Vec::with_capacity(k);
		let mut r = vec![vec![0.; k]; k];
		let mut row_norm_sum = 0.;
		for (j, row_index) in active.iter().enumerate() {
			budget.check()?;
			let source = problem.row(*row_index);
			let source_squared = dot(source, source, work);
			row_norm_sum += source_squared;
			let mut v = source.to_vec();
			for _ in 0..2 {
				for i in 0..j {
					let projection = dot(&q[i], &v, work);
					r[i][j] += projection;
					for (value, basis) in v.iter_mut().zip(&q[i]) {
						let product = projection * basis;
						*value -= product;
					}
				}
			}
			let diagonal = norm(&v, work);
			if !diagonal.is_finite() || diagonal <= RANK_RATIO * source_squared.sqrt() {
				return Err("active QR numerical rank unconfirmed");
			}
			r[j][j] = diagonal;
			for value in &mut v {
				*value /= diagonal;
			}
			if v.iter().any(|x| !x.is_finite()) {
				return Err("nonfinite QR basis");
			}
			q.push(v);
		}
		// A conservative *numerical* condition indicator, never an exact rank proof.
		let mut inverse_squared = 0.;
		for j in 0..k {
			budget.check()?;
			let mut unit = vec![0.; k];
			unit[j] = 1.;
			let column = triangular(&r, &unit)?;
			inverse_squared += dot(&column, &column, work);
		}
		let condition_bound = (row_norm_sum * inverse_squared).sqrt();
		if !condition_bound.is_finite() || condition_bound >= 1. / RANK_RATIO {
			return Err("QR inverse-norm numerical condition unconfirmed");
		}
		for i in 0..k {
			for j in 0..=i {
				let expected = if i == j { 1. } else { 0. };
				if (dot(&q[i], &q[j], work) - expected).abs() > 1e-9 {
					return Err("QR basis numerical orthogonality unconfirmed");
				}
			}
		}
		Ok(Self { q, r })
	}
	fn coefficients(&self, row: &[f64], work: &mut Work) -> Result<Vec<f64>, &'static str> {
		let projected = self
			.q
			.iter()
			.map(|basis| dot(basis, row, work))
			.collect::<Vec<_>>();
		triangular(&self.r, &projected)
	}
}
fn project(
	problem: &Problem,
	active: &[usize],
	pending: usize,
	lengths: &[f64],
	work: &mut Work,
	budget: &Budget,
) -> Result<(Vec<f64>, Vec<f64>, bool), &'static str> {
	let row = problem.row(pending);
	if active.is_empty() {
		return Ok((Vec::new(), row.to_vec(), false));
	}
	let qr = Qr::factor(problem, active, work, budget)?;
	let mut coefficients = qr.coefficients(row, work)?;
	let mut z = row.to_vec();
	for (position, index) in active.iter().enumerate() {
		for (value, basis) in z.iter_mut().zip(problem.row(*index)) {
			let product = coefficients[position] * basis;
			*value -= product;
		}
	}
	let correction = qr.coefficients(&z, work)?;
	for (position, index) in active.iter().enumerate() {
		coefficients[position] += correction[position];
		for (value, basis) in z.iter_mut().zip(problem.row(*index)) {
			let product = correction[position] * basis;
			*value -= product;
		}
	}
	if coefficients.iter().chain(z.iter()).any(|x| !x.is_finite()) {
		return Err("nonfinite projected direction");
	}
	let znorm = norm(&z, work);
	if znorm <= RANK_RATIO * lengths[pending] {
		// The first native profile proves only exact identical/opposite row dependencies.
		// More general near dependence deliberately abstains instead of guessing from a tolerance.
		for (position, index) in active.iter().enumerate() {
			let basis = problem.row(*index);
			for sign in [1., -1.] {
				if row.iter().zip(basis).all(|(x, y)| *x == sign * y) {
					let mut exact = vec![0.; active.len()];
					exact[position] = sign;
					work.exact_identical_row_dependencies += 1;
					return Ok((exact, vec![0.; problem.dimensions], true));
				}
			}
		}
		return Err("near dependent row needs an unsupported exact rational dependency proof");
	}
	let mut row_squared = 0.;
	let mut worst: f64 = 0.;
	for index in active {
		let basis = problem.row(*index);
		row_squared += dot(basis, basis, work);
		worst = worst.max(dot(basis, &z, work).abs());
	}
	if worst > 1e-9 * row_squared.sqrt() * znorm {
		return Err("projected direction numerical orthogonality unconfirmed");
	}
	Ok((coefficients, z, false))
}
fn run(problem: &Problem, state: &mut Outcome, budget: &Budget) -> Result<(), &'static str> {
	let mut lengths = Vec::with_capacity(problem.rows);
	for i in 0..problem.rows {
		let square = dot(problem.row(i), problem.row(i), &mut state.work);
		if !square.is_finite() || square <= 0. {
			return Err("finite positive row norms required");
		}
		lengths.push(square.sqrt());
	}
	for scan in 0..MAX_SCANS {
		budget.check()?;
		let point = reconstruct(problem, &state.multipliers, &mut state.work);
		let residual = (0..problem.rows)
			.map(|i| problem.rhs[i] - dot(problem.row(i), &point, &mut state.work))
			.collect::<Vec<_>>();
		state.work.scans += 1;
		if point.iter().chain(&residual).any(|x| !x.is_finite()) {
			return Err("nonfinite full scan");
		}
		state.point = point;
		let primal = dot(&state.point, &state.point, &mut state.work) / 2.;
		let linear = dot(&problem.rhs, &state.multipliers, &mut state.work);
		let dual = linear - primal;
		let gap = 2. * primal - linear;
		let violation = residual.iter().fold(0f64, |s, x| s.max(*x));
		if [primal, dual, gap].iter().any(|x| !x.is_finite()) {
			return Err("nonfinite numerical objective");
		}
		state.trace.push(Trace {
			scan: scan + 1,
			active: state.active.len(),
			violation,
			primal,
			dual,
			gap,
		});
		if violation <= FEASIBILITY_TOL && gap.abs() <= GAP_TOL * (1. + primal) {
			state.numerical_kkt_met = true;
			return Ok(());
		}
		let mut selected = None;
		let mut largest = f64::NEG_INFINITY;
		for i in 0..problem.rows {
			if residual[i] > FEASIBILITY_TOL {
				let score = residual[i] / lengths[i];
				if score > largest {
					largest = score;
					selected = Some(i);
				}
			}
		}
		let pending =
			selected.ok_or("raw feasibility passed but numerical complementarity did not")?;
		if state.active.contains(&pending) {
			return Err("active equality drift exceeds feasibility tolerance");
		}
		let mut pending_multiplier = 0.;
		loop {
			budget.check()?;
			if state.work.pivots >= MAX_PIVOTS {
				return Err("fixed active pivot cap");
			}
			state.work.pivots += 1;
			let row = problem.row(pending);
			let pending_residual = problem.rhs[pending] - dot(row, &state.point, &mut state.work);
			if pending_residual <= FEASIBILITY_TOL && pending_multiplier > 0. {
				if state.active.len() >= MAX_DIMENSIONS {
					return Err("active support cap");
				}
				state.active.push(pending);
				state.work.row_additions += 1;
				break;
			}
			let (coefficients, direction, dependent) = project(
				problem,
				&state.active,
				pending,
				&lengths,
				&mut state.work,
				budget,
			)?;
			let denominator = dot(&direction, &direction, &mut state.work);
			if !dependent && (!denominator.is_finite() || denominator <= 0.) {
				return Err("projected curvature unconfirmed");
			}
			let full_step = if dependent {
				f64::INFINITY
			} else {
				pending_residual / denominator
			};
			let mut partial_step = f64::INFINITY;
			let mut blocker = None;
			for (position, index) in state.active.iter().enumerate() {
				if coefficients[position] > 0. {
					let step = state.multipliers[*index] / coefficients[position];
					if step < partial_step
						|| (step == partial_step && blocker.is_none_or(|old| *index < old))
					{
						partial_step = step;
						blocker = Some(*index);
					}
				}
			}
			let step = partial_step.min(full_step);
			if !step.is_finite() || step < 0. {
				return Err("no finite dual-feasible step; infeasibility is not certified");
			}
			let values = state
				.active
				.iter()
				.enumerate()
				.map(|(j, i)| state.multipliers[*i] - step * coefficients[j])
				.collect::<Vec<_>>();
			let new_pending = pending_multiplier + step;
			let largest = values.iter().fold(new_pending.abs(), |s, v| s.max(v.abs()));
			let tolerance = 1e-12 * (1. + largest);
			if !new_pending.is_finite() || values.iter().any(|v| !v.is_finite() || *v < -tolerance)
			{
				return Err("dual nonnegativity or finiteness lost");
			}
			let mut next_multipliers = state.multipliers.clone();
			for (position, index) in state.active.iter().enumerate() {
				next_multipliers[*index] = values[position].max(0.);
			}
			next_multipliers[pending] = new_pending;
			if partial_step <= full_step {
				next_multipliers[blocker.ok_or("missing finite blocker")?] = 0.;
			}
			// Keep the original active-order reconstruction inside a pivot.
			let mut next_point = vec![0.; problem.dimensions];
			for index in &state.active {
				for (x, a) in next_point.iter_mut().zip(problem.row(*index)) {
					let product = a * next_multipliers[*index];
					*x += product;
				}
			}
			for (x, a) in next_point.iter_mut().zip(row) {
				let product = a * new_pending;
				*x += product;
			}
			state.work.scalar_products += ((state.active.len() + 1) * problem.dimensions) as u64;
			let consistency = next_point
				.iter()
				.zip(&state.point)
				.zip(&direction)
				.map(|((a, b), z)| {
					let product = step * z;
					a - (b + product)
				})
				.collect::<Vec<_>>();
			if next_point.iter().any(|x| !x.is_finite())
				|| norm(&consistency, &mut state.work)
					> 1e-9 * (1. + norm(&next_point, &mut state.work))
			{
				return Err("stationarity/primal-step consistency unconfirmed");
			}
			state.point = next_point;
			state.multipliers = next_multipliers;
			pending_multiplier = new_pending;
			if partial_step <= full_step {
				let index = blocker.ok_or("missing partial-step blocker")?;
				state.active.retain(|i| *i != index);
				state.work.row_deletions += 1;
			} else {
				if state.active.len() >= MAX_DIMENSIONS {
					return Err("active support cap");
				}
				state.active.push(pending);
				state.work.row_additions += 1;
				break;
			}
		}
	}
	Err("fixed global scan cap")
}
pub fn solve(problem: &Problem) -> Result<Outcome, &'static str> {
	solve_with_limit(problem, Duration::from_secs(45))
}

/// The caller may only tighten the original 45-second ceiling. Arithmetic order
/// and iteration caps are unchanged; this limit is not a replacement for OS limits.
pub fn solve_with_limit(problem: &Problem, maximum: Duration) -> Result<Outcome, &'static str> {
	if maximum.is_zero() || maximum > Duration::from_secs(45) {
		return Err("planner wall limit must be positive and at most 45 seconds");
	}
	problem.validate()?;
	check_profile()?;
	let mut state = Outcome {
		numerical_kkt_met: false,
		abstention: None,
		point: vec![0.; problem.dimensions],
		multipliers: vec![0.; problem.rows],
		active: Vec::new(),
		work: Work::default(),
		trace: Vec::new(),
	};
	let budget = Budget {
		started: Instant::now(),
		maximum,
	};
	if let Err(reason) = run(problem, &mut state, &budget) {
		state.abstention = Some(reason);
	}
	check_profile()?;
	Ok(state)
}
