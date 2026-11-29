// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Orthogonal removal of known first-order cosine gauges, before any model editing.
//! All guarantees are conditional real-arithmetic identities. Numerical residuals are checked.
use hepta_shared_cosine_metric::metric::{Matrix, Result};
use nalgebra::{DMatrix, DVector, linalg::SymmetricEigen};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

const EIGEN_ITERATIONS: usize = 10_000;
const CONDITION_FLOOR: f64 = 1e-10;

fn finite(matrix: &DMatrix<f64>) -> Result<()> {
	if matrix.iter().any(|x| !x.is_finite()) {
		return Err("nonfinite geometry intermediate".into());
	}
	Ok(())
}
fn row_major(matrix: &DMatrix<f64>) -> Vec<f64> {
	(0..matrix.nrows())
		.flat_map(|i| (0..matrix.ncols()).map(move |j| matrix[(i, j)]))
		.collect()
}
fn matrix(value: &Matrix) -> Result<DMatrix<f64>> {
	if value.rows.checked_mul(value.cols) != Some(value.values.len())
		|| value.values.iter().any(|x| !x.is_finite())
	{
		return Err("finite exact matrix extent required".into());
	}
	Ok(DMatrix::from_row_slice(
		value.rows,
		value.cols,
		&value.values,
	))
}
fn eigensystem(value: DMatrix<f64>) -> Result<(DMatrix<f64>, DVector<f64>, Value)> {
	let n = value.nrows();
	if n == 0 || n > 128 || value.ncols() != n {
		return Err("bounded square geometry required".into());
	}
	finite(&value)?;
	let norm = value.norm();
	if !norm.is_finite() || norm == 0.0 || (&value - value.transpose()).norm() > 1e-12 * norm {
		return Err("nonzero symmetric geometry required".into());
	}
	let eig = SymmetricEigen::try_new(value.clone(), f64::EPSILON, EIGEN_ITERATIONS)
		.ok_or("bounded symmetric geometry eigensolver did not converge")?;
	finite(&eig.eigenvectors)?;
	if eig.eigenvalues.iter().any(|x| !x.is_finite() || *x <= 0.0) {
		return Err("strictly positive geometry spectrum required; no rank substitution".into());
	}
	let low = eig.eigenvalues.min();
	let high = eig.eigenvalues.max();
	if low < CONDITION_FLOOR * high {
		return Err("geometry conditioning gate failed; no pseudoinverse substitution".into());
	}
	let orthogonality =
		(eig.eigenvectors.transpose() * &eig.eigenvectors - DMatrix::<f64>::identity(n, n)).norm();
	let reconstruction = (&eig.eigenvectors
		* DMatrix::from_diagonal(&eig.eigenvalues)
		* eig.eigenvectors.transpose()
		- &value)
		.norm()
		/ norm;
	if !orthogonality.is_finite()
		|| !reconstruction.is_finite()
		|| orthogonality > 1e-10
		|| reconstruction > 1e-10
	{
		return Err("geometry eigensystem residual failed".into());
	}
	let evidence = json!({"minimum_eigenvalue":low,"maximum_eigenvalue":high,
		"minimum_relative_eigenvalue_required":CONDITION_FLOOR,
		"orthogonality_frobenius":orthogonality,"reconstruction_relative_frobenius":reconstruction,
		"maximum_iterations":EIGEN_ITERATIONS});
	Ok((eig.eigenvectors, eig.eigenvalues, evidence))
}

/// A frame is numerical geometry only: it does not authenticate a neural checkpoint.
pub struct Frame {
	weights: DMatrix<f64>,
	gram: DMatrix<f64>,
	vectors: DMatrix<f64>,
	values: DVector<f64>,
	norm_squared: f64,
	pub evidence: Value,
}
pub struct Projection {
	pub directions: Vec<Matrix>,
	pub norm_gram: Vec<f64>,
	pub evidence: Value,
}
impl Frame {
	pub fn new(weights: &Matrix) -> Result<Self> {
		if !(1..=128).contains(&weights.rows) || !(weights.rows..=512).contains(&weights.cols) {
			return Err("full-row-rank rectangular profile bounds required".into());
		}
		let weights = matrix(weights)?;
		let gram = &weights * weights.transpose();
		finite(&gram)?;
		let norm_squared = weights.norm_squared();
		if !norm_squared.is_finite() || norm_squared <= 0.0 {
			return Err("positive finite factor norm required".into());
		}
		let (vectors, values, evidence) = eigensystem(gram.clone())?;
		Ok(Self {
			weights,
			gram,
			vectors,
			values,
			norm_squared,
			evidence,
		})
	}

	pub fn project(&self, directions: &[Matrix], remove_scale: bool) -> Result<Projection> {
		if directions.is_empty() || directions.len() > 16 {
			return Err("one to sixteen supplied directions required".into());
		}
		let deadline = Instant::now() + Duration::from_secs(30);
		let n = self.weights.nrows();
		let mut output = Vec::new();
		let mut matrices = Vec::new();
		let mut records = Vec::new();
		for direction in directions {
			if Instant::now() >= deadline {
				return Err("geometry projection deadline exceeded".into());
			}
			if direction.rows != n || direction.cols != self.weights.ncols() {
				return Err("direction and factor shape differ".into());
			}
			let original = matrix(direction)?;
			let original_norm = original.norm_squared();
			if !original_norm.is_finite() {
				return Err("direction squared norm overflow".into());
			}
			let cross = &original * self.weights.transpose();
			let desired = &cross + cross.transpose();
			finite(&desired)?;
			let desired_norm = desired.norm();
			if !desired_norm.is_finite() {
				return Err("differential norm overflow".into());
			}
			let mut coefficient = self.vectors.transpose() * &desired * &self.vectors;
			for i in 0..n {
				for j in 0..n {
					coefficient[(i, j)] /= self.values[i] + self.values[j];
				}
			}
			let mut symmetric = &self.vectors * coefficient * self.vectors.transpose();
			symmetric = 0.5 * (&symmetric + symmetric.transpose());
			let mut projected = &symmetric * &self.weights;
			finite(&projected)?;
			let scale = if remove_scale {
				projected.dot(&self.weights) / self.norm_squared
			} else {
				0.0
			};
			projected -= scale * &self.weights;
			finite(&projected)?;
			let removed = &original - &projected;
			let norm = projected.norm_squared();
			let orthogonal = projected.dot(&removed);
			let pythagorean = original_norm - norm - removed.norm_squared();
			let result_cross = &projected * self.weights.transpose();
			let differential_residual = (&result_cross + result_cross.transpose() - &desired
				+ (2.0 * scale) * &self.gram)
				.norm();
			let scale_residual = if remove_scale {
				projected.dot(&self.weights).abs()
			} else {
				0.0
			};
			let weight_adjoint = self.weights.transpose() * &projected;
			let horizontal_residual = (&weight_adjoint - weight_adjoint.transpose()).norm();
			let tolerance = 1e-9 * (1.0 + original_norm);
			let cross_tolerance = 1e-9 * (1.0 + original_norm.sqrt() * self.norm_squared.sqrt());
			if !norm.is_finite()
				|| !orthogonal.is_finite()
				|| !pythagorean.is_finite()
				|| !differential_residual.is_finite()
				|| !scale_residual.is_finite()
				|| !horizontal_residual.is_finite()
				|| !cross_tolerance.is_finite()
				|| norm > original_norm + tolerance
				|| orthogonal.abs() > tolerance
				|| pythagorean.abs() > tolerance
				|| differential_residual > 1e-9 * (1.0 + desired_norm)
				|| scale_residual > cross_tolerance
				|| horizontal_residual > cross_tolerance
			{
				return Err("gauge projection preservation or orthogonality check failed".into());
			}
			records.push(
				json!({"original_squared_norm":original_norm,"projected_squared_norm":norm,
				"removed_squared_norm":removed.norm_squared(),"orthogonality":orthogonal,
				"pythagorean_residual":pythagorean,"removed_scale_coefficient":scale,
				"gram_differential_residual":differential_residual,
				"scale_orthogonality_residual":scale_residual,"horizontal_residual":horizontal_residual}),
			);
			output.push(Matrix::new(n, self.weights.ncols(), row_major(&projected))?);
			matrices.push(projected);
		}
		let k = matrices.len();
		let mut norm_gram = vec![0.0; k * k];
		for i in 0..k {
			for j in 0..=i {
				let dot = matrices[i].dot(&matrices[j]);
				if !dot.is_finite() {
					return Err("nonfinite projected direction Gram".into());
				}
				norm_gram[i * k + j] = dot;
				norm_gram[j * k + i] = dot;
			}
		}
		Ok(Projection {
			directions: output,
			norm_gram,
			evidence: json!({
				"method":"minimum-Frobenius Gram lift, optionally orthogonal to common scale",
				"remove_scale":remove_scale,"factor_geometry":self.evidence,"directions":records,
				"model_forward_calls":0,"gradient_calls":0,"jvp_calls":0,
				"first_order_preservation":"conditional smooth real-valued cosine function",
				"finite_step_function_preservation":false,"checkpoint_identity_verified":false,
				"quality_or_global_optimality":false
			}),
		})
	}
}

/// Generalized norm ball in original coefficient coordinates, with no dropped eigendirections.
pub fn solve_projected_ball(
	norm_gram: &[f64],
	fisher: &[f64],
	gradient: &[f64],
	radius: f64,
) -> Result<(Vec<f64>, Value)> {
	let k = gradient.len();
	if k == 0
		|| k > 16
		|| norm_gram.len() != k * k
		|| fisher.len() != k * k
		|| !radius.is_finite()
		|| radius <= 0.0
		|| !(radius * radius).is_finite()
		|| radius * radius == 0.0
		|| norm_gram
			.iter()
			.chain(fisher)
			.chain(gradient)
			.any(|x| !x.is_finite())
	{
		return Err("bounded finite generalized quadratic required".into());
	}
	let b = DMatrix::from_row_slice(k, k, norm_gram);
	let f = DMatrix::from_row_slice(k, k, fisher);
	if (&f - f.transpose()).norm() > 1e-12 * (1.0 + f.norm()) {
		return Err("symmetric supplied Fisher required".into());
	}
	let (vectors, values, evidence) = eigensystem(b.clone())?;
	let diagonal = DVector::from_iterator(k, values.iter().map(|x| 1.0 / x.sqrt()));
	let whitening = vectors * DMatrix::from_diagonal(&diagonal);
	let g = DVector::from_column_slice(gradient);
	let transformed_gradient = whitening.transpose() * &g;
	let mut hessian = whitening.transpose() * &f * &whitening;
	for i in 0..k {
		hessian[(i, i)] += 0.002;
	}
	hessian = 0.5 * (&hessian + hessian.transpose());
	finite(&hessian)?;
	let (z, ball) = hepta_shared_cosine_compiler::solver::ball(
		&row_major(&hessian),
		transformed_gradient.as_slice(),
		radius,
	)?;
	let alpha = &whitening * DVector::from_column_slice(&z);
	let actual_norm_squared = alpha.dot(&(&b * &alpha));
	let multiplier = ball["radius_multiplier"]
		.as_f64()
		.ok_or("ball multiplier missing")?;
	let stationarity = (&f + (0.002 + multiplier) * &b) * &alpha + &g;
	let residual = stationarity.norm();
	if alpha.iter().any(|x| !x.is_finite())
		|| !actual_norm_squared.is_finite()
		|| actual_norm_squared < 0.0
		|| actual_norm_squared > radius * radius * (1.0 + 1e-10)
		|| !residual.is_finite()
		|| residual > 1e-8 * (1.0 + g.norm())
	{
		return Err("generalized quadratic residual or radius failed".into());
	}
	Ok((
		alpha.as_slice().to_vec(),
		json!({"norm_geometry":evidence,"whitened_ball":ball,
		"coefficient_norm_squared":actual_norm_squared,
		"original_coordinate_stationarity_norm":residual,
		"scope":"strictly positive local quadratic in supplied projected span",
		"nonlinear_quality_certified":false}),
	))
}

#[cfg(test)]
#[path = "geometry_tests.rs"]
mod geometry_tests;
