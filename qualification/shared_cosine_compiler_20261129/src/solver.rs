// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Library SVD and a bounded spectral solve of an SPD quadratic on a Euclidean ball.

use hepta_shared_cosine_metric::metric::{Matrix, Result};
use nalgebra::{
	DMatrix, DVector,
	linalg::{SVD, SymmetricEigen},
};
use serde_json::{Value, json};

pub fn directions(gradient: &Matrix) -> Result<(Vec<Matrix>, Value)> {
	if gradient.rows != 96
		|| gradient.cols != 256
		|| gradient.values.len() != 96 * 256
		|| gradient.values.iter().any(|x| !x.is_finite())
	{
		return Err("fixed gradient shape or finite domain differs".into());
	}
	let matrix = DMatrix::from_row_slice(96, 256, &gradient.values);
	let norm = matrix.norm();
	if !norm.is_finite() || norm == 0.0 {
		return Err("nonzero finite source gradient required".into());
	}
	let svd = SVD::try_new(matrix.clone(), true, true, f64::EPSILON, 50_000)
		.ok_or("bounded nalgebra SVD did not converge")?;
	let u = svd.u.ok_or("SVD left vectors absent")?;
	let vt = svd.v_t.ok_or("SVD right vectors absent")?;
	let singular = svd.singular_values;
	if singular.len() != 96
		|| singular.iter().any(|x| !x.is_finite() || *x < 0.0)
		|| singular.as_slice().windows(2).any(|w| w[0] < w[1])
	{
		return Err("ordered SVD spectrum differs".into());
	}
	let reconstruction = &u * DMatrix::from_diagonal(&singular) * &vt;
	let residual = (&reconstruction - &matrix).norm() / norm;
	if !residual.is_finite() || residual > 1e-10 {
		return Err("SVD source reconstruction residual exceeded".into());
	}
	let mut basis = Vec::new();
	for r in 0..16 {
		let mut values = vec![0.0; 96 * 256];
		for i in 0..96 {
			for j in 0..256 {
				values[i * 256 + j] = u[(i, r)] * vt[(r, j)];
			}
		}
		basis.push(Matrix::new(96, 256, values)?);
	}
	let mut orthogonality = 0.0_f64;
	for i in 0..16 {
		for j in 0..16 {
			let dot: f64 = basis[i]
				.values
				.iter()
				.zip(&basis[j].values)
				.map(|(a, b)| a * b)
				.sum();
			orthogonality = orthogonality.max((dot - if i == j { 1.0 } else { 0.0 }).abs());
		}
	}
	if orthogonality > 1e-10 {
		return Err("SVD rank-one directions are not orthonormal".into());
	}
	let energy: f64 = singular.iter().map(|s| s * s).sum();
	let retained: f64 = singular.iter().take(16).map(|s| s * s).sum();
	Ok((
		basis,
		json!({
			"backend":"nalgebra 0.34.1 SVD::try_new","maximum_iterations":50000,
			"singular_values":singular.as_slice(),"gradient_energy_retained":retained/energy,
			"reconstruction_relative_l2":residual,"basis_max_orthogonality_error":orthogonality
		}),
	))
}

pub fn ball(hessian: &[f64], gradient: &[f64], radius: f64) -> Result<(Vec<f64>, Value)> {
	let n = gradient.len();
	if n == 0
		|| n > 16
		|| hessian.len() != n * n
		|| !radius.is_finite()
		|| radius <= 0.0
		|| hessian.iter().chain(gradient).any(|x| !x.is_finite())
	{
		return Err("bounded SPD ball dimensions or finite domain differs".into());
	}
	for i in 0..n {
		for j in 0..n {
			if (hessian[i * n + j] - hessian[j * n + i]).abs() > 1e-12 {
				return Err("local Hessian must be symmetric".into());
			}
		}
	}
	let h = DMatrix::from_row_slice(n, n, hessian);
	let g = DVector::from_column_slice(gradient);
	let eig = SymmetricEigen::try_new(h.clone(), f64::EPSILON, 50_000)
		.ok_or("bounded symmetric eigensolver did not converge")?;
	if eig.eigenvalues.iter().any(|x| !x.is_finite() || *x <= 0.0) {
		return Err("local objective is not strictly positive definite".into());
	}
	let transformed = eig.eigenvectors.transpose() * &g;
	let alpha = |multiplier: f64| -> DVector<f64> {
		let values = DVector::from_iterator(
			n,
			(0..n).map(|i| -transformed[i] / (eig.eigenvalues[i] + multiplier)),
		);
		&eig.eigenvectors * values
	};
	let mut result = alpha(0.0);
	let mut multiplier = 0.0;
	let mut bracketing = 0;
	let mut bisections = 0;
	if result.norm() > radius {
		let (mut lo, mut hi) = (0.0, 1.0);
		while alpha(hi).norm() > radius {
			hi *= 2.0;
			bracketing += 1;
			if hi > 2.0_f64.powi(60) {
				return Err("radius multiplier failed to bracket".into());
			}
		}
		for _ in 0..56 {
			let mid = 0.5 * (lo + hi);
			if alpha(mid).norm() > radius {
				lo = mid;
			} else {
				hi = mid;
			}
			bisections += 1;
		}
		multiplier = hi;
		result = alpha(multiplier);
	}
	let stationarity = &h * &result + &g + multiplier * &result;
	let residual = stationarity.iter().fold(0.0_f64, |m, x| m.max(x.abs()));
	let norm = result.norm();
	let complementarity = multiplier * (result.dot(&result) - radius * radius);
	if result.iter().any(|x| !x.is_finite())
		|| norm > radius * (1.0 + 1e-12)
		|| residual > 1e-9 * (1.0 + g.norm())
		|| complementarity.abs() > 1e-9 * (1.0 + radius * radius)
	{
		return Err("local ball KKT or feasibility check failed".into());
	}
	let mut spectrum = eig.eigenvalues.as_slice().to_vec();
	spectrum.sort_by(f64::total_cmp);
	Ok((
		result.as_slice().to_vec(),
		json!({
			"radius_multiplier":multiplier,"radius":radius,"norm":norm,
			"stationarity_max_abs":residual,"complementarity":complementarity,
			"local_hessian_eigenvalues":spectrum,"bracketing_doublings":bracketing,
			"dual_bisections":bisections,"optimality_scope":"SPD local quadratic on the declared 16-dimensional ball"
		}),
	))
}

#[cfg(test)]
#[path = "solver_tests.rs"]
mod tests;
