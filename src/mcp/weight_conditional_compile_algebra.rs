// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Deterministic exact RREF and conditional moments in the reference order.

use anyhow::{ensure, Result};
use serde_json::{json, Value};

use super::exact::{Budget, Rational};

pub(super) type Matrix = Vec<Vec<Rational>>;

pub(super) fn rref(
	matrix: &Matrix,
	arithmetic: &mut Budget,
	pivot_limit: Option<usize>,
) -> Result<(Matrix, Vec<usize>)> {
	ensure!(
		!matrix.is_empty() && !matrix[0].is_empty(),
		"EMPTY_INTERNAL_MATRIX"
	);
	let mut result = matrix.clone();
	let rows = result.len();
	let width = result[0].len();
	ensure!(
		result.iter().all(|row| row.len() == width),
		"RAGGED_INTERNAL_MATRIX"
	);
	let limit = pivot_limit.unwrap_or(width);
	ensure!(limit <= width, "INTERNAL_PIVOT_LIMIT");
	let mut pivots = Vec::new();
	for column in 0..limit {
		arithmetic.check_deadline()?;
		let rank = pivots.len();
		let Some(pivot) = (rank..rows).find(|i| !result[*i][column].is_zero()) else {
			continue;
		};
		result.swap(rank, pivot);
		let scale = result[rank][column].clone();
		for value in &mut result[rank] {
			*value = arithmetic.div(value, &scale)?;
		}
		let pivot_row = result[rank].clone();
		for (i, row) in result.iter_mut().enumerate() {
			if i == rank {
				continue;
			}
			let scale = row[column].clone();
			if scale.is_zero() {
				continue;
			}
			for (value, basis) in row.iter_mut().zip(&pivot_row) {
				let product = arithmetic.mul(&scale, basis)?;
				*value = arithmetic.sub(value, &product)?;
			}
		}
		pivots.push(column);
		if pivots.len() == rows {
			break;
		}
	}
	Ok((result, pivots))
}

pub(super) fn rank(matrix: &Matrix, arithmetic: &mut Budget) -> Result<usize> {
	Ok(rref(matrix, arithmetic, None)?.1.len())
}

pub(super) fn center(
	matrix: &Matrix,
	probabilities: &[Rational],
	arithmetic: &mut Budget,
) -> Result<(Matrix, Vec<Rational>)> {
	let mut means = Vec::with_capacity(matrix[0].len());
	for column in 0..matrix[0].len() {
		let mut total = Rational::zero();
		for (p, row) in probabilities.iter().zip(matrix) {
			let product = arithmetic.mul(p, &row[column])?;
			total = arithmetic.add(&total, &product)?;
		}
		means.push(total);
	}
	let centered = matrix
		.iter()
		.map(|row| {
			row.iter()
				.zip(&means)
				.map(|(value, mean)| arithmetic.sub(value, mean))
				.collect()
		})
		.collect::<Result<Matrix>>()?;
	Ok((centered, means))
}

pub(super) fn observation_witnesses(matrix: &Matrix, cells: &[usize]) -> Vec<Value> {
	let mut reference: Vec<Option<usize>> = vec![None; cells.len()];
	let mut witnesses: Vec<Option<Value>> = vec![None; matrix[0].len()];
	for (atom, (row, cell)) in matrix.iter().zip(cells).enumerate() {
		let Some(first) = reference[*cell] else {
			reference[*cell] = Some(atom);
			continue;
		};
		for (column, (left, right)) in matrix[first].iter().zip(row).enumerate() {
			if left != right && witnesses[column].is_none() {
				witnesses[column] = Some(json!({
					"column": column, "cell": cell, "atoms": [first, atom],
					"values": [left.to_string(), right.to_string()]
				}));
			}
		}
	}
	witnesses.into_iter().flatten().collect()
}

pub(super) struct Moments {
	pub(super) covariance: Matrix,
	pub(super) cross: Matrix,
	pub(super) coefficient: Matrix,
	pub(super) residual: Matrix,
}

pub(super) fn normal_equations(
	drivers: &Matrix,
	target: &Matrix,
	probabilities: &[Rational],
	arithmetic: &mut Budget,
) -> Result<Moments> {
	let d = drivers[0].len();
	let k = target[0].len();
	let mut sigma = Vec::with_capacity(d);
	for a in 0..d {
		let mut values = Vec::with_capacity(d);
		for b in 0..d {
			let mut total = Rational::zero();
			for (p, row) in probabilities.iter().zip(drivers) {
				let inner = arithmetic.mul(&row[a], &row[b])?;
				let term = arithmetic.mul(p, &inner)?;
				total = arithmetic.add(&total, &term)?;
			}
			values.push(total);
		}
		sigma.push(values);
	}
	let mut cross = Vec::with_capacity(d);
	for a in 0..d {
		let mut values = Vec::with_capacity(k);
		for b in 0..k {
			let mut total = Rational::zero();
			for ((p, row), value) in probabilities.iter().zip(drivers).zip(target) {
				let inner = arithmetic.mul(&row[a], &value[b])?;
				let term = arithmetic.mul(p, &inner)?;
				total = arithmetic.add(&total, &term)?;
			}
			values.push(total);
		}
		cross.push(values);
	}
	let augmented = sigma
		.iter()
		.zip(&cross)
		.map(|(a, b)| a.iter().chain(b).cloned().collect())
		.collect();
	let (reduced, pivots) = rref(&augmented, arithmetic, Some(d))?;
	ensure!(
		pivots == (0..d).collect::<Vec<_>>(),
		"SINGULAR_CURRENT_PROFILE"
	);
	let coefficient: Matrix = reduced.iter().map(|row| row[d..].to_vec()).collect();
	let mut residual = Vec::with_capacity(target.len());
	for (row, value) in drivers.iter().zip(target) {
		let mut errors = Vec::with_capacity(k);
		for (j, entry) in value.iter().enumerate() {
			let mut total = Rational::zero();
			for a in 0..d {
				let term = arithmetic.mul(&row[a], &coefficient[a][j])?;
				total = arithmetic.add(&total, &term)?;
			}
			errors.push(arithmetic.sub(entry, &total)?);
		}
		residual.push(errors);
	}
	for a in 0..d {
		for j in 0..k {
			let mut total = Rational::zero();
			for ((p, row), error) in probabilities.iter().zip(drivers).zip(&residual) {
				let inner = arithmetic.mul(&row[a], &error[j])?;
				let term = arithmetic.mul(p, &inner)?;
				total = arithmetic.add(&total, &term)?;
			}
			ensure!(total.is_zero(), "INTERNAL_NONORTHOGONAL_RESIDUAL");
		}
	}
	for j in 0..k {
		let mut total = Rational::zero();
		for (p, row) in probabilities.iter().zip(&residual) {
			let term = arithmetic.mul(p, &row[j])?;
			total = arithmetic.add(&total, &term)?;
		}
		ensure!(total.is_zero(), "INTERNAL_NONCENTERED_RESIDUAL");
	}
	Ok(Moments {
		covariance: sigma,
		cross,
		coefficient,
		residual,
	})
}

pub(super) fn strings(matrix: &Matrix) -> Vec<Vec<String>> {
	matrix
		.iter()
		.map(|row| row.iter().map(ToString::to_string).collect())
		.collect()
}
