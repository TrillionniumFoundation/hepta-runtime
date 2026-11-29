// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact stored-binary64 dependence proof with explicit rational-size bounds.

use crate::{Limits, Work};
use num_rational::BigRational;
use num_traits::{ToPrimitive, Zero};

fn checked(
	value: BigRational,
	work: &mut Work,
	limits: Limits,
	budget: &mut impl FnMut() -> Result<(), String>,
) -> Result<BigRational, String> {
	budget()?;
	work.charge("exact_dependency_bit_checks", 1);
	if value.numer().bits().max(value.denom().bits()) > limits.rational_bits {
		return Err("dependent-row rational bit cap".into());
	}
	Ok(value)
}

pub(crate) fn exact_dependency(
	rows: &[&[f64]],
	row: &[f64],
	work: &mut Work,
	limits: Limits,
	budget: &mut impl FnMut() -> Result<(), String>,
) -> Result<Vec<f64>, String> {
	let count = rows.len();
	let dimension = row.len();
	if count > limits.exact_support || count > dimension {
		return Err("dependent-row exact fallback support cap".into());
	}
	work.charge("exact_dependency_attempts", 1);
	let mut table = Vec::with_capacity(dimension);
	for (i, value) in row.iter().enumerate() {
		let mut line = Vec::with_capacity(count + 1);
		for input in rows.iter().map(|r| r[i]).chain(std::iter::once(*value)) {
			let exact = BigRational::from_float(input).ok_or("nonfinite exact-dependency input")?;
			line.push(checked(exact, work, limits, budget)?);
		}
		table.push(line);
	}
	for column in 0..count {
		budget()?;
		let pivot = (column..dimension)
			.find(|&i| !table[i][column].is_zero())
			.ok_or("active independence failed exact dependency check")?;
		table.swap(column, pivot);
		let scale = table[column][column].clone();
		for value in &mut table[column] {
			work.charge("exact_dependency_rational_ops", 1);
			*value = checked(&*value / &scale, work, limits, budget)?;
		}
		let normalized = table[column].clone();
		for (i, line) in table.iter_mut().enumerate() {
			budget()?;
			if i == column || line[column].is_zero() {
				continue;
			}
			let scale = line[column].clone();
			for (value, pivot_value) in line.iter_mut().zip(&normalized) {
				work.charge("exact_dependency_rational_ops", 1);
				let product = checked(&scale * pivot_value, work, limits, budget)?;
				work.charge("exact_dependency_rational_ops", 1);
				*value = checked(&*value - product, work, limits, budget)?;
			}
		}
	}
	if table[count..]
		.iter()
		.any(|line| line.iter().any(|v| !v.is_zero()))
	{
		return Err("small numerical residual is not exact row dependence".into());
	}
	let result: Vec<f64> = table[..count]
		.iter()
		.map(|line| {
			line[count]
				.to_f64()
				.filter(|v| v.is_finite())
				.ok_or_else(|| "nonfinite exact-dependency coefficients".into())
		})
		.collect::<Result<_, String>>()?;
	work.charge("exact_dependencies_proved", 1);
	Ok(result)
}
