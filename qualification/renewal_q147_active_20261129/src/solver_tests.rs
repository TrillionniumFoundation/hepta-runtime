// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Independent KKT witnesses, small primal oracle and bounded refusal controls.

use crate::dependency::exact_dependency;
use crate::solver::solve_with_limits;
use crate::{Limits, Work, dot, solve};
use nalgebra::{DMatrix, DVector};

fn kkt(a: &[f64], b: &[f64], n: usize, expected: &[f64]) -> Work {
	let mut work = Work::default();
	let result = solve(a, b, n, &mut work, &mut || Ok(())).unwrap();
	for (&actual, &target) in result.point.iter().zip(expected) {
		assert!(
			(actual - target).abs() <= 1e-9 + 1e-8 * target.abs(),
			"{actual} != {target}"
		);
	}
	assert!(result.multipliers.iter().all(|v| *v >= 0.0));
	let mut stationary = vec![0.0; n];
	let mut complementarity = 0.0;
	for ((row, rhs), lambda) in a.chunks_exact(n).zip(b).zip(&result.multipliers) {
		let residual = dot(row, &result.point) - rhs;
		assert!(residual >= -1e-10);
		complementarity += lambda * residual;
		for (v, coefficient) in stationary.iter_mut().zip(row) {
			*v += coefficient * lambda;
		}
	}
	for (actual, expected) in result.point.iter().zip(stationary) {
		assert!((actual - expected).abs() <= 1e-10);
	}
	assert!(complementarity.abs() <= 1e-8);
	work
}

#[test]
fn interior_and_independent_faces() {
	kkt(&[1.0, 0.0, 0.0, 1.0], &[-1.0, -1.0], 2, &[0.0, 0.0]);
	kkt(&[1.0, 0.0, 0.0, 1.0], &[1.0, 2.0], 2, &[1.0, 2.0]);
}

#[test]
fn oblique_duplicate_and_scaled_rows() {
	kkt(
		&[1.0, 1.0, 2.0, 2.0, -1.0, 0.0],
		&[1.0, 2.0, -2.0],
		2,
		&[0.5, 0.5],
	);
}

#[test]
fn deletion_preserves_pending_multiplier_and_proves_dependence() {
	let work = kkt(
		&[0.0, 1.0, 1.0, 0.1, -1.0, 0.1],
		&[1.0, 0.95, 0.95],
		2,
		&[0.0, 9.5],
	);
	assert!(work.count("active_row_deletions") > 0);
	assert!(work.count("exact_dependencies_proved") > 0);
}

fn primal_oracle(a: &[f64], b: &[f64], n: usize) -> Vec<f64> {
	let m = b.len();
	let mut best: Option<(f64, Vec<f64>)> = None;
	for mask in 0_usize..(1 << m) {
		let indices: Vec<usize> = (0..m).filter(|i| mask & (1 << i) != 0).collect();
		if indices.len() > n {
			continue;
		}
		let point = if indices.is_empty() {
			vec![0.0; n]
		} else {
			let rows = DMatrix::from_fn(indices.len(), n, |i, j| a[indices[i] * n + j]);
			let rhs = DVector::from_iterator(indices.len(), indices.iter().map(|&i| b[i]));
			let Some(lambda) = (&rows * rows.transpose()).lu().solve(&rhs) else {
				continue;
			};
			if lambda.iter().any(|v| *v < -1e-9) {
				continue;
			}
			(rows.transpose() * lambda).as_slice().to_vec()
		};
		if a.chunks_exact(n)
			.zip(b)
			.any(|(row, rhs)| dot(row, &point) < rhs - 1e-9)
		{
			continue;
		}
		let cost = dot(&point, &point);
		if best.as_ref().is_none_or(|(old, _)| cost < *old) {
			best = Some((cost, point));
		}
	}
	best.expect("constructed feasible system").1
}

#[test]
fn twelve_independent_dyadic_kkt_oracle_cases() {
	for k in 1..=12 {
		let p = k as f64 / 4.0;
		let a = [
			1.0, p, 0.0, -p, 1.0, 1.0, 1.0, 0.0, -1.0, 0.0, -1.0, 1.0, -1.0, -1.0, 0.0, 1.0, 1.0,
			1.0,
		];
		let point: Vec<f64> = (0..3).map(|j| a[j] * 0.25 + a[3 + j] * 0.5).collect();
		let b: Vec<f64> = a
			.chunks_exact(3)
			.enumerate()
			.map(|(i, row)| dot(row, &point) - if i < 2 { 0.0 } else { (i - 1) as f64 })
			.collect();
		let expected = primal_oracle(&a, &b, 3);
		kkt(&a, &b, 3, &expected);
	}
}

#[test]
fn inconsistency_is_abstention_not_infeasibility_claim() {
	let mut work = Work::default();
	let error = solve(&[1.0, -1.0], &[1.0, 1.0], 1, &mut work, &mut || Ok(())).unwrap_err();
	assert!(error.contains("infeasibility is not certified"));
	assert!(work.refusal.is_some());
}

#[test]
fn near_dependence_is_not_exact_dependence() {
	let mut work = Work::default();
	assert!(
		exact_dependency(
			&[&[1.0, 0.0]],
			&[1.0, 1e-14],
			&mut work,
			Limits::default(),
			&mut || Ok(())
		)
		.is_err()
	);
	assert_eq!(work.count("exact_dependencies_proved"), 0);
}

#[test]
fn rational_input_and_normalization_caps_are_counted() {
	for bits in [2, 3] {
		let mut work = Work::default();
		let limits = Limits {
			rational_bits: bits,
			..Limits::default()
		};
		let error = exact_dependency(&[&[0.75, 0.0]], &[3.5, 0.0], &mut work, limits, &mut || {
			Ok(())
		})
		.unwrap_err();
		assert!(error.contains("rational bit cap"));
		assert!(work.count("exact_dependency_bit_checks") > 0);
		if bits == 3 {
			assert!(work.count("exact_dependency_rational_ops") > 0);
		}
	}
}

#[test]
fn objective_overflow_retains_finite_json_trace() {
	let mut work = Work::default();
	let error = solve(&[1.0], &[1e200], 1, &mut work, &mut || Ok(())).unwrap_err();
	assert!(error.contains("nonfinite objective"));
	assert_eq!(work.count("global_constraint_scans"), 2);
	assert_eq!(work.trace.len(), 1);
	serde_json::to_string(&work.as_json()).unwrap();
}

#[test]
fn invalid_inputs_and_scan_cap_refuse() {
	for (a, b, n) in [
		(vec![0.0], vec![1.0], 1),
		(vec![f64::NAN], vec![1.0], 1),
		(vec![1.0], vec![f64::INFINITY], 1),
		(vec![1.0], vec![1.0], 2),
		(vec![], vec![], 0),
	] {
		assert!(solve(&a, &b, n, &mut Work::default(), &mut || Ok(())).is_err());
	}
	let mut work = Work::default();
	let limits = Limits {
		scans: 1,
		..Limits::default()
	};
	assert!(
		solve_with_limits(
			&[1.0, 0.0, 0.0, 1.0],
			&[1.0, 2.0],
			2,
			&mut work,
			&mut || Ok(()),
			limits
		)
		.unwrap_err()
		.contains("scan cap")
	);
	assert_eq!(work.count("global_constraint_scans"), 1);
}

#[test]
fn interruption_retains_attempted_scan() {
	let mut calls = 0;
	let mut budget = || {
		calls += 1;
		if calls >= 3 {
			Err("control deadline".into())
		} else {
			Ok(())
		}
	};
	let mut work = Work::default();
	assert!(
		solve(
			&[1.0, 0.0, 0.0, 1.0],
			&[1.0, 1.0],
			2,
			&mut work,
			&mut budget
		)
		.is_err()
	);
	assert_eq!(work.count("global_constraint_scans"), 1);
	assert_eq!(work.trace.len(), 1);
	assert_eq!(work.count("active_pivots"), 0);
}

#[test]
fn reused_ledgers_cannot_extend_budgets() {
	let mut work = Work::default();
	solve(&[1.0], &[-1.0], 1, &mut work, &mut || Ok(())).unwrap();
	assert!(
		solve(&[1.0], &[1.0], 1, &mut work, &mut || Ok(()))
			.unwrap_err()
			.contains("fresh work ledger")
	);
}
