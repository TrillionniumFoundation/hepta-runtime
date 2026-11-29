// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use hepta_shared_cosine_metric::metric::{Input, evaluate};

fn m(rows: usize, cols: usize, values: &[f64]) -> Matrix {
	Matrix::new(rows, cols, values.to_vec()).expect("finite fixture")
}
fn w() -> Matrix {
	m(2, 3, &[1., 0., 0., 0., 2., 0.])
}
fn dot(a: &[f64], b: &[f64]) -> f64 {
	a.iter().zip(b).map(|(x, y)| x * y).sum()
}
fn close(a: &[f64], b: &[f64], tol: f64) {
	assert_eq!(a.len(), b.len());
	for (x, y) in a.iter().zip(b) {
		assert!((x - y).abs() <= tol, "{x} versus {y}");
	}
}

#[test]
fn independently_solved_lyapunov_and_scale_example() {
	let frame = Frame::new(&w()).expect("frame");
	let d = m(2, 3, &[0.2, 0.3, 0.4, -0.1, 0.5, 0.6]);
	let horizontal = frame
		.project(std::slice::from_ref(&d), false)
		.expect("horizontal");
	close(
		&horizontal.directions[0].values,
		&[0.2, 0.2, 0., 0.1, 0.5, 0.],
		1e-13,
	);
	assert!((horizontal.norm_gram[0] - 0.34).abs() < 1e-13);
	let quotient = frame.project(&[d], true).expect("quotient");
	close(
		&quotient.directions[0].values,
		&[-0.04, 0.2, 0., 0.1, 0.02, 0.],
		1e-13,
	);
	assert!((quotient.norm_gram[0] - 0.052).abs() < 1e-13);
}

#[test]
fn full_known_null_directions_are_removed() {
	let weights = w();
	let frame = Frame::new(&weights).expect("frame");
	// W Omega for a skew Omega, including motion into the unused third factor column.
	let rotation = m(2, 3, &[0., 1., 0.5, -2., 0., 0.5]);
	let projected = frame.project(&[rotation, weights], true).expect("gauges");
	for d in projected.directions {
		assert!(dot(&d.values, &d.values) < 1e-26);
	}
}

#[test]
fn projection_is_idempotent_self_adjoint_and_contractive() {
	let frame = Frame::new(&w()).expect("frame");
	let a = m(2, 3, &[0.7, -0.3, 0.1, 0.4, -0.8, 0.2]);
	let b = m(2, 3, &[-0.2, 0.6, -0.5, 0.3, 0.1, -0.9]);
	for scale in [false, true] {
		let p = frame
			.project(&[a.clone(), b.clone()], scale)
			.expect("first");
		let pp = frame.project(&p.directions, scale).expect("second");
		for (x, y) in p.directions.iter().zip(pp.directions) {
			close(&x.values, &y.values, 1e-13);
		}
		assert!(
			(dot(&p.directions[0].values, &b.values) - dot(&a.values, &p.directions[1].values))
				.abs() < 1e-13
		);
		assert!(p.norm_gram[0] <= dot(&a.values, &a.values) + 1e-13);
		assert!(p.norm_gram[3] <= dot(&b.values, &b.values) + 1e-13);
	}
}

#[test]
fn full_two_sided_score_jvp_is_preserved_on_public_fixture() {
	let weights = w();
	let direction = m(2, 3, &[0.2, 0.3, 0.4, -0.1, 0.5, 0.6]);
	let p = Frame::new(&weights)
		.expect("frame")
		.project(std::slice::from_ref(&direction), true)
		.expect("projection");
	let input = |d: Matrix| Input {
		weights: weights.clone(),
		direction: d,
		keys: m(3, 2, &[1., 2., 2., -1., -1., 0.25]),
		text: m(3, 2, &[1., 0., 0., 1., 1., 1.]),
		labels: vec![0, 2, 1],
	};
	let original = evaluate(&input(direction)).expect("original differential");
	let quotient = evaluate(&input(p.directions[0].clone())).expect("quotient differential");
	close(
		&original.score_jvp.values,
		&quotient.score_jvp.values,
		1e-11,
	);
	assert!(original.score_jvp.values.iter().any(|x| x.abs() > 0.01));
}

#[test]
fn singular_or_ill_conditioned_factor_refuses_without_rank_repair() {
	assert!(Frame::new(&m(2, 3, &[1., 0., 0., 2., 0., 0.])).is_err());
	assert!(Frame::new(&m(2, 3, &[1., 0., 0., 0., 1e-6, 0.])).is_err());
	assert!(Frame::new(&m(3, 2, &[1., 0., 0., 1., 1., 1.])).is_err());
	let changed = Matrix {
		rows: 2,
		cols: 3,
		values: vec![f64::NAN; 6],
	};
	assert!(Frame::new(&changed).is_err());
}

#[test]
fn one_dimensional_generalized_ball_matches_closed_form() {
	// min -2a + (3 + 0.002*4)*a^2/2, subject 4a^2 <= 0.25.
	let (alpha, _) = solve_projected_ball(&[4.], &[3.], &[-2.], 0.5).expect("ball");
	assert!((alpha[0] - 0.25).abs() < 1e-12);
}

#[test]
fn projected_span_dominates_original_local_surrogate() {
	let frame = Frame::new(&w()).expect("frame");
	let directions = [
		m(2, 3, &[0., 1., 0., 0., 0., 0.]),
		m(2, 3, &[1., 0., 0., 0., 0., 0.]),
	];
	let projection = frame.project(&directions, true).expect("projection");
	close(&projection.norm_gram, &[0.8, 0., 0., 0.8], 1e-13);
	let f = [2., 0.3, 0.3, 1.];
	let g = [-0.4, 0.7];
	let h = [2.002, 0.3, 0.3, 1.002];
	let (old, _) = hepta_shared_cosine_compiler::solver::ball(&h, &g, 0.5).expect("old ball");
	let (new, _) = solve_projected_ball(&projection.norm_gram, &f, &g, 0.5).expect("new ball");
	let objective = |a: &[f64], b: &[f64]| {
		dot(&g, a)
			+ 0.5 * (a[0] * (f[0] * a[0] + f[1] * a[1]) + a[1] * (f[2] * a[0] + f[3] * a[1]))
			+ 0.001 * (a[0] * (b[0] * a[0] + b[1] * a[1]) + a[1] * (b[2] * a[0] + b[3] * a[1]))
	};
	let identity = [1., 0., 0., 1.];
	assert!(objective(&new, &projection.norm_gram) <= objective(&old, &identity) + 1e-12);
	assert!(0.8 * dot(&new, &new) <= 0.25 + 1e-12);
	assert!(objective(&old, &projection.norm_gram) <= objective(&old, &identity) + 1e-12);
	// Independent angular scan on the two-dimensional generalized-ball boundary.
	for index in 0..4096 {
		let theta = std::f64::consts::TAU * index as f64 / 4096.;
		let a = [
			0.5 / 0.8_f64.sqrt() * theta.cos(),
			0.5 / 0.8_f64.sqrt() * theta.sin(),
		];
		assert!(
			objective(&new, &projection.norm_gram) <= objective(&a, &projection.norm_gram) + 1e-10
		);
	}
}

#[test]
fn invalid_generalized_geometry_is_not_silently_regularized() {
	assert!(solve_projected_ball(&[0.], &[1.], &[1.], 1.).is_err());
	assert!(solve_projected_ball(&[-1.], &[1.], &[1.], 1.).is_err());
	assert!(solve_projected_ball(&[1., 1., 1., 1.], &[1., 0., 0., 1.], &[1., 1.], 1.).is_err());
	assert!(solve_projected_ball(&[1.], &[1.], &[1.], 1e308).is_err());
	assert!(solve_projected_ball(&[1.], &[1.], &[1.], f64::NAN).is_err());
}
