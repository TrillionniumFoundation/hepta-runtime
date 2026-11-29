// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Independent finite differences exercise both tied branches and differential accounting.

use super::Prepared;
use crate::metric::{Input, Matrix, scores_only};

fn fixture() -> Input {
	Input {
		weights: Matrix::new(2, 3, vec![0.8, -0.2, 0.4, 0.1, 0.7, -0.3]).unwrap(),
		keys: Matrix::new(4, 2, vec![0.2, 0.8, 0.9, -0.4, -0.5, 0.6, 0.7, 0.2]).unwrap(),
		text: Matrix::new(3, 2, vec![0.3, 0.7, -0.8, 0.2, 0.9, -0.1]).unwrap(),
		direction: Matrix::new(2, 3, vec![0.1, 0.3, -0.4, 0.2, -0.1, 0.25]).unwrap(),
		labels: vec![0, 2, 1, 2],
	}
}
fn loss(input: &Input, scores: &Matrix) -> f64 {
	let mut sum = 0.0;
	let mut count = 0;
	for (i, row) in scores.values.chunks_exact(3).enumerate() {
		if input.labels[i] < 2 {
			let maximum = row.iter().copied().fold(f64::NEG_INFINITY, f64::max);
			sum += maximum + row.iter().map(|x| (x - maximum).exp()).sum::<f64>().ln()
				- row[input.labels[i]];
			count += 1;
		}
	}
	sum / count as f64
}
#[test]
fn tied_target_gradient_and_jvp_match_independent_centered_differences() {
	let input = fixture();
	let mut context = Prepared::new(&input).unwrap();
	let gradient = context.target_ce_gradient(2).unwrap();
	let jvp = context.weight_jvp(&input.direction).unwrap();
	let mut values = Vec::new();
	for step in [-1e-5, 1e-5] {
		let mut perturbed = fixture();
		for (w, d) in perturbed
			.weights
			.values
			.iter_mut()
			.zip(&input.direction.values)
		{
			*w += step * d;
		}
		let (_, score) = scores_only(&perturbed).unwrap();
		values.push((loss(&perturbed, &score), score));
	}
	let expected = (values[1].0 - values[0].0) / 2e-5;
	let actual: f64 = gradient
		.values
		.iter()
		.zip(&input.direction.values)
		.map(|(g, d)| g * d)
		.sum();
	assert!((expected - actual).abs() < 1e-7);
	for (index, derivative) in jvp.values.iter().enumerate() {
		let numeric = (values[1].1.values[index] - values[0].1.values[index]) / 2e-5;
		assert!((numeric - derivative).abs() < 1e-7);
	}
	assert_eq!(context.consumed(), (1, 1));
	assert!(context.target_ce_gradient(2).is_err());
	for _ in 1..16 {
		context.weight_jvp(&input.direction).unwrap();
	}
	assert!(context.weight_jvp(&input.direction).is_err());
	assert_eq!(context.consumed(), (1, 16));
}
