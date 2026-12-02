// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Public synthetic full-shape integration; no original checkpoint or quality claim.

use super::compile;
use crate::source::Data;
use hepta_shared_cosine_metric::metric::{Input, Matrix};
use hepta_shared_cosine_source_adapter::represented_norm_squares;
use serde_json::json;

fn sample(state: &mut u64) -> f64 {
	*state = state
		.wrapping_mul(6_364_136_223_846_793_005)
		.wrapping_add(1_442_695_040_888_963_407);
	f64::from(((*state >> 40) as f64 / 16_777_216.0 - 0.5) as f32)
}

fn features(n: usize, text: &Matrix, state: &mut u64) -> Matrix {
	let mut values = vec![0.0; n * 96];
	for i in 0..n {
		let y = i % 72;
		for j in 0..96 {
			values[i * 96 + j] = f64::from(
				(0.04 * sample(state)
					+ 0.7 * text.values[y * 96 + j]
					+ 0.6 * text.values[((y + 1) % 72) * 96 + j]) as f32,
			);
		}
	}
	Matrix::new(n, 96, values).unwrap()
}

fn fixture() -> Data {
	let mut state = 817_761_407_u64;
	let mut weights = vec![0.0; 96 * 256];
	for i in 0..96 {
		for j in 0..256 {
			let diagonal = if i == j { 0.6 } else { 0.0 };
			weights[i * 256 + j] = f64::from((diagonal + 0.04 * sample(&mut state)) as f32);
		}
	}
	let parent_bytes: Vec<u8> = weights
		.iter()
		.flat_map(|x| (*x as f32).to_le_bytes())
		.collect();
	let mut text = vec![0.0; 72 * 96];
	for i in 0..72 {
		for j in 0..96 {
			let diagonal = if i == j { 1.0 } else { 0.0 };
			text[i * 96 + j] = f64::from((diagonal + 0.04 * sample(&mut state)) as f32);
		}
	}
	let text = Matrix::new(72, 96, text).unwrap();
	let keys = features(4984, &text, &mut state);
	let dev_keys = features(1147, &text, &mut state);
	Data {
		seed: 0,
		parent_bytes,
		train: Input {
			weights: Matrix::new(96, 256, weights).unwrap(),
			keys,
			text,
			direction: Matrix::new(96, 256, vec![0.0; 96 * 256]).unwrap(),
			labels: (0..4984).map(|i| i % 72).collect(),
		},
		dev_keys,
		dev_labels: (0..1147).map(|i| i % 72).collect(),
		source_binding: json!({
			"synthetic_public_fixture": true,
			"original_source_authentication": false,
			"not_original_checkpoint_evidence": true
		}),
	}
}

// Independent factor-space forward: no Gram matrix or shared-kernel helper is used.
fn normalized_projection(input: &Matrix, weights: &[f64]) -> Vec<f64> {
	let mut output = vec![0.0; input.rows * 256];
	for i in 0..input.rows {
		for k in 0..96 {
			let feature = input.values[i * 96 + k];
			for j in 0..256 {
				output[i * 256 + j] += feature * weights[k * 256 + j];
			}
		}
		let row = &mut output[i * 256..(i + 1) * 256];
		let norm = row.iter().map(|x| x * x).sum::<f64>().sqrt();
		assert!(norm > 1e-12);
		for value in row {
			*value /= norm;
		}
	}
	output
}

#[test]
fn synthetic_full_compiler_matches_an_independent_factor_forward() {
	let data = fixture();
	let result = compile(&data).unwrap();
	assert_eq!(result.evidence["cost"]["target_ce_gradients"], 1);
	assert_eq!(result.evidence["cost"]["exact_two_sided_jvps"], 16);
	assert_eq!(result.evidence["cost"]["dev_score_contexts"], 4);
	assert_eq!(result.evidence["cost"]["held_score_contexts"], 0);
	assert_eq!(result.evidence["promotion"], false);
	assert!(result.evidence["selection"]["index"].as_u64().unwrap() > 0);
	let (update, base) = represented_norm_squares(&data.parent_bytes, &result.selected).unwrap();
	assert!(update * 25 <= base);
	let weights: Vec<f64> = result
		.selected
		.chunks_exact(4)
		.map(|bytes| f64::from(f32::from_le_bytes(bytes.try_into().unwrap())))
		.collect();
	let audio = normalized_projection(&data.dev_keys, &weights);
	let text = normalized_projection(&data.train.text, &weights);
	let mut maximum = 0.0_f64;
	for i in 0..1147 {
		for j in 0..72 {
			let score: f64 = (0..256)
				.map(|k| 12.0 * audio[i * 256 + k] * text[j * 256 + k])
				.sum();
			maximum = maximum.max((score - result.selected_dev_scores[i * 72 + j]).abs());
		}
	}
	assert!(maximum < 1e-9, "factor/quotient max error: {maximum}");
}
