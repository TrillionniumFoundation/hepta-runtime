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

//! Native hidden state from admitted complete model weights and fixed X85.
//! No supplied hidden activations or reference preactivations enter this kernel.
//! The enclosing transaction establishes and rechecks the qualified numeric
//! profile. Supplied features have an integrity binding, not a provenance proof.

use anyhow::{ensure, Result};

pub(crate) const PROFILE: &str = "hepta.renewal.native-full-hidden-fixed-x85.v1";
pub(crate) const MAX_ROWS: usize = crate::forward::MAX_STATES;
const WIDTH: usize = 85;
const HIDDEN: usize = 48;
const WORD_LIMIT: f64 = 8192.0;

// Arithmetic transcription from the qualified allgen batch.rs, SHA-256
// dfd26be133bd01c4173ecc48770274b28f496f89af58b8e42a3500e09f25f6a2.
// Keep each product, lane update, tree addition, remainder and final +0 in
// its original order. In particular, do not replace this with iterator.sum,
// a BLAS dot product, fused multiply-accumulate or an unordered reduction.
fn sum_fixed<const N: usize>(products: &[f64; N]) -> f64 {
	debug_assert!((8..=128).contains(&N));
	let bulk = N - N % 8;
	let mut lanes = [0.; 8];
	lanes.copy_from_slice(&products[..8]);
	for chunk in products[8..bulk].chunks_exact(8) {
		for (sum, value) in lanes.iter_mut().zip(chunk) {
			*sum += value;
		}
	}
	let mut result = ((lanes[0] + lanes[1]) + (lanes[2] + lanes[3]))
		+ ((lanes[4] + lanes[5]) + (lanes[6] + lanes[7]));
	for value in &products[bulk..] {
		result += value;
	}
	0. + result
}

fn finite_bounded(value: f64) -> bool {
	value.is_finite() && value.abs() <= WORD_LIMIT
}

/// Called only inside the established native transaction numeric profile.
/// All dimensions and every input word are admitted before the first forward.
pub(crate) fn evaluate_hidden(
	w1: &[Vec<f64>],
	b1: &[f64],
	features: &[[f64; WIDTH]],
) -> Result<Vec<[f64; HIDDEN + 1]>> {
	ensure!(
		w1.len() == HIDDEN && w1.iter().all(|row| row.len() == WIDTH) && b1.len() == HIDDEN,
		"complete 48x85 hidden weights and 48 biases required"
	);
	ensure!(
		!features.is_empty()
			&& features.len() <= MAX_ROWS
			&& features.iter().all(|row| row.len() == WIDTH),
		"complete bounded X85 rows required"
	);
	ensure!(
		w1.iter().flatten().chain(b1).all(|&v| finite_bounded(v))
			&& features.iter().flatten().all(|&v| finite_bounded(v)),
		"finite bounded full-network words and features required"
	);
	let mut rows = Vec::with_capacity(features.len());
	for input in features {
		let mut hidden = [0.; HIDDEN + 1];
		for (neuron, (weights, bias)) in w1.iter().zip(b1).enumerate() {
			let products: [f64; WIDTH] = std::array::from_fn(|i| weights[i] * input[i]);
			let z = sum_fixed(&products) + bias;
			ensure!(z.is_finite(), "nonfinite hidden preactivation");
			let record = hepta_numpy_tanh_compat::evaluate_finite(z).map_err(anyhow::Error::msg)?;
			let value = f64::from_bits(record.fused);
			ensure!(
				value.is_finite() && value.abs() <= 1.,
				"finite bounded compatible hidden value required"
			);
			hidden[neuron] = value;
		}
		hidden[HIDDEN] = 1.;
		rows.push(hidden);
	}
	Ok(rows)
}
