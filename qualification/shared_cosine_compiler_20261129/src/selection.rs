// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Four fixed dev choices, exact final-F32 admission, and unchanged retention-first selection.

use crate::{compiler::check, source::Data};
use hepta_shared_cosine_metric::metric::{Input, Matrix, Result, scores_only};
use hepta_shared_cosine_source_adapter::{represented_norm_squares, sha256};
use serde_json::{Value, json};
use std::time::Instant;

#[derive(Clone)]
struct Metrics {
	new_nll: f64,
	old_nll: f64,
	old_top1: f64,
	value: Value,
}
fn measure(scores: &[f64], labels: &[usize]) -> Result<Metrics> {
	if scores.len() != labels.len() * 72 {
		return Err("dev score extent differs".into());
	}
	let (mut loss, mut correct, mut count) = ([0.0; 3], [0_usize; 3], [0_usize; 3]);
	for (i, row) in scores.chunks_exact(72).enumerate() {
		let label = labels[i];
		if label >= 72 || row.iter().any(|x| !x.is_finite()) {
			return Err("dev score domain differs".into());
		}
		let mut best = 0;
		for j in 1..72 {
			if row[j] > row[best] {
				best = j;
			}
		}
		let maximum = row[best];
		let normalizer: f64 = row.iter().map(|x| (x - maximum).exp()).sum();
		let nll = maximum + normalizer.ln() - row[label];
		for group in [usize::from(label >= 36), 2] {
			loss[group] += nll;
			correct[group] += usize::from(best == label);
			count[group] += 1;
		}
	}
	if count.contains(&0) {
		return Err("both dev task partitions are required".into());
	}
	let mut objects = Vec::new();
	for group in 0..3 {
		loss[group] /= count[group] as f64;
		objects.push(
			json!({"nll":loss[group],"top1":correct[group] as f64/count[group] as f64,"n":count[group]}),
		);
	}
	Ok(Metrics {
		new_nll: loss[0],
		old_nll: loss[1],
		old_top1: correct[1] as f64 / count[1] as f64,
		value: json!({"new":objects[0],"old":objects[1],"all":objects[2]}),
	})
}
fn retained(value: &Metrics, parent: &Metrics) -> bool {
	value.old_nll <= parent.old_nll + 0.10 + 1e-12
		&& value.old_top1 >= parent.old_top1 - 0.02 - 1e-12
}
fn represented(data: &Data, delta: &[f64], scale: f64) -> Result<(Vec<u8>, f64, usize)> {
	let mut factor = scale;
	for correction in 0..=8 {
		let mut bytes = Vec::with_capacity(96 * 256 * 4);
		for (parent, change) in data.train.weights.values.iter().zip(delta) {
			let value = (parent + factor * change) as f32;
			if !value.is_finite() {
				return Err("candidate F32 rounding is nonfinite".into());
			}
			bytes.extend_from_slice(&value.to_le_bytes());
		}
		let (update, base) = represented_norm_squares(&data.parent_bytes, &bytes)?;
		if update * 25 <= base {
			return Ok((bytes, factor, correction));
		}
		factor *= 1.0 - 2.0_f64.powi(-20);
	}
	Err("candidate exceeds exact radius after eight inward corrections".into())
}

pub struct Selection {
	pub selected: Vec<u8>,
	pub selected_scores: Vec<f64>,
	pub candidates: Vec<Vec<u8>>,
	pub evidence: Value,
}

pub fn choose(data: &Data, delta: &[f64], deadline: Instant) -> Result<Selection> {
	if delta.len() != 96 * 256 || delta.iter().any(|x| !x.is_finite()) {
		return Err("fixed finite compiler delta required".into());
	}
	let mut bytes_all = Vec::new();
	let mut scores_all = Vec::new();
	let mut measurements = Vec::new();
	let mut norms = Vec::new();
	let mut records = Vec::new();
	let names = ["keep", "scale0.25", "scale0.5", "scale1"];
	for (index, scale) in [0.0, 0.25, 0.5, 1.0].into_iter().enumerate() {
		check(deadline)?;
		let (bytes, factor, corrections) = if index == 0 {
			(data.parent_bytes.clone(), 0.0, 0)
		} else {
			represented(data, delta, scale)?
		};
		let values = bytes
			.chunks_exact(4)
			.map(|b| {
				Ok(f64::from(f32::from_le_bytes(
					b.try_into().map_err(|_| "F32 extent")?,
				)))
			})
			.collect::<Result<Vec<_>>>()?;
		let norm = values
			.iter()
			.zip(&data.train.weights.values)
			.map(|(a, b)| (a - b) * (a - b))
			.sum::<f64>()
			.sqrt();
		let input = Input {
			weights: Matrix::new(96, 256, values)?,
			keys: data.dev_keys.clone(),
			text: data.train.text.clone(),
			direction: data.train.direction.clone(),
			labels: data.dev_labels.clone(),
		};
		let (_, scores) = scores_only(&input)?;
		check(deadline)?;
		let observed = measure(&scores.values, &data.dev_labels)?;
		let parent = if index == 0 {
			&observed
		} else {
			&measurements[0]
		};
		let retention = retained(&observed, parent);
		let quality = retention && observed.new_nll <= parent.new_nll - 0.10 + 1e-12;
		records.push(json!({
			"index":index,"name":names[index],"requested_scale":scale,"represented_scale":factor,
			"inward_corrections":corrections,"exact_radius_pass":true,"norm":norm,
			"candidate_sha256":sha256(&bytes),"metrics":observed.value,
			"retention_pass":retention,"quality_pass":quality
		}));
		norms.push(norm);
		bytes_all.push(bytes);
		scores_all.push(scores.values);
		measurements.push(observed);
	}
	let winner = (0..4)
		.filter(|i| retained(&measurements[*i], &measurements[0]))
		.min_by(|a, b| {
			measurements[*a]
				.new_nll
				.total_cmp(&measurements[*b].new_nll)
				.then(norms[*a].total_cmp(&norms[*b]))
				.then(a.cmp(b))
		})
		.ok_or("no retained fixed dev alternative")?;
	Ok(Selection {
		selected: bytes_all[winner].clone(),
		selected_scores: scores_all[winner].clone(),
		candidates: bytes_all,
		evidence: json!({
			"index":winner,"name":names[winner],"candidates":records,
			"parent":measurements[0].value,"dev_score_contexts":4,
			"parent_keep_context_reused":true,"held_used_for_selection":false
		}),
	})
}
