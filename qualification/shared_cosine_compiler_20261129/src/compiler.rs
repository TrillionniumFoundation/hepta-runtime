// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One derivative-assisted compiler, with all tied-head consumers in its local objective.

use crate::{selection, solver, source::Data};
use hepta_shared_cosine_metric::metric::{Matrix, Result, differential::Prepared};
use hepta_shared_cosine_source_adapter::sha256;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

pub struct Compilation {
	pub selected: Vec<u8>,
	pub gradient: Vec<f64>,
	pub delta: Vec<f64>,
	pub directions: Vec<Matrix>,
	pub selected_dev_scores: Vec<f64>,
	pub candidates: Vec<Vec<u8>>,
	pub evidence: Value,
}

pub(crate) fn check(deadline: Instant) -> Result<()> {
	if Instant::now() >= deadline {
		return Err("fixed compiler exceeded its cooperative compute deadline".into());
	}
	Ok(())
}

fn dot(a: &[f64], b: &[f64]) -> f64 {
	a.iter().zip(b).map(|(x, y)| x * y).sum()
}
fn quadratic(a: &[f64], h: &[f64]) -> f64 {
	let n = a.len();
	a.iter()
		.enumerate()
		.map(|(i, x)| x * dot(&h[i * n..(i + 1) * n], a))
		.sum()
}

/// Each covariance is averaged over its own task partition, matching the V4 loss.
fn fisher(
	probabilities: &Matrix,
	responses: &[Matrix],
	labels: &[usize],
	deadline: Instant,
) -> Result<(Vec<f64>, Vec<f64>, Vec<f64>)> {
	let n = labels.len();
	if probabilities.rows != n
		|| probabilities.cols != 72
		|| responses.len() != 16
		|| responses.iter().any(|j| j.rows != n || j.cols != 72)
	{
		return Err("fixed Fisher response shape differs".into());
	}
	let counts = [
		labels.iter().filter(|y| **y < 36).count(),
		labels.iter().filter(|y| **y >= 36).count(),
	];
	if counts.contains(&0) {
		return Err("both task partitions must be nonempty".into());
	}
	let mut means = vec![0.0; n * 16];
	let mut projected = vec![0.0; 16];
	for i in 0..n {
		check(deadline)?;
		let p = &probabilities.values[i * 72..(i + 1) * 72];
		for r in 0..16 {
			let j = &responses[r].values[i * 72..(i + 1) * 72];
			let mean = dot(p, j);
			means[i * 16 + r] = mean;
			if labels[i] < 36 {
				projected[r] += (mean - j[labels[i]]) / counts[0] as f64;
			}
		}
	}
	let mut new = vec![0.0; 16 * 16];
	let mut old = vec![0.0; 16 * 16];
	for r in 0..16 {
		for s in 0..=r {
			check(deadline)?;
			let mut totals = [0.0; 2];
			for i in 0..n {
				if i % 256 == 0 {
					check(deadline)?;
				}
				let p = &probabilities.values[i * 72..(i + 1) * 72];
				let jr = &responses[r].values[i * 72..(i + 1) * 72];
				let js = &responses[s].values[i * 72..(i + 1) * 72];
				let product: f64 = (0..72).map(|c| p[c] * jr[c] * js[c]).sum();
				totals[usize::from(labels[i] >= 36)] +=
					product - means[i * 16 + r] * means[i * 16 + s];
			}
			new[r * 16 + s] = totals[0] / counts[0] as f64;
			new[s * 16 + r] = new[r * 16 + s];
			old[r * 16 + s] = totals[1] / counts[1] as f64;
			old[s * 16 + r] = old[r * 16 + s];
		}
	}
	if new
		.iter()
		.chain(&old)
		.chain(&projected)
		.any(|x| !x.is_finite())
	{
		return Err("nonfinite projected objective".into());
	}
	Ok((new, old, projected))
}

/// The CLI constructs Data only through complete original-checkpoint and basis authentication.
/// This pure routine has no model-publication or production-session authority.
pub fn compile(data: &Data) -> Result<Compilation> {
	let start = Instant::now();
	let deadline = start + Duration::from_secs(60);
	if data.train.weights.rows != 96
		|| data.train.weights.cols != 256
		|| data.train.keys.rows != 4984
		|| data.train.keys.cols != 96
		|| data.train.text.rows != 72
		|| data.train.text.cols != 96
		|| data.dev_keys.rows != 1147
		|| data.dev_keys.cols != 96
	{
		return Err("fixed original compiler profile differs".into());
	}
	let mut context = Prepared::new(&data.train)?;
	let probabilities = context.probabilities().clone();
	let gradient = context.target_ce_gradient(36)?;
	check(deadline)?;
	let (directions, svd_evidence) = solver::directions(&gradient)?;
	check(deadline)?;
	let projected_gradient: Vec<f64> = directions
		.iter()
		.map(|direction| dot(&direction.values, &gradient.values))
		.collect();
	let mut responses = Vec::with_capacity(16);
	for direction in &directions {
		check(deadline)?;
		let mut jvp = context.weight_jvp(direction)?;
		for row in jvp.values.chunks_exact_mut(72) {
			let mean = row.iter().sum::<f64>() / 72.0;
			for value in row {
				*value -= mean;
			}
		}
		responses.push(jvp);
	}
	let (new_fisher, old_fisher, jvp_gradient) =
		fisher(&probabilities, &responses, &data.train.labels, deadline)?;
	let difference: Vec<f64> = projected_gradient
		.iter()
		.zip(&jvp_gradient)
		.map(|(a, b)| a - b)
		.collect();
	let relative = dot(&difference, &difference).sqrt()
		/ dot(&projected_gradient, &projected_gradient)
			.sqrt()
			.max(1e-12);
	if !relative.is_finite() || relative > 0.01 {
		return Err("JVP and exact source-gradient contraction exceed the declared 1% gate".into());
	}
	let mut hessian: Vec<f64> = new_fisher
		.iter()
		.zip(&old_fisher)
		.map(|(a, b)| a + b)
		.collect();
	for i in 0..16 {
		hessian[i * 16 + i] += 0.002;
	}
	let radius = 0.2 * dot(&data.train.weights.values, &data.train.weights.values).sqrt();
	check(deadline)?;
	let (alpha, ball_evidence) = solver::ball(&hessian, &projected_gradient, radius)?;
	check(deadline)?;
	let mut delta = vec![0.0; 96 * 256];
	for (coefficient, direction) in alpha.iter().zip(&directions) {
		for (value, q) in delta.iter_mut().zip(&direction.values) {
			*value += coefficient * q;
		}
	}
	if delta.iter().any(|x| !x.is_finite()) {
		return Err("nonfinite compiled delta".into());
	}
	let actual_delta_norm = dot(&delta, &delta).sqrt();
	if actual_delta_norm > radius * (1.0 + 1e-10) {
		return Err("orthonormal-subspace factor norm exceeded its trust ball".into());
	}
	let selected = selection::choose(data, &delta, deadline)?;
	check(deadline)?;
	let consumed = context.consumed();
	if consumed != (1, 16) {
		return Err("fixed derivative accounting differs".into());
	}
	let evidence = json!({
		"schema":"hepta.native-objective-compiler.research.v1",
		"seed":data.seed,"source":data.source_binding,
		"function":{"profile":"shared96x256-cosine72-beta12","beta":12.0,
			"shared_audio_text_factor":true,"normalization_epsilon":1e-12,
			"near_zero_norm":"abstain","arithmetic":"FP64 quotient of stored F32 inputs"},
		"method":"one-analytic-gradient-rank16-exact-JVP-objective-matched-ball",
		"gradient_free":false,"network_autograd":false,"optimizer_updates":0,
		"objective":"target CE + retained parent-distribution KL + .001 times squared weight delta",
		"target_partition":"label < 36","retained_partition":"label >= 36",
		"basis":svd_evidence,"ball":ball_evidence,
		"alpha":alpha,"projected_gradient":projected_gradient,"jvp_gradient":jvp_gradient,
		"gradient_contraction_relative_l2":relative,
		"new_fisher":new_fisher,"old_fisher":old_fisher,"local_hessian":hessian,
		"predicted_target_nll_delta":dot(&projected_gradient,&alpha)+0.5*quadratic(&alpha,&new_fisher),
		"predicted_retained_kl":0.5*quadratic(&alpha,&old_fisher),
		"predicted_objective_delta":dot(&projected_gradient,&alpha)+0.5*quadratic(&alpha,&hessian),
		"unrounded_delta_norm":actual_delta_norm,"selection":selected.evidence,
		"candidate_sha256":sha256(&selected.selected),
		"cost":{"train_score_contexts":1,"target_ce_gradients":consumed.0,"exact_two_sided_jvps":consumed.1,
			"svd":1,"symmetric_eigensolves":1,"dev_score_contexts":4,"held_score_contexts":0,
			"optimizer_updates":0,"encoder_forwards":0},
		"cooperative_compute_seconds":start.elapsed().as_secs_f64(),
		"promotion":false,"fresh_holdout_evidence":false,"ndu_global_optimum":false
	});
	Ok(Compilation {
		selected: selected.selected,
		gradient: gradient.values,
		delta,
		directions,
		selected_dev_scores: selected.selected_scores,
		candidates: selected.candidates,
		evidence,
	})
}

#[cfg(test)]
#[path = "compiler_tests.rs"]
mod tests;
