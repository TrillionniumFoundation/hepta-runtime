// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit F32 scoring statistics for the original stage-four label-edit task.
//! The original double-log-softmax RLS statistic is deliberately not used here.

use super::Result;

pub const GROUP_NAMES: [&str; 3] = ["current", "past", "protected"];
pub const LOGIT_TOLERANCE: f64 = 0.00002;
pub const METRIC_TOLERANCE: f64 = 0.000002;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Group {
	pub n: usize,
	pub correct: usize,
	pub nll: f32,
	pub top1: f32,
}

#[derive(Clone, Debug)]
pub struct Evaluation {
	pub rows: usize,
	pub excluded_future_rows: usize,
	pub groups: [Group; 3],
	pub max_logit_error: f64,
	pub argmax_mismatches: usize,
	pub max_metric_error: f64,
	pub expected_count_match: bool,
	pub passed: bool,
}

const fn group(n: usize, correct: usize, nll: f32, top1: f32) -> Group {
	Group {
		n,
		correct,
		nll,
		top1,
	}
}

// These are the exact original F32-derived values from the sealed V2 records.
// Parent/selected logits are authenticated separately and compared in full.
pub const DEV_PARENT: [Group; 3] = [
	group(
		83,
		6,
		f32::from_bits(0x409a2598),
		f32::from_bits(0x3d940c56),
	),
	group(
		476,
		25,
		f32::from_bits(0x408fcef5),
		f32::from_bits(0x3d572045),
	),
	group(
		504,
		127,
		f32::from_bits(0x4034fa65),
		f32::from_bits(0x3e810410),
	),
];
pub const DEV_SELECTED: [Group; 3] = [
	group(
		83,
		9,
		f32::from_bits(0x408bc741),
		f32::from_bits(0x3dde1282),
	),
	group(
		476,
		29,
		f32::from_bits(0x40800134),
		f32::from_bits(0x3d798bd5),
	),
	group(
		504,
		118,
		f32::from_bits(0x4038b673),
		f32::from_bits(0x3e6fbefc),
	),
];
pub const HELD_PARENT: [Group; 3] = [
	group(
		96,
		10,
		f32::from_bits(0x40b57398),
		f32::from_bits(0x3dd55555),
	),
	group(
		544,
		37,
		f32::from_bits(0x409443fe),
		f32::from_bits(0x3d8b4b4b),
	),
	group(
		575,
		105,
		f32::from_bits(0x40582074),
		f32::from_bits(0x3e3afdc6),
	),
];
pub const HELD_SELECTED: [Group; 3] = [
	group(
		96,
		9,
		f32::from_bits(0x40a70850),
		f32::from_bits(0x3dc00000),
	),
	group(
		544,
		40,
		f32::from_bits(0x4083e140),
		f32::from_bits(0x3d969697),
	),
	group(
		575,
		102,
		f32::from_bits(0x405a3f08),
		f32::from_bits(0x3e35a611),
	),
];

/// Adjacent pairwise F32 additions preserve the original input order and avoid an
/// F64 replacement for the original F32 statistic. Backend parity is empirical.
pub fn sum_f32(values: &[f32]) -> Result<f32> {
	if values.is_empty() || values.iter().any(|x| !x.is_finite()) {
		return Err("finite nonempty F32 reduction required".into());
	}
	let mut current = values.to_vec();
	while current.len() > 1 {
		let next = current
			.chunks(2)
			.map(|v| if v.len() == 2 { v[0] + v[1] } else { v[0] })
			.collect::<Vec<_>>();
		if next.iter().any(|x| !x.is_finite()) {
			return Err("nonfinite F32 reduction".into());
		}
		current = next;
	}
	Ok(current[0])
}

pub fn first_argmax(row: &[f32]) -> Result<usize> {
	if row.is_empty() || row.iter().any(|x| !x.is_finite()) {
		return Err("finite nonempty argmax required".into());
	}
	let mut best = 0;
	for index in 1..row.len() {
		if row[index] > row[best] {
			best = index;
		}
	}
	Ok(best)
}

pub fn target_and_group(label: i64) -> Result<(usize, Option<usize>)> {
	if !(0..72).contains(&label) {
		return Err("original 72-class label extent".into());
	}
	let task = label / 6;
	let target = if task <= 4 {
		6 * task + (label % 6 + 1) % 6
	} else {
		label
	};
	let group = if task == 4 {
		Some(0)
	} else if task < 4 {
		Some(1)
	} else if task >= 6 {
		Some(2)
	} else {
		None
	};
	Ok((target as usize, group))
}

pub fn cross_entropy_f32(row: &[f32], target: usize) -> Result<f32> {
	if target >= row.len() {
		return Err("target outside score row".into());
	}
	let maximum = row[first_argmax(row)?];
	let exp = row
		.iter()
		.map(|value| (*value - maximum).exp())
		.collect::<Vec<_>>();
	let total = sum_f32(&exp)?;
	let log_total = total.ln();
	let shifted_target = row[target] - maximum;
	let loss = -(shifted_target - log_total);
	if !loss.is_finite() || total <= 0.0 {
		return Err("nonfinite F32 cross entropy".into());
	}
	Ok(loss)
}

pub fn observe(
	scores: &[f32],
	labels: &[u8],
	original_scores: &[f32],
	rows: usize,
	expected: [Group; 3],
	excluded_rows: usize,
) -> Result<Evaluation> {
	if scores.len() != rows * 72
		|| original_scores.len() != scores.len()
		|| labels.len() != rows * 8
	{
		return Err("complete fixed score or label extent".into());
	}
	let mut losses: [Vec<f32>; 3] = std::array::from_fn(|_| Vec::new());
	let mut correct = [0usize; 3];
	let mut excluded = 0usize;
	let mut max_logit_error = 0.0f64;
	let mut argmax_mismatches = 0usize;
	for (index, (row, reference)) in scores
		.chunks_exact(72)
		.zip(original_scores.chunks_exact(72))
		.enumerate()
	{
		let predicted = first_argmax(row)?;
		argmax_mismatches += usize::from(predicted != first_argmax(reference)?);
		for (value, target) in row.iter().zip(reference) {
			max_logit_error = max_logit_error.max((f64::from(*value) - f64::from(*target)).abs());
		}
		let word: [u8; 8] = labels[index * 8..index * 8 + 8]
			.try_into()
			.map_err(|_| "label extent")?;
		let (target, selected_group) = target_and_group(i64::from_le_bytes(word))?;
		if let Some(group) = selected_group {
			losses[group].push(cross_entropy_f32(row, target)?);
			correct[group] += usize::from(predicted == target);
		} else {
			excluded += 1;
		}
	}
	let mut groups = [group(0, 0, 0.0, 0.0); 3];
	let mut max_metric_error = 0.0f64;
	let mut counts_match = excluded == excluded_rows;
	for index in 0..3 {
		let count = losses[index].len();
		if count == 0 {
			return Err("fixed quality group is empty".into());
		}
		let nll = sum_f32(&losses[index])? / count as f32;
		let top1 = correct[index] as f32 / count as f32;
		groups[index] = group(count, correct[index], nll, top1);
		counts_match &= count == expected[index].n && correct[index] == expected[index].correct;
		max_metric_error =
			max_metric_error.max((f64::from(nll) - f64::from(expected[index].nll)).abs());
		max_metric_error =
			max_metric_error.max((f64::from(top1) - f64::from(expected[index].top1)).abs());
	}
	Ok(Evaluation {
		rows,
		excluded_future_rows: excluded,
		groups,
		max_logit_error,
		argmax_mismatches,
		max_metric_error,
		expected_count_match: counts_match,
		passed: max_logit_error <= LOGIT_TOLERANCE
			&& argmax_mismatches == 0
			&& max_metric_error <= METRIC_TOLERANCE
			&& counts_match,
	})
}
