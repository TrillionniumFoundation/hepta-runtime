// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed cached-prefix projection of both AV and all 72 text rows with one head.
//! No filesystem authority, training, candidate search or parameter publication.

use hepta_avtext_lookup_text_research as base_kernel;

pub type Result<T> = std::result::Result<T, String>;

#[path = "weight_artifact_avtext_head_metrics.rs"]
pub mod metrics;
#[path = "weight_artifact_avtext_head_profile.rs"]
pub mod profile;

pub const LINEAR_SCALAR_PRODUCTS: u64 = 107_483_136;
pub const UNIT_SQUARE_PRODUCTS: u64 = 647_680;
pub const SCORE_SCALES: u64 = 176_976;

pub fn digest(raw: &[u8]) -> String {
	base_kernel::digest::hex(&base_kernel::digest::sha256(raw))
}

pub fn source_identity() -> String {
	let dependency = base_kernel::source_identity();
	let bytes = [
		include_bytes!("weight_artifact_avtext_head_kernel.rs").as_slice(),
		include_bytes!("weight_artifact_avtext_head_profile.rs").as_slice(),
		include_bytes!("weight_artifact_avtext_head_metrics.rs").as_slice(),
		dependency.as_bytes(),
	]
	.concat();
	digest(&bytes)
}

pub fn decode_f32(raw: &[u8]) -> Result<Vec<f32>> {
	if !raw.len().is_multiple_of(4) {
		return Err("F32 extent".into());
	}
	let values = raw
		.chunks_exact(4)
		.map(|v| f32::from_le_bytes([v[0], v[1], v[2], v[3]]))
		.collect::<Vec<_>>();
	if values.iter().any(|v| !v.is_finite()) {
		return Err("nonfinite fixed numeric input".into());
	}
	Ok(values)
}

pub fn encode_f32(values: &[f32]) -> Result<Vec<u8>> {
	if values.iter().any(|v| !v.is_finite()) {
		return Err("nonfinite fixed numeric output".into());
	}
	Ok(values.iter().flat_map(|v| v.to_le_bytes()).collect())
}

pub fn normalize_f32(values: &[f32], width: usize) -> Result<Vec<f32>> {
	if width == 0 || !values.len().is_multiple_of(width) || values.iter().any(|v| !v.is_finite()) {
		return Err("finite normalization dimensions".into());
	}
	let mut normalized = Vec::with_capacity(values.len());
	for row in values.chunks_exact(width) {
		let mut square_sum = 0.0f32;
		for value in row {
			// Separate F32 multiply and add, matching the existing scalar evaluator.
			square_sum += *value * *value;
		}
		let denominator = square_sum.sqrt().max(1e-12f32);
		if !denominator.is_finite() {
			return Err("nonfinite normalization denominator".into());
		}
		normalized.extend(row.iter().map(|value| *value / denominator));
	}
	if normalized.iter().any(|v| !v.is_finite()) {
		return Err("nonfinite normalized output".into());
	}
	Ok(normalized)
}

fn project(values: &[f32], head: &[f32]) -> Result<Vec<f32>> {
	let projected =
		base_kernel::evaluator::linear_raw(values, head, None, profile::WIDTH, profile::EMBED)?;
	normalize_f32(&projected, profile::EMBED)
}

fn similarity(queries: &[f32], text: &[f32]) -> Result<Vec<f32>> {
	let mut scores = base_kernel::evaluator::linear_raw(
		queries,
		text,
		None,
		profile::EMBED,
		profile::TEXT_ROWS,
	)?;
	for score in &mut scores {
		*score *= 12.0f32;
	}
	if scores.iter().any(|v| !v.is_finite()) {
		return Err("nonfinite scaled similarity".into());
	}
	Ok(scores)
}

pub struct Output {
	pub score_bytes: Vec<u8>,
	pub dev: metrics::Evaluation,
	pub held: metrics::Evaluation,
	pub selected: bool,
}

/// Authenticated finite inputs. Fields stay private, so Runtime callers cannot
/// construct an arbitrary cohort under this profile.
pub struct Bound {
	head: Vec<f32>,
	text: Vec<f32>,
	dev: Vec<f32>,
	held: Vec<f32>,
	dev_labels: Vec<u8>,
	held_labels: Vec<u8>,
	dev_reference: Vec<f32>,
	held_reference: Vec<f32>,
	selected: bool,
}

/// Complete hashing and F32 input decoding occur before the dispatch clock gate.
/// This function performs no projection, similarity or metric evaluation.
pub fn bind(raw: &[u8], head: &[f32], selected: bool) -> Result<Bound> {
	let packet = profile::validate(raw)?;
	let expected = if selected {
		profile::SELECTED_HEAD_SHA
	} else {
		profile::PARENT_HEAD_SHA
	};
	let head_bytes = encode_f32(head)?;
	if head_bytes.len() != profile::HEAD_BYTES || digest(&head_bytes) != expected {
		return Err("actual projection head differs from the fixed selected role".into());
	}
	Ok(Bound {
		head: head.to_vec(),
		text: decode_f32(packet.text)?,
		dev: decode_f32(packet.dev)?,
		held: decode_f32(packet.held)?,
		dev_labels: packet.dev_labels.to_vec(),
		held_labels: packet.held_labels.to_vec(),
		dev_reference: decode_f32(if selected {
			packet.dev_selected
		} else {
			packet.dev_parent
		})?,
		held_reference: decode_f32(if selected {
			packet.held_selected
		} else {
			packet.held_parent
		})?,
		selected,
	})
}

/// The sole scientific entry point. The original dispatch clock is checked after
/// complete Bound creation and immediately before this call. A phase cannot replay.
pub fn evaluate(input: &Bound) -> Result<Output> {
	let text = project(&input.text, &input.head)?;
	let dev = similarity(&project(&input.dev, &input.head)?, &text)?;
	let held = similarity(&project(&input.held, &input.head)?, &text)?;
	let dev_evaluation = metrics::observe(
		&dev,
		&input.dev_labels,
		&input.dev_reference,
		profile::DEV_ROWS,
		if input.selected {
			metrics::DEV_SELECTED
		} else {
			metrics::DEV_PARENT
		},
		84,
	)?;
	let held_evaluation = metrics::observe(
		&held,
		&input.held_labels,
		&input.held_reference,
		profile::HELD_ROWS,
		if input.selected {
			metrics::HELD_SELECTED
		} else {
			metrics::HELD_PARENT
		},
		96,
	)?;
	let mut score_bytes = encode_f32(&dev)?;
	score_bytes.extend_from_slice(&encode_f32(&held)?);
	if score_bytes.len() != profile::SCORE_BYTES {
		return Err("complete score output extent".into());
	}
	Ok(Output {
		score_bytes,
		dev: dev_evaluation,
		held: held_evaluation,
		selected: input.selected,
	})
}

#[cfg(test)]
#[path = "weight_artifact_avtext_head_kernel_tests.rs"]
mod tests;
