// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Original audiovisual front, shared encoder, and joint twelve-by-72 scores.

use crate::av_profile::{
	normalize_audio, normalize_pixels, Input, AUDIO_WIDTH, AV_ROWS, IMAGE_WIDTH,
};
use crate::evaluator::{encode_front, linear_raw, text_front, Counts, Forward, Graph};
use crate::profile::{Model, Result, ROWS, TICKS, WIDTH};

pub struct JointForward {
	pub encoded: Forward,
	pub scores: Vec<f32>,
	pub front: Vec<f32>,
	pub normalized_audio: Vec<f32>,
	pub normalized_pixels: Vec<f32>,
}

pub fn joint_scores(embedding: &[f32]) -> Result<Vec<f32>> {
	if embedding.len() != (AV_ROWS + ROWS) * 256 || embedding.iter().any(|v| !v.is_finite()) {
		return Err("joint embedding dimensions/finite values".to_string());
	}
	// Linear rows are the 72 text vectors; outputs remain in fixed text order.
	let mut scores = linear_raw(
		&embedding[..AV_ROWS * 256],
		&embedding[AV_ROWS * 256..],
		None,
		256,
		ROWS,
	)?;
	for score in &mut scores {
		*score *= 12.0_f32;
	}
	if scores.iter().any(|v| !v.is_finite()) {
		return Err("nonfinite joint scores".to_string());
	}
	Ok(scores)
}

pub fn forward_joint(
	model: &Model,
	input: &Input,
	tokens: &[usize],
	graph: Graph,
	trace: bool,
	counts: &mut Counts,
) -> Result<JointForward> {
	model.validate()?;
	if input.images.len() != AV_ROWS * TICKS * IMAGE_WIDTH
		|| input.audio.len() != AV_ROWS * TICKS * AUDIO_WIDTH
	{
		return Err("fixed audiovisual front dimensions".to_string());
	}
	let pixels = normalize_pixels(&input.images);
	let audio = normalize_audio(&input.audio, &input.mean, &input.std)?;
	counts.linear_products += 1;
	let face = linear_raw(
		&pixels,
		model.tensor("face.weight")?,
		Some(model.tensor("face.bias")?),
		IMAGE_WIDTH,
		WIDTH,
	)?;
	counts.linear_products += 1;
	let sound = linear_raw(
		&audio,
		model.tensor("sound.weight")?,
		Some(model.tensor("sound.bias")?),
		AUDIO_WIDTH,
		WIDTH,
	)?;
	let position = model.tensor("position")?;
	let type_code = model.tensor("type_code")?;
	let mut front = Vec::with_capacity((AV_ROWS + ROWS) * TICKS * WIDTH);
	for i in 0..face.len() {
		// Preserve face + sound + position + type0 as three separate F32 additions.
		front.push(((face[i] + sound[i]) + position[i % (TICKS * WIDTH)]) + type_code[i % WIDTH]);
	}
	front.extend(text_front(model, tokens)?);
	let saved_front = if trace { front.clone() } else { Vec::new() };
	let encoded = encode_front(model, front, AV_ROWS + ROWS, graph, trace, counts)?;
	counts.score_products += 1;
	let scores = joint_scores(&encoded.embedding)?;
	Ok(JointForward {
		encoded,
		scores,
		front: saved_front,
		normalized_audio: if trace { audio } else { Vec::new() },
		normalized_pixels: if trace { pixels } else { Vec::new() },
	})
}

#[cfg(test)]
#[path = "av_evaluator_tests.rs"]
mod av_evaluator_tests;
