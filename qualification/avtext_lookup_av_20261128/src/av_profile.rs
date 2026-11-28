// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Closed twelve-row original audiovisual input and historical normalizer.

use crate::digest::{hex, sha256};
use crate::profile::{Result, TICKS, TOKEN_SHA};

pub const AV_ROWS: usize = 12;
pub const IMAGE_WIDTH: usize = 784;
pub const AUDIO_WIDTH: usize = 64;
pub const INPUT_BYTES: usize = 151_344;

pub struct Input {
	pub images: Vec<u8>,
	pub audio: Vec<f32>,
	pub mean: Vec<f32>,
	pub std: Vec<f32>,
}

pub fn normalize_pixels(images: &[u8]) -> Vec<f32> {
	images
		.iter()
		.map(|value| f32::from(*value) / 127.5_f32 - 1.0_f32)
		.collect()
}

pub fn normalize_audio(audio: &[f32], mean: &[f32], std: &[f32]) -> Result<Vec<f32>> {
	if mean.len() != AUDIO_WIDTH
		|| std.len() != AUDIO_WIDTH
		|| !audio.len().is_multiple_of(AUDIO_WIDTH)
		|| audio.iter().chain(mean).chain(std).any(|v| !v.is_finite())
		|| std.iter().any(|v| *v < 0.01_f32)
	{
		return Err("audio normalization dimensions/finite/historical floor".to_string());
	}
	let result = audio
		.iter()
		.enumerate()
		.map(|(i, value)| (*value - mean[i % AUDIO_WIDTH]) / std[i % AUDIO_WIDTH])
		.collect::<Vec<_>>();
	if result.iter().any(|v| !v.is_finite()) {
		return Err("normalized audio nonfinite".to_string());
	}
	Ok(result)
}

fn words(raw: &[u8]) -> Vec<f32> {
	raw.chunks_exact(4)
		.map(|b| f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
		.collect()
}

pub fn decode(raw: &[u8]) -> Result<Input> {
	if raw.len() != INPUT_BYTES || raw.get(..8) != Some(b"AVINPUT1") {
		return Err("AV fixed packet magic/length".to_string());
	}
	let dimensions = [
		1_u32,
		AV_ROWS as u32,
		TICKS as u32,
		28,
		28,
		AUDIO_WIDTH as u32,
	];
	for (i, expected) in dimensions.iter().enumerate() {
		let j = 8 + i * 4;
		if u32::from_le_bytes([raw[j], raw[j + 1], raw[j + 2], raw[j + 3]]) != *expected {
			return Err("AV fixed dimensions".to_string());
		}
	}
	for (i, expected) in [
		"18423277257e2e487521d83a8c116bc7cf5599411f4ff769e569bd849beae6ad",
		"0ee3e3d2b1bf021f307e81272d6e0b61dd442eb0ef383ade1a4d98db7dc02aed",
		"c4a94148bb1b2943eb1da748f5dc10115e16c73cb1f88cd8ae94bd7b46997aae",
		TOKEN_SHA,
	]
	.iter()
	.enumerate()
	{
		if hex(&raw[32 + i * 32..64 + i * 32]) != *expected {
			return Err("AV original data/subset/selection/token identity".to_string());
		}
	}
	let mut offset = 160;
	let mut parts = Vec::new();
	for (size, expected) in [
		(
			112_896,
			"6f49c88d853b4e3167535dcbc1ba2a5b3773b0d26cd5079793e7054bad07129d",
		),
		(
			36_864,
			"c403285541a944b591b3617129755a8949bf26f9878519957d6743fdf6038690",
		),
		(
			256,
			"c51a7d18df6a4dc45cb12b6d9f9d426dfa52bf3030c1d36e2c32df401d81c51a",
		),
		(
			256,
			"54f157ecf688aa71c858b0af912fe5791ed8e8c00b9a4236f10f576723032f49",
		),
		(
			96,
			"050c2dc8b15aed56e9c916843de569d6310417217fab9b500858c929e2a38094",
		),
		(
			96,
			"5664ee91a9289943f6b968bac7b7d35ad321fe7c6ff70cc91c8d20139c9c6afe",
		),
		(
			720,
			"6ec3f66c359b7f48b1da03137bc1b33d7cab076ec7052470791653b195eb5d4b",
		),
	] {
		let part = &raw[offset..offset + size];
		if hex(&sha256(part)) != expected {
			return Err("AV actual input array identity".to_string());
		}
		parts.push(part);
		offset += size;
	}
	if offset != raw.len() {
		return Err("AV trailing bytes".to_string());
	}
	let result = Input {
		images: parts[0].to_vec(),
		audio: words(parts[1]),
		mean: words(parts[2]),
		std: words(parts[3]),
	};
	if result
		.audio
		.iter()
		.chain(&result.mean)
		.chain(&result.std)
		.any(|v| !v.is_finite())
		|| result.std.iter().any(|v| *v < 0.01_f32)
	{
		return Err("AV decoded finite normalizer gate".to_string());
	}
	Ok(result)
}

#[cfg(test)]
#[path = "av_profile_tests.rs"]
mod av_profile_tests;
