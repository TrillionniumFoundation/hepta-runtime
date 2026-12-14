// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Replay a fixed scorer on independently recomputed post-LayerNorm features.
use anyhow::{ensure, Result};
use hepta_weight_neuron::model::{self, Scorer, D};
use serde::Deserialize;
use std::{fs, io::Read, path::PathBuf};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
	base: PathBuf,
	base_sha256: String,
	adapter: PathBuf,
	adapter_sha256: String,
	input: PathBuf,
	input_sha256: String,
}
fn main() -> Result<()> {
	let mut text = String::new();
	std::io::stdin().take(16385).read_to_string(&mut text)?;
	ensure!(text.len() <= 16384, "forward request limit");
	let r: Request = serde_json::from_str(&text)?;
	let image = fs::read(&r.adapter)?;
	model::validate_image(&image, &r.adapter_sha256)?;
	let raw = fs::read(&r.input)?;
	ensure!(
		raw.len().is_multiple_of(7 * D * 4)
			&& (1..=2048).contains(&(raw.len() / (7 * D * 4)))
			&& model::digest(&raw) == r.input_sha256,
		"forward feature shape/identity"
	);
	let input = model::floats(&raw)?;
	let scorer = Scorer::capture(&r.base, &r.base_sha256)?;
	let hidden = scorer.hidden(&image, &input)?;
	let logits = scorer.forward(&image, &hidden)?;
	println!(
		"{}",
		serde_json::json!({"schema":"hepta.weight.neuron-forward.v1","base_sha256":scorer.sha,"adapter_sha256":r.adapter_sha256,"input_sha256":r.input_sha256,"upstream":"caller-supplied post-LayerNorm features","logits":logits})
	);
	Ok(())
}
