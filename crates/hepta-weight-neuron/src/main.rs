// Copyright 2026 Muvon Un Limited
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

//! Bound, replay or build the fixed native offline neuron analysis.
use anyhow::{ensure, Result};
use hepta_weight_neuron::{analyze, Identities};
use serde::Deserialize;
use std::{
	fs::{self, File, OpenOptions},
	io::{Read, Write},
	path::PathBuf,
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
	base: PathBuf,
	adapter: PathBuf,
	panel: PathBuf,
	identities: Identities,
	output: PathBuf,
}
fn main() -> Result<()> {
	let mut text = String::new();
	std::io::stdin().take(16385).read_to_string(&mut text)?;
	ensure!(text.len() <= 16384, "request size");
	let r: Request = serde_json::from_str(&text)?;
	ensure!(!r.output.exists(), "output must be absent");
	let source = fs::read(&r.adapter)?;
	let panel = fs::read(&r.panel)?;
	let out = analyze(&mut File::open(&r.base)?, &source, &panel, &r.identities)?;
	fs::create_dir(&r.output)?;
	for (name, value) in [
		("report.json", serde_json::to_vec_pretty(&out.report)?),
		("audit.json", serde_json::to_vec(&out.audit)?),
		("candidate.safetensors", out.candidate_bytes),
		(
			"source_logits.json",
			serde_json::to_vec(&out.source_logits)?,
		),
		(
			"selected_logits.json",
			serde_json::to_vec(&out.selected_logits)?,
		),
		(
			"all_logits.f64",
			out.all_logits
				.iter()
				.flatten()
				.flatten()
				.flat_map(|v| v.to_le_bytes())
				.collect(),
		),
		(
			"all_candidates.bin",
			out.candidate_images.into_iter().flatten().collect(),
		),
	] {
		let mut f = OpenOptions::new()
			.write(true)
			.create_new(true)
			.open(r.output.join(name))?;
		f.write_all(&value)?;
		f.sync_all()?;
	}
	println!(
		"{}",
		serde_json::json!({"output":r.output,"receipt_sha256":out.report["receipt_sha256"],"selection":out.report["selection"],"timing_seconds":out.report["timing_seconds"]})
	);
	Ok(())
}
