// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Private-device parity driver. Probability arrays stay in its owned output.
use anyhow::{ensure, Result};
use hepta_weight_neuron::{
	forecast::{softmax_f32, V3Profile},
	model::{digest, Scorer},
	panel::Panel,
};
use serde::Deserialize;
use serde_json::json;
use std::{
	fs::{self, File},
	io,
	path::PathBuf,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
	base: PathBuf,
	adapter: PathBuf,
	panel: PathBuf,
	profile: PathBuf,
	metadata: PathBuf,
	probabilities: PathBuf,
	output: PathBuf,
	base_sha256: String,
	adapter_sha256: String,
	panel_sha256: String,
	profile_sha256: String,
	metadata_sha256: String,
	probabilities_sha256: String,
}
fn pinned(path: &PathBuf, sha: &str, max: usize) -> Result<Vec<u8>> {
	ensure!(fs::metadata(path)?.len() <= max as u64, "input size bound");
	let bytes = fs::read(path)?;
	ensure!(digest(&bytes) == sha, "input complete SHA differs");
	Ok(bytes)
}
fn dump(path: PathBuf, rows: &[[f64; 7]]) -> Result<String> {
	let bytes = rows
		.iter()
		.flat_map(|r| r.iter().flat_map(|x| x.to_le_bytes()))
		.collect::<Vec<_>>();
	fs::write(path, &bytes)?;
	Ok(digest(&bytes))
}
fn main() -> Result<()> {
	let cfg: Config = serde_json::from_reader(io::stdin().lock())?;
	let source = pinned(&cfg.adapter, &cfg.adapter_sha256, 9988)?;
	let panel = Panel::parse(
		&pinned(&cfg.panel, &cfg.panel_sha256, 64 * 1024 * 1024)?,
		&cfg.panel_sha256,
	)?;
	let profile = V3Profile::parse(
		&pinned(&cfg.profile, &cfg.profile_sha256, 65536)?,
		&cfg.adapter_sha256,
	)?;
	let dependency = profile.bind_metadata(&pinned(
		&cfg.metadata,
		&cfg.metadata_sha256,
		2 * 1024 * 1024,
	)?)?;
	let raw = pinned(&cfg.probabilities, &cfg.probabilities_sha256, 1024 * 1024)?;
	ensure!(
		raw.len() == panel.meta.records.len() * 7 * 8,
		"probability row binding"
	);
	let mut same_input = Vec::new();
	for row in raw.chunks_exact(56) {
		let mut p = [0.; 7];
		for (x, b) in p.iter_mut().zip(row.chunks_exact(8)) {
			*x = f64::from_le_bytes(b.try_into()?);
		}
		same_input.push(profile.apply(p, &cfg.adapter_sha256)?);
	}
	let mut base = File::open(&cfg.base)?;
	let scorer = Scorer::capture_file(&mut base, &cfg.base_sha256)?;
	let hidden = scorer.hidden(&source, &panel.x)?;
	let logits = scorer.forward(&source, &hidden)?;
	let native_raw = logits
		.iter()
		.map(|z| softmax_f32(*z))
		.collect::<Result<Vec<_>>>()?;
	let native = native_raw
		.iter()
		.map(|p| profile.apply(*p, &cfg.adapter_sha256))
		.collect::<Result<Vec<_>>>()?;
	ensure!(
		profile.apply([1. / 7.; 7], &"0".repeat(64)).is_err(),
		"stale profile refusal"
	);
	fs::create_dir(&cfg.output)?;
	let outputs = json!({"same_input_sha256":dump(cfg.output.join("same_input.f64"),&same_input)?,
		"native_calibrated_sha256":dump(cfg.output.join("native_calibrated.f64"),&native)?,
		"native_raw_sha256":dump(cfg.output.join("native_raw.f64"),&native_raw)?,
		"native_logits_sha256":dump(cfg.output.join("native_logits.f64"),&logits)?});
	let result = json!({"schema":"hepta.wsp.native-v3-source-forward.v1","rows":logits.len(),
		"dependency":dependency,"outputs":outputs,"profile_refitted":false,
		"core_source_sha256":hepta_weight_neuron::implementation_sha256(),"base_sha256":cfg.base_sha256,
		"adapter_sha256":cfg.adapter_sha256,"panel_sha256":cfg.panel_sha256,
		"probabilities_input_sha256":cfg.probabilities_sha256,"stale_profile_refused":true,
		"source_adapter_unchanged":digest(&fs::read(&cfg.adapter)?)==cfg.adapter_sha256,
		"forward_scope":"complete native price scorer from pinned post-LayerNorm Z; F32 softmax then source-v3 F64 apply",
		"encoder_rerun":false,"production_eligible":false});
	let encoded = serde_json::to_vec_pretty(&result)?;
	fs::write(cfg.output.join("result.json"), &encoded)?;
	println!("{}", serde_json::to_string(&result)?);
	Ok(())
}
