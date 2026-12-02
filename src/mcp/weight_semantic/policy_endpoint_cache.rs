// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! A model-bound partial evaluation of the existing normalized endpoint kernel.
//!
//! This audit profile accepts previously captured raw endpoint words only for
//! arithmetic comparison. It is not a policy-value guard or a causal graph certificate.

use super::super::policy_interval::Band;
use super::super::{b49, hex, sha, Checkpoint, Engine, Public, State};
use super::{history, NormalizedLaw};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::{Duration, Instant};

pub const PROFILE: &str = "hepta.joint-renewal.cached-normalized-endpoint.v1";
pub const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_WORLDS: usize = 128;
const MAX_ROWS: usize = 65_536;
const MAX_WORLD_ROWS: usize = 8192;
const FACTOR_COUNT: usize = 28;

/// The table cannot be deserialized or constructed from caller-supplied bands.
/// Every cell is produced by the original factors function after its model admission.
struct CompiledEndpointLaw {
	table: [[Band; 4]; 7],
}

impl CompiledEndpointLaw {
	fn compile(law: &NormalizedLaw) -> Result<Self> {
		let mut table = [[Band::point(1.); 4]; 7];
		for (ell, row) in table.iter_mut().enumerate() {
			for (m, value) in row.iter_mut().enumerate() {
				*value = law.factors(ell, m, 6, 0)?;
			}
		}
		Ok(Self { table })
	}

	fn endpoint_from_summary(&self, raw: f64, summary: (usize, usize)) -> Result<Band> {
		ensure!(
			raw.is_finite() && raw >= 0.,
			"nonfinite or negative raw probability"
		);
		// Preserve the old raw-band arithmetic and its error precedence. The lookup
		// substitutes only the already evaluated factor expression.
		let raw_band = Band::checked(
			(raw - b49::POSTERIOR_ERROR).next_down().max(0.),
			(raw + b49::POSTERIOR_ERROR).next_up(),
		)?;
		ensure!(
			summary.0 <= 6 && summary.1 <= 3,
			"normalized-law path exponent budget"
		);
		raw_band
			.multiply(self.table[summary.0][summary.1])?
			.intersect(Band::checked(0., Band::point(1.).hi.min(1.))?)
	}

	fn endpoint(&self, public: &Public, state: &State, raw: f64) -> Result<Band> {
		// The original endpoint evaluates history before entering enclose.
		self.endpoint_from_summary(raw, history(public, state)?)
	}

	fn bytes(&self) -> Vec<u8> {
		self.table
			.iter()
			.flatten()
			.flat_map(|band| {
				band.lo
					.to_le_bytes()
					.into_iter()
					.chain(band.hi.to_le_bytes())
			})
			.collect()
	}
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditParams {
	pub profile: String,
	pub expected_implementation_sha256: String,
	pub checkpoint_json: String,
	pub expected_checkpoint_sha256: String,
	pub worlds: Vec<AuditWorld>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditWorld {
	pub public_json: String,
	pub expected_public_sha256: String,
	pub rows: Vec<AuditRow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRow {
	pub state: State,
	pub state_sha256: String,
	pub raw_endpoint_f64_le_hex: String,
	pub expected_endpoint_f64_le_hex: String,
}

pub fn implementation_sha256() -> String {
	let sources: &[(&str, &[u8])] = &[
		("cache", include_bytes!("policy_endpoint_cache.rs")),
		("normalized", include_bytes!("policy_normalized.rs")),
		("interval", include_bytes!("policy_interval.rs")),
		("semantic", include_bytes!("lib.rs")),
		("numerical_admission", include_bytes!("b49.rs")),
		("Cargo.toml", include_bytes!("../../../Cargo.toml")),
		("Cargo.lock", include_bytes!("../../../Cargo.lock")),
	];
	let mut hash = Sha256::new();
	hash.update(b"hepta.normalized-endpoint-cache.compiled-source.v1\0");
	for (name, raw) in sources {
		hash.update((name.len() as u64).to_le_bytes());
		hash.update(name.as_bytes());
		hash.update((raw.len() as u64).to_le_bytes());
		hash.update(raw);
	}
	hex(&hash.finalize())
}

fn fixed_rounding() -> Result<()> {
	#[cfg(target_os = "linux")]
	{
		#[link(name = "m")]
		unsafe extern "C" {
			fn fegetround() -> i32;
		}
		ensure!(
			unsafe { fegetround() } == 0,
			"endpoint cache qualification requires Linux round-to-nearest"
		);
		Ok(())
	}
	#[cfg(not(target_os = "linux"))]
	{
		anyhow::bail!("endpoint cache qualification is bound to Linux arithmetic")
	}
}

fn decode<const N: usize>(value: &str) -> Result<[f64; N]> {
	ensure!(
		value.len() == N * 16
			&& value
				.bytes()
				.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
		"endpoint audit requires exact lowercase little-endian F64 words"
	);
	let mut result = [0.; N];
	for (index, item) in result.iter_mut().enumerate() {
		let mut bytes = [0_u8; 8];
		for (byte, target) in bytes.iter_mut().enumerate() {
			let offset = index * 16 + byte * 2;
			*target = u8::from_str_radix(&value[offset..offset + 2], 16)?;
		}
		*item = f64::from_le_bytes(bytes);
	}
	Ok(result)
}

fn band_bytes(band: Band) -> Vec<u8> {
	band.lo
		.to_le_bytes()
		.into_iter()
		.chain(band.hi.to_le_bytes())
		.collect()
}

fn same_words(left: Band, right: Band) -> bool {
	left.lo.to_bits() == right.lo.to_bits() && left.hi.to_bits() == right.hi.to_bits()
}

fn public(world: &AuditWorld) -> Result<Public> {
	ensure!(
		world.public_json.len() <= 16 * 1024
			&& sha(world.public_json.as_bytes()) == world.expected_public_sha256,
		"cached-endpoint public schedule commitment"
	);
	serde_json::from_str(&world.public_json).context("cached-endpoint public schema")
}

pub fn audit(params: AuditParams) -> Result<Value> {
	let begin = Instant::now();
	let deadline = begin + Duration::from_secs(30);
	ensure!(
		params.profile == PROFILE
			&& params.expected_implementation_sha256 == implementation_sha256(),
		"cached-endpoint profile or source identity"
	);
	fixed_rounding()?;
	ensure!(
		params.checkpoint_json.len() <= 1024 * 1024
			&& sha(params.checkpoint_json.as_bytes()) == params.expected_checkpoint_sha256,
		"cached-endpoint checkpoint commitment"
	);
	ensure!(
		(1..=MAX_WORLDS).contains(&params.worlds.len()),
		"cached-endpoint world budget"
	);
	let count = params.worlds.iter().try_fold(0_usize, |sum, world| {
		ensure!(
			(1..=MAX_WORLD_ROWS).contains(&world.rows.len()),
			"cached-endpoint per-world row budget"
		);
		let total = sum
			.checked_add(world.rows.len())
			.context("cached-endpoint row overflow")?;
		ensure!(total <= MAX_ROWS, "cached-endpoint total row budget");
		Ok::<_, anyhow::Error>(total)
	})?;
	let model: Checkpoint = serde_json::from_str(&params.checkpoint_json)
		.context("cached-endpoint checkpoint schema")?;
	let first_public = public(&params.worlds[0])?;
	// These are native admission operations, not encode_prediction or Bellman DP.
	let engine = Engine::new(model.clone(), first_public.clone(), deadline)?;
	b49::numerical_admission(&engine.model)?;
	let law = NormalizedLaw::new(&engine.model)?;
	let compiled = CompiledEndpointLaw::compile(&law)?;
	let table_bytes = compiled.bytes();
	ensure!(
		table_bytes.len() == FACTOR_COUNT * 16,
		"cached-endpoint table extent"
	);
	let mut factors = Vec::with_capacity(FACTOR_COUNT);
	for (ell, row) in compiled.table.iter().enumerate() {
		for (m, value) in row.iter().enumerate() {
			let original = law.factors(ell, m, 6, 0)?;
			ensure!(
				same_words(*value, original),
				"cached factor differs from native reference"
			);
			factors.push(json!({"ell":ell,"m":m,"f64_le_hex":hex(&band_bytes(*value))}));
		}
	}
	let mut worlds = Vec::with_capacity(params.worlds.len());
	let mut schedules = HashSet::new();
	let mut reference_hash = Sha256::new();
	let mut cached_hash = Sha256::new();
	let mut historical_hash = Sha256::new();
	let mut visited = 0_usize;
	for (world_index, world) in params.worlds.iter().enumerate() {
		ensure!(
			Instant::now() < deadline,
			"cached-endpoint cooperative deadline"
		);
		ensure!(
			schedules.insert(world.expected_public_sha256.clone()),
			"duplicate public schedule in cache audit"
		);
		let task = if world_index == 0 {
			first_public.clone()
		} else {
			public(world)?
		};
		if world_index != 0 {
			let _admitted = Engine::new(model.clone(), task.clone(), deadline)?;
		}
		let mut keys = HashSet::new();
		let mut state_hash = Sha256::new();
		for row in &world.rows {
			ensure!(
				Instant::now() < deadline,
				"cached-endpoint cooperative deadline"
			);
			let key = b49::full_key(&row.state)?;
			ensure!(
				sha(&key) == row.state_sha256 && keys.insert(key.clone()),
				"cached-endpoint state identity or duplicate"
			);
			let raw = decode::<1>(&row.raw_endpoint_f64_le_hex)?[0];
			let expected = decode::<2>(&row.expected_endpoint_f64_le_hex)?;
			let reference = law.endpoint(&task, &row.state, raw)?;
			let cached = compiled.endpoint(&task, &row.state, raw)?;
			ensure!(
				same_words(reference, cached),
				"cached endpoint differs from native uncached endpoint"
			);
			ensure!(
				reference.lo.to_bits() == expected[0].to_bits()
					&& reference.hi.to_bits() == expected[1].to_bits(),
				"uncached endpoint differs from frozen historical native words"
			);
			state_hash.update((key.len() as u64).to_le_bytes());
			state_hash.update(&key);
			reference_hash.update(band_bytes(reference));
			cached_hash.update(band_bytes(cached));
			historical_hash.update(expected[0].to_le_bytes());
			historical_hash.update(expected[1].to_le_bytes());
			visited += 1;
		}
		worlds.push(json!({
			"world_id":task.id,"public_sha256":world.expected_public_sha256,
			"rows":world.rows.len(),"ordered_state_keys_sha256":hex(&state_hash.finalize()),
			"cached_reference_and_historical_words_equal":true
		}));
	}
	ensure!(visited == count, "cached-endpoint count mismatch");
	Ok(json!({
		"schema":"hepta.normalized-endpoint-cache.audit.v1",
		"profile":PROFILE,"implementation_sha256":implementation_sha256(),
		"checkpoint_sha256":params.expected_checkpoint_sha256,
		"model_law":law.report(),"factors":factors,"factor_table_bytes":table_bytes.len(),
		"factor_table_sha256":sha(&table_bytes),"factor_words_verified":FACTOR_COUNT*2,
		"worlds":worlds,"rows":count,"endpoint_words_verified":count*2,
		"reference_endpoint_words_sha256":hex(&reference_hash.finalize()),
		"cached_endpoint_words_sha256":hex(&cached_hash.finalize()),
		"historical_endpoint_words_sha256":hex(&historical_hash.finalize()),
		"cache_construction_factor_evaluations":FACTOR_COUNT,
		"qualification_reference_table_factor_evaluations":FACTOR_COUNT,
		"qualification_uncached_endpoint_calls":count,
		"qualification_cached_endpoint_calls":count,
		"cached_endpoint_factor_evaluations":0,"cached_endpoint_lookups":count,
		"model_and_public_admissions":params.worlds.len(),
		"numerical_admissions":1,"new_neural_forwards":0,"new_DP_evaluations":0,
		"caller_raw_words_used_only_for_arithmetic_qualification":true,
		"full_causal_graph_coverage_proved_by_this_function":false,
		"new_model_quality_gain_claimed":false,"wall_time_is_inference_delta":false,
		"NDU_status":"Unpriced","production_eligible":false,
		"wall_seconds_including_reference_audit":begin.elapsed().as_secs_f64()
	}))
}

#[cfg(test)]
#[path = "policy_endpoint_cache_tests.rs"]
mod tests;
