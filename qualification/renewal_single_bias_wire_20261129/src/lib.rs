// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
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
//! Portable, bounded JSON evidence from an opaque internally verified bias plan.
//! It accepts no caller-supplied JSON certificate and grants no write authority.
use anyhow::{ensure, Context, Result};
use hepta_renewal_single_bias_research::{VerifiedPlan, PROFILE};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{self, Write};

const MAX_BYTES: usize = 65_536;
const MAX_SAFE_INTEGER: u64 = (1_u64 << 53) - 1;

/// Bytes can be published as evidence, never consumed as a mutation grant.
pub struct PortablePlan {
	bytes: Vec<u8>,
	sha256: String,
	internal_certificate_sha256: String,
}

impl PortablePlan {
	pub fn as_bytes(&self) -> &[u8] {
		&self.bytes
	}
	pub fn sha256(&self) -> &str {
		&self.sha256
	}
	pub fn internal_certificate_sha256(&self) -> &str {
		&self.internal_certificate_sha256
	}
}

fn digest(raw: &[u8]) -> String {
	Sha256::digest(raw)
		.iter()
		.map(|value| format!("{value:02x}"))
		.collect()
}

struct Bounded {
	bytes: Vec<u8>,
	limit: usize,
}

impl Write for Bounded {
	fn write(&mut self, raw: &[u8]) -> io::Result<usize> {
		if raw.len() > self.limit.saturating_sub(self.bytes.len()) {
			return Err(io::Error::other("portable proof byte cap"));
		}
		self.bytes.extend_from_slice(raw);
		Ok(raw.len())
	}
	fn flush(&mut self) -> io::Result<()> {
		Ok(())
	}
}

fn encode_bounded(value: &impl Serialize, limit: usize) -> Result<Vec<u8>> {
	let mut output = Bounded {
		bytes: Vec::new(),
		limit,
	};
	serde_json::to_writer(&mut output, value).context("bounded portable proof encoding")?;
	Ok(output.bytes)
}

fn word(value: Value) -> Result<Value> {
	let word = value.as_u64().context("exact unsigned parameter word")?;
	let encoded: String = word
		.to_le_bytes()
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect();
	Ok(Value::String(encoded))
}

fn portable_numbers(value: &Value) -> Result<()> {
	match value {
		Value::Number(number) => {
			if let Some(integer) = number.as_u64() {
				ensure!(
					integer <= MAX_SAFE_INTEGER,
					"unencoded unsafe unsigned integer"
				);
			} else if let Some(integer) = number.as_i64() {
				ensure!(
					integer >= -(MAX_SAFE_INTEGER as i64),
					"unencoded unsafe signed integer"
				);
			} else {
				ensure!(
					number.as_f64().is_some_and(f64::is_finite),
					"nonfinite portable scalar"
				);
			}
		}
		Value::Array(items) => {
			for item in items {
				portable_numbers(item)?;
			}
		}
		Value::Object(items) => {
			for item in items.values() {
				portable_numbers(item)?;
			}
		}
		_ => {}
	}
	Ok(())
}

// Private conversion is separately testable; only encode_verified is exported.
fn convert(mut certificate: Value, internal_sha256: &str) -> Result<Value> {
	ensure!(
		certificate["profile"] == PROFILE
			&& certificate["status"] == "COMPLETE_CONDITIONAL_ORIGINAL_BIAS_OPTIMUM"
			&& certificate["complete_coordinate_domain_covered"] == true
			&& certificate["protected_head_words_identical"] == true
			&& certificate["model_write_authority_granted"] == false
			&& certificate["production_adoption_eligible"] == false
			&& certificate["global_q147_optimum_claimed"] == false
			&& certificate["stored_full_checkpoint_verified"] == false
			&& certificate["external_source_authenticated"] == false
			&& certificate["original_numpy_parity_authenticated"] == false
			&& certificate["floating_environment_authenticated"] == false
			&& certificate["external_parameter_writes"] == 0,
		"closed internally verified bias schema"
	);
	let object = certificate
		.as_object_mut()
		.context("internal certificate object")?;
	for (source, target) in [
		("selected_bias_word", "selected_bias_f64_le_hex"),
		("original_bias_word", "original_bias_f64_le_hex"),
		("low_bias_word", "low_bias_f64_le_hex"),
		("high_bias_word", "high_bias_f64_le_hex"),
	] {
		ensure!(
			!object.contains_key(target),
			"duplicate portable parameter field"
		);
		let value = object
			.remove(source)
			.context("missing original parameter word")?;
		object.insert(target.into(), word(value)?);
	}
	let cells = object
		.remove("selected_cell_words")
		.context("missing selected cell words")?;
	let cells = cells.as_array().context("selected cell array")?;
	ensure!(cells.len() == 2, "exactly two selected cell endpoints");
	let cells: Vec<Value> = cells.iter().cloned().map(word).collect::<Result<_>>()?;
	ensure!(
		!object.contains_key("selected_cell_f64_le_hex"),
		"duplicate portable cell field"
	);
	object.insert("selected_cell_f64_le_hex".into(), Value::Array(cells));
	portable_numbers(&certificate)?;
	Ok(json!({
		"schema":"hepta.renewal.original-single-bias.portable-evidence.v1",
		"parameter_encoding":"exact eight-byte little-endian lowercase hexadecimal",
		"internal_certificate_sha256":internal_sha256,
		"internal_verification_consumed":true,
		"caller_json_proof_accepted":false,
		"external_owner_authority_authenticated":false,
		"weight_write_authority":false,
		"production_adoption_eligible":false,
		"certificate":certificate
	}))
}

/// The sole public constructor requires the core's opaque successful replay.
/// It never accepts a JSON plan, a caller signature or an ownership claim.
pub fn encode_verified(verified: &VerifiedPlan) -> Result<PortablePlan> {
	let original = encode_bounded(verified.plan(), MAX_BYTES)?;
	let internal_sha256 = digest(&original);
	let certificate = serde_json::from_slice(&original)?;
	let portable = convert(certificate, &internal_sha256)?;
	let bytes = encode_bounded(&portable, MAX_BYTES)?;
	Ok(PortablePlan {
		sha256: digest(&bytes),
		bytes,
		internal_certificate_sha256: internal_sha256,
	})
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
