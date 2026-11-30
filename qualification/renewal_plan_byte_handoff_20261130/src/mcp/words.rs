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
//! Preserve both compression-layer and raw JSON identities; never reconstruct an authority from JSON.
use super::{byte_core, digest, Work};
use anyhow::{ensure, Context, Result};
use flate2::bufread::GzDecoder;
use hepta_renewal_bias_wire_research::encode_verified;
use hepta_renewal_single_bias_research::VerifiedPlan;
use serde_json::Value;
use std::io::Read;

pub(super) struct Materialized {
	pub q147: Vec<u8>,
	pub original_head_sha256: String,
	pub candidate_head_sha256: String,
	pub portable_sha256: String,
	pub internal_sha256: String,
	pub certificate: Value,
}

pub(super) fn decode(gzip: &[u8]) -> Result<Vec<u8>> {
	ensure!(
		gzip.len() <= byte_core::MAX_COMPRESSED,
		"compressed original cap"
	);
	let mut stream = GzDecoder::new(gzip);
	let mut decoded = Vec::new();
	stream.by_ref().take(1_048_577).read_to_end(&mut decoded)?;
	ensure!(
		decoded.len() <= 1_048_576 && stream.get_ref().is_empty(),
		"complete bounded single gzip member with CRC"
	);
	Ok(decoded)
}

pub(super) fn word(value: &Value) -> Result<[u8; 8]> {
	let text = value.as_str().context("exact parameter LE hex string")?;
	ensure!(
		text.len() == 16
			&& text
				.bytes()
				.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
		"fixed lowercase eight-byte parameter"
	);
	let mut bytes = [0_u8; 8];
	for (i, byte) in bytes.iter_mut().enumerate() {
		*byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)?;
	}
	ensure!(
		f64::from_le_bytes(bytes).is_finite(),
		"finite selected parameter word"
	);
	Ok(bytes)
}

/// Kept private: only the authenticated constructor can turn these words into an output artifact.
pub(super) fn materialize(
	original_json: &[u8],
	verified: &VerifiedPlan,
	work: &mut Work,
) -> Result<Materialized> {
	work.phase("opaque_plan_portable_encoding")?;
	let portable = encode_verified(verified)?;
	let envelope: Value = serde_json::from_slice(portable.as_bytes())?;
	let certificate = &envelope["certificate"];
	ensure!(
		certificate["checkpoint_sha256"] == digest(original_json)
			&& certificate["all_world_non_degradation"] == true,
		"raw decoded checkpoint JSON or conditional replay differs"
	);
	for name in [
		"program_sha256",
		"method_sha256",
		"original_head_sha256",
		"candidate_head_sha256",
	] {
		let value = certificate[name]
			.as_str()
			.context("complete internal plan commitment")?;
		ensure!(
			value.len() == 64
				&& value
					.bytes()
					.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
			"complete lowercase internal commitment"
		);
	}
	work.phase("exact_original_head_read")?;
	ensure!(
		original_json.len() <= 1_048_576,
		"original decoded JSON cap"
	);
	let model: Value = serde_json::from_slice(original_json)?;
	let rows = model["network"]["w2"]
		.as_array()
		.context("known four head rows")?;
	let biases = model["network"]["b2"]
		.as_array()
		.context("known four head biases")?;
	ensure!(
		rows.len() == 4 && biases.len() == 4,
		"fixed original head dimensions"
	);
	let mut head = Vec::with_capacity(196 * 8);
	for (row, bias) in rows.iter().zip(biases) {
		let row = row.as_array().context("known head row")?;
		ensure!(row.len() == 48, "fixed original head width");
		for value in row.iter().chain(std::iter::once(bias)) {
			let value = value.as_f64().context("represented original parameter")?;
			ensure!(value.is_finite(), "finite original head word");
			head.extend_from_slice(&value.to_le_bytes());
		}
	}
	let original_head_sha256 = digest(&head);
	ensure!(
		certificate["original_head_sha256"] == original_head_sha256,
		"complete original 196-word head differs"
	);
	let row = match certificate["coordinate"].as_str() {
		Some("network.b2[0]") => 0,
		Some("network.b2[1]") => 1,
		Some("network.b2[2]") => 2,
		_ => anyhow::bail!("only one of the original three Q bias coordinates"),
	};
	let position = (row * 49 + 48) * 8;
	let before = word(&certificate["original_bias_f64_le_hex"])?;
	let after = word(&certificate["selected_bias_f64_le_hex"])?;
	ensure!(
		head[position..position + 8] == before,
		"original parameter word differs"
	);
	let changed = usize::from(before != after);
	ensure!(
		certificate["candidate_head_words_changed"] == changed
			&& certificate["protected_head_words_identical"] == true,
		"single-coordinate protected-word relation differs"
	);
	work.phase("one_parameter_exact_byte_materialization")?;
	head[position..position + 8].copy_from_slice(&after);
	let candidate_head_sha256 = digest(&head);
	ensure!(
		certificate["candidate_head_sha256"] == candidate_head_sha256,
		"complete candidate196 commitment differs"
	);
	Ok(Materialized {
		q147: head[..byte_core::Q_BYTES].to_vec(),
		original_head_sha256,
		candidate_head_sha256,
		portable_sha256: portable.sha256().into(),
		internal_sha256: portable.internal_certificate_sha256().into(),
		certificate: certificate.clone(),
	})
}
