// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed Legacy-only EXEC-stop projection. NativeRead is unchanged.
use anyhow::{bail, Context, Result};
use flate2::{write::ZlibEncoder, Compression};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
const SOURCE: &str = include_str!("hia_worker_connected_exec_v2.py");
const ENTRY: &str = include_str!("hia_worker_entry.py");
const START_SHA256: &str = "62836c4de2095ee9e0a42ff8dd8c21b6547807c6f9bea1bd22ec8b3dc2c535a2";
const ENTRY_SHA256: &str = "b38d9333aec7185ba6f9d75fb69db948873cacdd2530aed891e62ddf1f83f8c1";
fn digest(raw: &str) -> String {
	Sha256::digest(raw.as_bytes())
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}
fn projection_literal(name: &str) -> Result<&'static str> {
	let marker = format!("{name} = r'''\n");
	if SOURCE.matches(&marker).count() != 1 {
		bail!("connected projection literal is not unique");
	}
	let (_, tail) = SOURCE
		.split_once(&marker)
		.context("connected literal absent")?;
	let (value, _) = tail
		.split_once("\n'''\n")
		.context("connected literal unterminated")?;
	if value.is_empty() {
		bail!("connected projection literal is empty");
	}
	Ok(value)
}
pub(super) fn start_code(original: &str) -> Result<String> {
	if digest(original) != START_SHA256 {
		bail!("complete retained START_CODE differs");
	}
	let before = projection_literal("_HC_START_OLD")?;
	let after = projection_literal("_HC_START_NEW")?;
	if original.matches(before).count() != 1 || original.contains(after) {
		bail!("original execution boundary differs");
	}
	let projected = original.replacen(before, after, 1);
	if projected.matches(after).count() != 1 || projected.replacen(after, before, 1) != original {
		bail!("connected projection inverse differs");
	}
	Ok(projected)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selection {
	schema: String,
	protocol: u32,
	source_sha256: String,
	projected_start_sha256: String,
	original_start_sha256: String,
	reference_capture_sha256: String,
}
pub(crate) fn selection(original: &str) -> Result<Selection> {
	let projected = start_code(original)?;
	Ok(Selection {
		schema: "hepta.hia.worker-connected-exec.selection.v2".into(),
		protocol: 2,
		source_sha256: digest(SOURCE),
		projected_start_sha256: digest(&projected),
		original_start_sha256: START_SHA256.into(),
		reference_capture_sha256: ENTRY_SHA256.into(),
	})
}
impl Selection {
	pub(crate) fn validate(&self) -> Result<()> {
		if self != &selection(super::super::jobs::connected_worker_original_start())? {
			bail!("frozen connected Worker protocol or compiled source differs");
		}
		Ok(())
	}
}
pub(crate) fn optional_non_null<'de, D: Deserializer<'de>>(
	d: D,
) -> std::result::Result<Option<Selection>, D::Error> {
	Selection::deserialize(d).map(Some)
}
pub(crate) fn first_admission(
	terminal: Option<&super::super::hia_release_terminal_profile::Capture>,
) -> Result<Option<Selection>> {
	if terminal
		.and_then(|value| value.selection.profile.manager_scope())
		.is_some()
	{
		return Ok(None);
	}
	selection(super::super::jobs::connected_worker_original_start()).map(Some)
}
pub(super) fn launch_sources(original: &str) -> Result<(String, String)> {
	if digest(ENTRY) != ENTRY_SHA256 {
		bail!("retained sealed reference capture differs");
	}
	let projected = start_code(original)?;
	let entry = format!(
		"{}\n{}\nbind_hia_connected_exec({}, {})\n",
		ENTRY,
		SOURCE,
		serde_json::to_string(&digest(SOURCE))?,
		serde_json::to_string(&digest(&projected))?
	);
	Ok((entry, projected))
}

pub(super) fn launch_transport(complete: &str) -> Result<String> {
	if complete.is_empty() || complete.len() > 262144 {
		bail!("complete connected launch source exceeds its fixed bound");
	}
	let mut compressor = ZlibEncoder::new(Vec::new(), Compression::best());
	compressor.write_all(complete.as_bytes())?;
	let compressed = compressor.finish()?;
	let mut encoded = String::with_capacity(compressed.len() * 2);
	const HEX: &[u8; 16] = b"0123456789abcdef";
	for byte in compressed {
		encoded.push(HEX[(byte >> 4) as usize] as char);
		encoded.push(HEX[(byte & 15) as usize] as char);
	}
	let bootstrap = format!(
        "{}\nexec(compile(_hc_decode_launch_payload({}, {}, {}), '<compiled-runtime:connected-launch-v2>', 'exec', dont_inherit=True, optimize=0), globals())\n",
        projection_literal("_HC_LAUNCH_DECODER")?,
        serde_json::to_string(&encoded)?,
        complete.len(),
        serde_json::to_string(&digest(complete))?
    );
	if bootstrap.len() + 1 > 131072 {
		bail!("complete connected launch exceeds the original single-argument bound");
	}
	Ok(bootstrap)
}

#[cfg(test)]
#[path = "hia_worker_connected_sources_tests.rs"]
mod tests;
