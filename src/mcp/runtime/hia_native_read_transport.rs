// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Complete NativeRead launch transport; execution selection remains explicit.

use crate::mcp::hia_contract::sha256;
use anyhow::{bail, Result};
use base64::Engine as _;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::io::Write;

const DECODER: &str = include_str!("hia_native_read_launch_transport.py");

pub(crate) fn launch_transport(complete: &str) -> Result<String> {
	if complete.is_empty() || complete.len() > 262144 {
		bail!("complete native Read launch source exceeds its fixed bound");
	}
	let mut compressor = ZlibEncoder::new(Vec::new(), Compression::best());
	compressor.write_all(complete.as_bytes())?;
	let compressed = compressor.finish()?;
	let encoded = base64::engine::general_purpose::STANDARD.encode(compressed);
	let bootstrap = format!(
		"{}\nexec(compile(_hnr_decode_launch_payload({}, {}, {}), '<compiled-runtime:native-read-launch-transport-v1>', 'exec', dont_inherit=True, optimize=0), globals())\n",
		DECODER,
		serde_json::to_string(&encoded)?,
		complete.len(),
		serde_json::to_string(&sha256(complete.as_bytes()))?
	);
	// Count the same complete directory envelope that jobs::private_remote_code
	// adds before exec. Its bytes and the terminating NUL share Linux's bound.
	let wrapped = format!(
		"REMOTE_DIRECTORY_SOURCE = {}\nexec(REMOTE_DIRECTORY_SOURCE)\n{}",
		serde_json::to_string(super::super::jobs::PRIVATE_DIRECTORY_CODE)?,
		bootstrap
	);
	if wrapped.len() >= 131072 {
		bail!("complete native Read launch exceeds the original single-argument bound");
	}
	Ok(bootstrap)
}
