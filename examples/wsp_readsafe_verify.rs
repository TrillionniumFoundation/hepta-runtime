// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded stdin driver for supplied READ and frozen-graph NDU certificates.

use anyhow::{bail, Result};
use hepta_runtime::mcp::{weight_ndu_graph, weight_readsafe_certificate, weight_readsafe_guard};
use std::io::{Read, Write};

fn main() -> Result<()> {
	let args: Vec<_> = std::env::args().collect();
	if args.len() == 2 && args[1] == "binding" {
		let result = serde_json::json!({
			"schema": "hepta.readsafe192.compiled-source-binding.v1",
			"profile": weight_readsafe_guard::PROFILE,
			"expected_pipeline_source_sha256": weight_readsafe_guard::source_binding_sha256()?,
			"source_fingerprint_is_complete_execution_closure": false,
			"behavior_evaluated": false, "admitted": false, "production_eligible": false
		});
		let mut output = std::io::stdout().lock();
		output.write_all(serde_json::to_string(&result)?.as_bytes())?;
		output.write_all(b"\n")?;
		return Ok(());
	}
	if args.len() != 3 || !["read", "ndu"].contains(&args[1].as_str()) {
		bail!("expected binding, or profile read|ndu and the fixed request SHA256");
	}
	let limit = if args[1] == "read" {
		weight_readsafe_certificate::MAX_INPUT_BYTES
	} else {
		weight_ndu_graph::MAX_INPUT_BYTES
	};
	let mut request = Vec::new();
	std::io::stdin()
		.lock()
		.take((limit + 1) as u64)
		.read_to_end(&mut request)?;
	if request.len() > limit {
		bail!("certificate request exceeds the byte bound");
	}
	let result = if args[1] == "read" {
		weight_readsafe_certificate::verify(&request, &args[2])?
	} else {
		weight_ndu_graph::verify(&request, &args[2])?
	};
	let mut output = std::io::stdout().lock();
	output.write_all(result.as_bytes())?;
	output.write_all(b"\n")?;
	Ok(())
}
