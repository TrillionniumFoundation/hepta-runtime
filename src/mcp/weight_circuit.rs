// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Authenticated fixed-profile circuit inspection over a complete source overlay.
//! The typed graph is inspectable without executing a neural or Bellman forward.

use anyhow::{ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use super::{
	rea_evidence::parse_unique_json,
	rea_files, runtime, weight_config, weight_forward, weight_policy, weight_semantic,
	weight_semantic::core::{circuit, policy},
};

#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	pub profile: String,
	pub expected_implementation_sha256: String,
	pub path: String,
	pub expected_sha256: String,
	pub checkpoint_json: String,
	pub expected_checkpoint_sha256: String,
}

pub(super) struct InspectedCircuit {
	pub ir: circuit::CircuitIRV1,
	pub ir_sha256: String,
	pub source_bytes: Vec<u8>,
	pub words: Vec<f64>,
}

pub fn implementation_sha256() -> String {
	let mut hash = Sha256::new();
	hash.update(b"hepta.circuit-inspection.compiled-closure.v1\0");
	hash.update(weight_policy::implementation_sha256().as_bytes());
	for (name, bytes) in [
		(
			"weight_circuit.rs",
			include_bytes!("weight_circuit.rs").as_slice(),
		),
		(
			"weight_semantic/circuit.rs",
			include_bytes!("weight_semantic/circuit.rs").as_slice(),
		),
		(
			"weight_semantic/lib.rs",
			include_bytes!("weight_semantic/lib.rs").as_slice(),
		),
		(
			"weight_semantic/b49.rs",
			include_bytes!("weight_semantic/b49.rs").as_slice(),
		),
		(
			"weight_semantic/policy.rs",
			include_bytes!("weight_semantic/policy.rs").as_slice(),
		),
		(
			"weight_policy.rs",
			include_bytes!("weight_policy.rs").as_slice(),
		),
		("rea_files.rs", include_bytes!("rea_files.rs").as_slice()),
		(
			"rea_evidence.rs",
			include_bytes!("rea_evidence.rs").as_slice(),
		),
		(
			"weight_config.rs",
			include_bytes!("weight_config.rs").as_slice(),
		),
		(
			"weight_forward.rs",
			include_bytes!("weight_forward.rs").as_slice(),
		),
		("Cargo.lock", include_bytes!("../../Cargo.lock").as_slice()),
	] {
		hash.update((name.len() as u64).to_le_bytes());
		hash.update(name.as_bytes());
		hash.update((bytes.len() as u64).to_le_bytes());
		hash.update(bytes);
	}
	hash.finalize()
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

pub(super) fn sha(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

pub(super) async fn inspect_with_roots(
	params: &Params,
	roots: &[PathBuf],
) -> Result<InspectedCircuit> {
	ensure!(
		params.profile == circuit::PROFILE
			&& params.expected_implementation_sha256 == implementation_sha256(),
		"circuit profile or compiled implementation mismatch"
	);
	ensure!(
		params.path.len() <= 4096
			&& Path::new(&params.path).is_absolute()
			&& params.checkpoint_json.len() <= 1024 * 1024
			&& weight_config::valid_sha256(&params.expected_sha256)
			&& weight_config::valid_sha256(&params.expected_checkpoint_sha256)
			&& sha(params.checkpoint_json.as_bytes()) == params.expected_checkpoint_sha256,
		"circuit input path, byte bound or full checkpoint identity mismatch"
	);
	let ir = circuit::describe(&params.checkpoint_json)?;
	let original = parse_unique_json(params.checkpoint_json.as_bytes())?;
	let words = policy::admit(original.clone(), original)?.before;
	let (mut source, before) = rea_files::open_confined(Path::new(&params.path), roots).await?;
	ensure!(
		before.len() <= 3 * 1024 * 1024,
		"circuit source byte budget"
	);
	weight_policy::authenticate(
		&mut source,
		&params.expected_sha256,
		&params.checkpoint_json,
		&words,
	)
	.await?;
	let (digest, source_bytes) =
		weight_forward::capture(&mut source, before.len(), 0, before.len() as usize).await?;
	ensure!(
		digest == params.expected_sha256,
		"circuit source changed during capture"
	);
	#[cfg(unix)]
	rea_files::ensure_unchanged(&before, &source.metadata().await?)?;
	let ir_sha256 = sha(&serde_json::to_vec(&json!({
		"implementation_sha256":implementation_sha256(), "source_sha256":digest, "ir":ir
	}))?);
	Ok(InspectedCircuit {
		ir,
		ir_sha256,
		source_bytes,
		words,
	})
}

pub(super) fn receipt(params: &Params, source: &InspectedCircuit) -> Value {
	json!({"schema":"hepta.weight.authenticated-circuit.v1", "profile":circuit::PROFILE,
		"implementation_sha256":implementation_sha256(), "circuit_sha256":source.ir_sha256,
		"full_container_sha256":params.expected_sha256, "container_bytes":source.source_bytes.len(),
		"checkpoint_sha256":params.expected_checkpoint_sha256, "ir":source.ir,
		"source_overlay_authenticated":true, "model_forward_calls":0,
		"production_eligible":false,"external_training_source_authenticated":false})
}

pub async fn inspect(params: Params) -> Result<String> {
	let config = runtime::runtime_config()?;
	let source = tokio::time::timeout(
		std::time::Duration::from_secs(60),
		inspect_with_roots(&params, &config.controller_workspace_roots),
	)
	.await
	.context("circuit inspection exceeded 60 seconds")??;
	weight_semantic::encode_result(&receipt(&params, &source))
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_circuit_tests.rs"]
pub(super) mod tests;
