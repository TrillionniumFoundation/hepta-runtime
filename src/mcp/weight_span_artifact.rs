// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Read-only, checkpoint-bound entry to the exact linear-edit preflight.

use anyhow::{ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{
	rea_files, rea_model, runtime, weight_artifact, weight_config, weight_forward, weight_span,
};

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_TENSOR_BYTES: u64 = 4 * 1024 * 1024;
static PLANNERS: OnceLock<Arc<Semaphore>> = OnceLock::new();

// Keep the arithmetic core independent of MCP dependencies. Its serde decoder
// remains authoritative; this schema exposes the same closed request to agents.
impl schemars::JsonSchema for weight_span::SpanParams {
	fn schema_name() -> Cow<'static, str> {
		"ExactF64SpanParams".into()
	}

	fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
		schemars::json_schema!({
			"type":"object", "additionalProperties":false,
			"required":["parent_sha256","feature_generator_sha256","columns","outputs","protected_rows","edit_rows","protected_f64_le_hex","expected_protected_sha256","edit_f64_le_hex","expected_edit_sha256","residual_f64_le_hex","expected_residual_sha256","maximum_update_l2_norm"],
			"properties":{
				"parent_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
				"feature_generator_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$","description":"Caller-declared frozen generator identity; the generator is not executed."},
				"columns":{"type":"integer","minimum":1,"maximum":256},
				"outputs":{"type":"integer","minimum":1,"maximum":8},
				"protected_rows":{"type":"integer","minimum":0,"maximum":256},
				"edit_rows":{"type":"integer","minimum":1,"maximum":256},
				"protected_f64_le_hex":{"type":"string","maxLength":1048576,"pattern":"^[0-9a-f]*$","description":"Row-major C; protected_rows plus edit_rows must be at most 256."},
				"expected_protected_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
				"edit_f64_le_hex":{"type":"string","maxLength":1048576,"pattern":"^[0-9a-f]*$","description":"Row-major K; finite little-endian F64 bytes."},
				"expected_edit_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
				"residual_f64_le_hex":{"type":"string","maxLength":32768,"pattern":"^[0-9a-f]*$","description":"Row-major R, with edit_rows by outputs entries."},
				"expected_residual_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
				"maximum_update_l2_norm":{"type":"number","minimum":0,"description":"One joint real-valued Frobenius displacement radius; not represented-weight feasibility."}
			}
		})
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	/// Existing confined-path or private-artifact source and exact tensor name.
	pub source: weight_forward::LinearSource,
	/// Exactly columns*outputs unique tensor indices, ordered as D[column,output].
	/// This is an explicit coordinate binding, not an inferred model circuit.
	pub parameter_element_indices: Vec<u64>,
	/// SHA256 of selected original element bytes in the declared index order.
	pub expected_parameter_bytes_sha256: String,
	/// Optional pin for the explicitly listed source bundle, not the executable
	/// or complete transitive parser/dependency closure. The actual pin is returned.
	pub expected_implementation_sha256: Option<String>,
	pub preflight: weight_span::SpanParams,
}

fn sha(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

pub fn implementation_sha256() -> String {
	let mut hash = Sha256::new();
	hash.update(b"hepta.artifact-span-preflight.implementation.v1\0");
	for bytes in [
		include_bytes!("weight_span_artifact.rs").as_slice(),
		include_bytes!("weight_span.rs").as_slice(),
		include_bytes!("rea_files.rs").as_slice(),
		include_bytes!("weight_forward.rs").as_slice(),
		include_bytes!("weight_artifact.rs").as_slice(),
	] {
		hash.update((bytes.len() as u64).to_le_bytes());
		hash.update(bytes);
	}
	hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn validate(params: &Params) -> Result<()> {
	let p = &params.preflight;
	ensure!(
		(1..=256).contains(&p.columns)
			&& (1..=8).contains(&p.outputs)
			&& p.protected_rows <= 256
			&& (1..=256).contains(&p.edit_rows)
			&& p.protected_rows + p.edit_rows <= 256,
		"artifact span dimensions outside bounded profile"
	);
	ensure!(
		p.protected_f64_le_hex.len() == p.protected_rows * p.columns * 16
			&& p.edit_f64_le_hex.len() == p.edit_rows * p.columns * 16
			&& p.residual_f64_le_hex.len() == p.edit_rows * p.outputs * 16,
		"artifact span matrix byte dimensions"
	);
	ensure!(
		params.parameter_element_indices.len() == p.columns * p.outputs
			&& params
				.parameter_element_indices
				.iter()
				.copied()
				.collect::<BTreeSet<_>>()
				.len() == params.parameter_element_indices.len(),
		"artifact span coordinates must be complete and unique"
	);
	ensure!(
		weight_config::valid_sha256(&p.parent_sha256)
			&& weight_config::valid_sha256(&params.expected_parameter_bytes_sha256),
		"artifact span source identity encoding"
	);
	if let Some(pin) = &params.expected_implementation_sha256 {
		ensure!(
			*pin == implementation_sha256(),
			"artifact span compiled implementation differs"
		);
	}
	ensure!(
		serde_json::to_vec(params)?.len() <= 2 * 1024 * 1024,
		"artifact span request exceeds 2 MiB"
	);
	Ok(())
}

pub(super) async fn with_roots(
	params: Params,
	roots: &[PathBuf],
	state: &Path,
	permit: OwnedSemaphorePermit,
) -> Result<Value> {
	validate(&params)?;
	let (mut file, before, expected, name) = match &params.source {
		weight_forward::LinearSource::Path {
			path,
			expected_sha256,
			tensor_name,
		} => {
			ensure!(
				path.len() <= 4096 && !Path::new(path).starts_with(state),
				"runtime state artifacts require an artifact ID, not a path"
			);
			ensure!(
				*expected_sha256 == params.preflight.parent_sha256,
				"artifact span declared parent differs from path identity"
			);
			let (file, metadata) = rea_files::open_confined(Path::new(path), roots).await?;
			(
				file,
				metadata,
				expected_sha256.clone(),
				tensor_name.as_str(),
			)
		}
		weight_forward::LinearSource::Artifact {
			artifact_id,
			tensor_name,
		} => {
			let (file, metadata, expected) =
				weight_artifact::open_pinned_artifact(artifact_id, state).await?;
			(file, metadata, expected, tensor_name.as_str())
		}
	};
	ensure!(
		before.len() <= MAX_FILE_BYTES && !name.is_empty() && name.len() <= 4096,
		"artifact span file exceeds 2 GiB or tensor name is invalid"
	);
	ensure!(
		expected == params.preflight.parent_sha256,
		"artifact span parent differs from retained artifact identity"
	);
	let descriptor = rea_model::inspect_tensor_descriptor(&mut file, name).await?;
	let tensor = &descriptor["result"]["tensor"];
	ensure!(
		descriptor["format"] == "safetensors"
			&& tensor["name"] == name
			&& tensor["storage_length_verified"] == true,
		"artifact span requires a verified safetensors tensor"
	);
	let width = match tensor["dtype"].as_str() {
		Some("F64") => 8_usize,
		Some("F32") => 4_usize,
		_ => anyhow::bail!("artifact span supports explicit F64 or F32 parameter coordinates"),
	};
	let offset = tensor["file_offset"]
		.as_u64()
		.context("artifact span tensor offset")?;
	let length = tensor["byte_length"]
		.as_u64()
		.context("artifact span tensor byte length")?;
	ensure!(
		length <= MAX_TENSOR_BYTES
			&& length.is_multiple_of(width as u64)
			&& offset <= before.len()
			&& length <= before.len() - offset,
		"artifact span tensor exceeds bounded source extent"
	);
	ensure!(
		params
			.parameter_element_indices
			.iter()
			.all(|i| *i < length / (width as u64)),
		"artifact span parameter index outside tensor"
	);
	let (parent_sha, bytes) =
		weight_forward::capture(&mut file, before.len(), offset, length as usize).await?;
	#[cfg(unix)]
	rea_files::ensure_unchanged(&before, &file.metadata().await?)?;
	ensure!(
		parent_sha == expected,
		"artifact span complete source SHA256 differs"
	);
	let mut selected = Vec::with_capacity(params.parameter_element_indices.len() * width);
	for index in &params.parameter_element_indices {
		let at = (*index as usize) * width;
		let element = &bytes[at..at + width];
		let finite = if width == 8 {
			f64::from_le_bytes(element.try_into()?).is_finite()
		} else {
			f32::from_le_bytes(element.try_into()?).is_finite()
		};
		ensure!(finite, "artifact span selected parameter must be finite");
		selected.extend_from_slice(element);
	}
	ensure!(
		sha(&selected) == params.expected_parameter_bytes_sha256,
		"artifact span selected parameter byte identity differs"
	);
	let request_sha = sha(&serde_json::to_vec(&params)?);
	let implementation_sha = implementation_sha256();
	let source = params.source;
	let indices = params.parameter_element_indices;
	let preflight = tokio::task::spawn_blocking(move || {
		let _retained_permit = permit;
		weight_span::evaluate(params.preflight)
	})
	.await
	.context("artifact span arithmetic worker failed")??;
	Ok(
		json!({"schema":"hepta.weight.artifact-span-preflight.v1","status":preflight["status"],
		"source":source,"parent_sha256":parent_sha,"tensor_sha256":sha(&bytes),
		"parameter_element_indices":indices,"parameter_bytes_sha256":sha(&selected),
		"parameter_dtype":tensor["dtype"],"request_sha256":request_sha,"implementation_sha256":implementation_sha,
		"implementation_pin_scope":"Listed source bundle, not a full executable or dependency identity",
		"implementation_source_files":["weight_span_artifact.rs","weight_span.rs","rea_files.rs","weight_forward.rs","weight_artifact.rs"],
		"parent_byte_identity_independently_verified":true,"parameter_coordinate_binding_verified":true,
		"feature_generator_independently_executed":false,"feature_to_parameter_semantics_independently_verified":false,
		"preflight":preflight,"candidate_produced":false,"checkpoint_writes":0,"model_forward_calls":0,
		"production_eligible":false,"scope":"Read-only exact linear preflight for explicitly selected parent tensor coordinates. Matrix provenance and nonlinear or represented-weight behavior require separate verification."}),
	)
}

pub(super) fn planner_permit() -> Result<OwnedSemaphorePermit> {
	PLANNERS
		.get_or_init(|| Arc::new(Semaphore::new(1)))
		.clone()
		.try_acquire_owned()
		.context("native artifact span planner is busy; no queued work")
}

pub async fn preflight(params: Params) -> Result<String> {
	validate(&params)?;
	let permit = planner_permit()?;
	let config = runtime::runtime_config()?;
	let result = tokio::time::timeout(
		Duration::from_secs(60),
		with_roots(
			params,
			&config.controller_workspace_roots,
			&config.state_dir,
			permit,
		),
	)
	.await
	.context("artifact span read/compute deadline exceeded")??;
	let text = serde_json::to_string(&result)?;
	ensure!(
		text.len() <= 128 * 1024,
		"artifact span response exceeds 128 KiB"
	);
	Ok(text)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_span_artifact_tests.rs"]
mod tests;
