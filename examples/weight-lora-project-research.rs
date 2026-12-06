// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! JSON-in/JSON-out research driver for the exact Runtime projection source.
//! No checkpoint or state directory is opened, and no edit is admitted here.

#[path = "../src/mcp/weight_lora_project.rs"]
mod projection;

use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

const MAX_INPUT_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
	a_f32: Vec<Vec<f32>>,
	protected_basis_f64: Vec<Vec<f64>>,
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
	bytes
		.as_ref()
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

fn main() -> Result<()> {
	let mut raw = Vec::new();
	std::io::stdin()
		.lock()
		.take(MAX_INPUT_BYTES + 1)
		.read_to_end(&mut raw)?;
	ensure!(
		raw.len() as u64 <= MAX_INPUT_BYTES,
		"projection request exceeds 8 MiB"
	);
	let request: Request = serde_json::from_slice(&raw).context("invalid projection request")?;
	let proposal = projection::project(&request.a_f32, &request.protected_basis_f64)?;
	let mut before = Sha256::new();
	let mut after = Sha256::new();
	let mut basis = Sha256::new();
	for word in request.a_f32.iter().flatten() {
		before.update(word.to_le_bytes());
	}
	for word in proposal.projected_a_f32.iter().flatten() {
		after.update(word.to_le_bytes());
	}
	for word in request.protected_basis_f64.iter().flatten() {
		basis.update(word.to_le_bytes());
	}
	let output = json!({
		"schema":"hepta.weight.lora-right-projection-proposal.v1",
		"method":"A_minus_AP_transposeP_ordered_f64_then_f32",
		"implementation_source_sha256":hex(Sha256::digest(include_bytes!("../src/mcp/weight_lora_project.rs"))),
		"raw_request_sha256":hex(Sha256::digest(&raw)),
		"provided_a_f32_le_sha256":hex(before.finalize()),
		"projected_a_f32_le_sha256":hex(after.finalize()),
		"provided_basis_f64_le_sha256":hex(basis.finalize()),
		"shape":[proposal.rank,proposal.input_dimension],
		"protected_rank":proposal.protected_rank,
		"projected_a_f32":proposal.projected_a_f32,
		"f32_element_edits":proposal.edits.iter().map(|edit|json!({
			"index":edit.index,"expected_hex":hex(edit.expected_bits.to_le_bytes()),
			"replacement_hex":hex(edit.replacement_bits.to_le_bytes())
		})).collect::<Vec<_>>(),
		"f32_edit_count":proposal.edits.len(),
		"fits_existing_single_patch_coordinate_count":proposal.fits_existing_single_patch_coordinate_count(),
		"existing_single_patch_coordinate_limit":projection::SINGLE_PATCH_COORDINATE_LIMIT,
		"orthogonality_tolerance_f64":projection::ORTHOGONALITY_TOLERANCE,
		"orthogonality_max_absolute_error_f64":proposal.orthogonality_max_absolute_error_f64,
		"a_frobenius_norm_before_f64":proposal.a_frobenius_norm_before_f64,
		"a_frobenius_norm_after_f64":proposal.a_frobenius_norm_after_f64,
		"a_update_l2_norm_f64":proposal.a_update_l2_norm_f64,
		"protected_component_norm_before_f64":proposal.protected_component_norm_before_f64,
		"protected_component_norm_after_f32_f64":proposal.protected_component_norm_after_f32_f64,
		"maximum_f32_rounding_error_f64":proposal.maximum_f32_rounding_error_f64,
		"matrix_multiply_accumulate_pairs":proposal.matrix_multiply_accumulate_pairs,
		"operation_wall_seconds":proposal.operation_wall_seconds,
		"gradient_steps":0,"basis_selected_by_this_operation":false,
		"source_checkpoint_authenticated":false,"effective_B_deltaA_budget_verified":false,
		"admitted":false,"model_quality_verified":false,"atomic_artifact_published":false,
		"production_eligible":false,
		"scope":"unbound proposal; B, scale and bias unchanged by caller contract; independent owner and whole-model evaluation required; multiple patch calls are not one atomic edit"
	});
	let mut stdout = std::io::stdout().lock();
	serde_json::to_writer(&mut stdout, &output)?;
	stdout.write_all(b"\n")?;
	Ok(())
}
