// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded exact finite-law analysis, without model or checkpoint authority.
//!
//! This ports the SHA-pinned conditional_compile_gate.py control semantics.
//! Source IDs describe the mathematical source, not an executed model binding.
//! Deadlines are cooperative; they cannot interrupt a single integer operation.

use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

#[path = "weight_conditional_compile_algebra.rs"]
mod algebra;
#[path = "weight_conditional_compile_exact.rs"]
mod exact;
#[path = "weight_conditional_compile_input.rs"]
mod input;

pub use input::ConditionalCompileInput;

use algebra::{center, normal_equations, observation_witnesses, rank, rref, strings, Matrix};
use exact::Budget;

/// Maximum original UTF-8 request bytes before parsing.
pub const MAX_INPUT_BYTES: usize = 65_536;
/// Maximum encoded JSON bytes, excluding a CLI's final newline.
pub const MAX_OUTPUT_BYTES: usize = 1_048_576;
const MAX_OPERATIONS: u64 = 200_000;
const MAX_INTERMEDIATE_BITS: u64 = 16_384;
const MAX_TIME: Duration = Duration::from_secs(5);
const SOURCE_COMMIT: &str = "b3fdc981568ab9ce122d2fb569372651e0b4b314";
const CANONICAL_SPEC_BLOB: &str = "d7ecc62df03eb1cf9456787b5cc7d916c414b258";
const MOMENT_SOURCE_BLOB: &str = "880309f6fca0965304975006b02504e695b1b8bd";

fn bounded(result: Value, budget: &Budget) -> Result<Value> {
	budget.check_deadline()?;
	ensure!(
		serde_json::to_vec(&result)?.len() <= MAX_OUTPUT_BYTES,
		"OUTPUT_BYTE_BUDGET"
	);
	budget.check_deadline()?;
	Ok(result)
}

fn analyze_inner(input: &ConditionalCompileInput, arithmetic: &mut Budget) -> Result<Value> {
	let data = input::decode(input, arithmetic)?;
	let n = data.probabilities.len();
	let m = data.cell_count;
	let d = data.drivers[0].len();
	let k = data.utilities[0].len();
	let (centered_driver, means) = center(&data.drivers, &data.probabilities, arithmetic)?;
	let (centered_utility, utility_means) =
		center(&data.utilities, &data.probabilities, arithmetic)?;
	let driver_rank = rank(&centered_driver, arithmetic)?;
	let augmented: Matrix = centered_driver
		.iter()
		.zip(&centered_utility)
		.map(|(a, b)| a.iter().chain(b).cloned().collect())
		.collect();
	let augmented_rank = rank(&augmented, arithmetic)?;
	ensure!(
		driver_rank < n && augmented_rank >= driver_rank,
		"INTERNAL_RANK_BOUNDS"
	);
	let mut result = json!({
		"schema": "hepta.ndu.conditional_compile_result.v1", "status": null,
		"source_commit": SOURCE_COMMIT, "canonical_spec_blob": CANONICAL_SPEC_BLOB,
		"moment_source_blob": MOMENT_SOURCE_BLOB, "support_atoms": n,
		"next_observation_cells": m, "driver_coordinates": d, "target_coordinates": k,
		"driver_rank": driver_rank, "augmented_target_rank": augmented_rank,
		"unrestricted_target_extension_dimension": augmented_rank - driver_rank,
		"universal_atomic_dimension_deficit": n - 1 - driver_rank,
		"universal_atomic_complete": driver_rank == n - 1,
		"conditional_driver_mean": means.iter().map(ToString::to_string).collect::<Vec<_>>(),
		"conditional_utility_mean": utility_means.iter().map(ToString::to_string).collect::<Vec<_>>(),
		"source_law_and_observer_verified": false, "shared_parameter_head_solved": false,
		"actual_checkpoint_tensor_binding": "UNAVAILABLE", "checkpoint_edit_authorized": false,
		"stochastic_fbsde_global_qualified": false, "external_efficacy_claimed": false,
		"model_forward_count": 0, "training_steps": 0, "checkpoint_mutation_count": 0
	});
	let driver_witnesses = observation_witnesses(&data.drivers, &data.cells);
	let target_witnesses = observation_witnesses(&data.utilities, &data.cells);
	result["nonobservable_driver_witnesses"] = json!(driver_witnesses);
	result["nonobservable_target_witnesses"] = json!(target_witnesses);
	if !driver_witnesses.is_empty() {
		result["status"] = json!("DENY_NONADAPTED_DRIVER");
	} else {
		ensure!(driver_rank < m, "INTERNAL_OBSERVABLE_RANK_BOUNDS");
		result["universal_observable_dimension_deficit"] = json!(m - 1 - driver_rank);
		result["universal_observable_complete"] = json!(driver_rank == m - 1);
		if !target_witnesses.is_empty() {
			result["status"] = json!("REQUIRES_DIFFERENT_FILTRATION_OR_TARGET");
		} else if driver_rank != d {
			result["status"] = json!("DENY_SINGULAR_CURRENT_PROFILE");
		} else {
			let moments = normal_equations(
				&centered_driver,
				&centered_utility,
				&data.probabilities,
				arithmetic,
			)?;
			let residual_rank = rank(&moments.residual, arithmetic)?;
			ensure!(
				residual_rank == augmented_rank - driver_rank,
				"INTERNAL_RESIDUAL_RANK_MISMATCH"
			);
			result["covariance"] = json!(strings(&moments.covariance));
			result["cross_moment_driver_by_utility"] = json!(strings(&moments.cross));
			result["coefficient_driver_by_utility"] = json!(strings(&moments.coefficient));
			result["atom_by_utility_residual"] = json!(strings(&moments.residual));
			result["target_residual_rank"] = json!(residual_rank);
			result["target_complete"] = json!(residual_rank == 0);
			if residual_rank == 0 {
				result["status"] = json!("COMPILED_FORMAL_CONDITIONAL_COEFFICIENTS");
			} else if d + residual_rank > 4 {
				result["status"] = json!("REQUIRES_NEW_DRIVER_DIMENSION_PROFILE");
			} else {
				result["status"] = json!("REQUIRES_DECLARED_OBSERVABLE_DRIVER_EXTENSION");
				let (_, independent_columns) = rref(&moments.residual, arithmetic, None)?;
				let basis: Matrix = moments
					.residual
					.iter()
					.map(|row| {
						independent_columns
							.iter()
							.map(|j| row[*j].clone())
							.collect()
					})
					.collect();
				result["residual_basis_target_columns"] = json!(independent_columns);
				result["mathematical_residual_basis"] = json!(strings(&basis));
				result["basis_is_admitted_runtime_driver"] = json!(false);
			}
		}
	}
	result["exact_arithmetic_operations"] = json!(arithmetic.operations);
	result["operation_limit"] = json!(MAX_OPERATIONS);
	result["intermediate_bit_limit"] = json!(MAX_INTERMEDIATE_BITS);
	bounded(result, arithmetic)
}

/// Analyze a typed request with the local cooperative five-second deadline.
pub fn analyze(input: &ConditionalCompileInput) -> Result<Value> {
	analyze_with_deadline(input, Instant::now() + MAX_TIME)
}

/// Retain the caller's earlier deadline. No host, file or model is accessed.
pub fn analyze_with_deadline(input: &ConditionalCompileInput, deadline: Instant) -> Result<Value> {
	analyze_inner(input, &mut Budget::new(deadline))
}

/// Analyze exact original JSON bytes; valid output additionally binds those bytes.
pub fn run_bytes(raw: &[u8]) -> Result<Value> {
	run_bytes_with_deadline(raw, Instant::now() + MAX_TIME)
}

/// Use original integer lexemes and a cooperative deadline capped at five seconds.
pub fn run_bytes_with_deadline(raw: &[u8], deadline: Instant) -> Result<Value> {
	let mut budget = Budget::new(deadline);
	budget.check_deadline()?;
	ensure!(raw.len() <= MAX_INPUT_BYTES, "INPUT_BYTE_BUDGET");
	// Struct duplicate/unknown fields are rejected. Objects in scalar positions
	// remain raw and are rejected as objects, never collapsed into a Value map.
	let input: ConditionalCompileInput =
		serde_json::from_slice(raw).context("EXACT_SCHEMA_REQUIRED")?;
	let mut result = analyze_inner(&input, &mut budget)?;
	result["input_bytes"] = json!(raw.len());
	let digest = Sha256::digest(raw)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect::<String>();
	result["input_sha256"] = json!(digest);
	bounded(result, &budget)
}

/// Encode a bounded result or a fail-closed DENY envelope, without trailing newline.
pub fn evaluate_bytes(raw: &[u8]) -> Result<Vec<u8>> {
	evaluate_bytes_with_deadline(raw, Instant::now() + MAX_TIME)
}

/// Preserve the caller's deadline and the reference CLI's denial envelope.
pub fn evaluate_bytes_with_deadline(raw: &[u8], deadline: Instant) -> Result<Vec<u8>> {
	let result = match run_bytes_with_deadline(raw, deadline) {
		Ok(result) => result,
		Err(error) => json!({
			"schema": "hepta.ndu.conditional_compile_result.v1", "status": "DENY",
			"reason": error.to_string(), "checkpoint_edit_authorized": false,
			"stochastic_fbsde_global_qualified": false, "model_forward_count": 0,
			"training_steps": 0, "checkpoint_mutation_count": 0
		}),
	};
	let encoded = serde_json::to_vec(&result)?;
	ensure!(encoded.len() <= MAX_OUTPUT_BYTES, "OUTPUT_BYTE_BUDGET");
	Ok(encoded)
}

#[cfg(test)]
#[path = "weight_conditional_compile_tests.rs"]
mod tests;
