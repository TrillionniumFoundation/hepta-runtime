// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact represented-span qualification composed with the existing F32 session owner.
//! This module supplies no new publication, inverse, activation or task execution path.

use super::{transaction, F32GuardInput, SessionAuthority};
use anyhow::{anyhow, ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

use crate::mcp::{
	runtime::effect_owner_fence::AdmissionPermit, weight_config, weight_span, weight_span_artifact,
	weight_tensor,
};

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpanGuardInput {
	pub guard: F32GuardInput,
	/// C rows, in the same complete input coordinate order as guard.inputs.
	pub protected_inputs: Vec<Vec<f32>>,
	/// R[row,output]. K is exactly guard.inputs, widened losslessly from F32.
	pub target_increments: Vec<Vec<f64>>,
	/// A declared upstream generator pin. This route does not execute that generator.
	pub feature_generator_sha256: String,
}

fn validate(input: &SpanGuardInput, authority: &SessionAuthority) -> Result<()> {
	let selected = &authority.allowed_readout;
	ensure!((1..=256).contains(&selected.columns) && (1..=8).contains(&selected.outputs),
		"span transactions require a complete stored F32 matrix with at most 256 columns and eight outputs; no coordinate truncation");
	crate::mcp::weight_forward::check_inputs(
		&input.guard.inputs,
		Some(&input.guard.bias),
		selected.outputs,
		selected.columns,
	)?;
	ensure!(
		input.protected_inputs.len() + input.guard.inputs.len() <= 256,
		"span transactions allow at most 256 protected and edit rows in total"
	);
	ensure!(
		input
			.protected_inputs
			.iter()
			.all(|row| row.len() == selected.columns && row.iter().all(|x| x.is_finite())),
		"protected features must be finite and use the complete admitted input coordinates"
	);
	ensure!(
		input.target_increments.len() == input.guard.inputs.len()
			&& input
				.target_increments
				.iter()
				.all(|row| row.len() == selected.outputs && row.iter().all(|x| x.is_finite())),
		"target increments must be finite and match every fixed input row and output"
	);
	ensure!(
		weight_config::valid_sha256(&input.feature_generator_sha256),
		"span transactions require a complete declared feature generator SHA-256"
	);
	Ok(())
}

fn implementation_sources() -> BTreeMap<&'static str, String> {
	[
		(
			"span_session",
			include_bytes!("rea_model_session_span.rs").as_slice(),
		),
		("span_core", include_bytes!("weight_span.rs").as_slice()),
		(
			"represented_candidate",
			include_bytes!("weight_span_candidate.rs").as_slice(),
		),
		(
			"session_weight",
			include_bytes!("rea_model_session_weight.rs").as_slice(),
		),
		(
			"session_transaction",
			include_bytes!("rea_model_session_weight_transaction.rs").as_slice(),
		),
	]
	.into_iter()
	.map(|(name, bytes)| (name, super::super::hash(bytes)))
	.collect()
}

/// Includes the full fixed-row guard, C, R, declared upstream identity and server authority.
/// The resulting pin is serialized in the original journal's server-created authority.
pub(super) fn contract_sha256(
	input: &SpanGuardInput,
	authority: &SessionAuthority,
) -> Result<String> {
	validate(input, authority)?;
	ensure!(
		authority.span_contract_sha256.is_none(),
		"span contract is already bound"
	);
	let contract = json!({"schema":"hepta.rea.f32-span-contract.v1", "input":input,
		"session_authority":authority, "listed_source_sha256":implementation_sources(),
		"source_fingerprint_is_complete_execution_closure":false,
		"parameter_order":"stored weight[output,coordinate]; displacement D[coordinate,output]",
		"feature_generator_independently_executed":false});
	Ok(super::super::hash(&serde_json::to_vec(&contract)?))
}

fn encoded(values: impl Iterator<Item = f64>) -> (String, String) {
	let bytes: Vec<_> = values.flat_map(f64::to_le_bytes).collect();
	(
		bytes.iter().map(|b| format!("{b:02x}")).collect(),
		super::super::hash(&bytes),
	)
}

fn operand(hex: &str) -> Result<f64> {
	let bytes = weight_tensor::unhex(hex)?;
	let value = f32::from_le_bytes(
		bytes
			.as_slice()
			.try_into()
			.context("span edit must contain four F32 bytes")?,
	);
	ensure!(value.is_finite(), "span edit operand must be finite F32");
	Ok(f64::from(value))
}

fn candidate(
	input: &SpanGuardInput,
	authority: &SessionAuthority,
) -> Result<weight_span::candidate::CandidateParams> {
	validate(input, authority)?;
	let selected = &authority.allowed_readout;
	let mut before = vec![0.; selected.columns * selected.outputs];
	let mut after = before.clone();
	let mut seen = BTreeSet::new();
	for edit in &input.guard.edits {
		let stored = usize::try_from(edit.index)?;
		ensure!(
			stored < before.len() && seen.insert(stored),
			"span edit coordinates must be unique and inside the admitted matrix"
		);
		let at = (stored % selected.columns) * selected.outputs + stored / selected.columns;
		before[at] = operand(&edit.expected_hex)?;
		after[at] = operand(&edit.replacement_hex)?;
	}
	let (protected_f64_le_hex, expected_protected_sha256) = encoded(
		input
			.protected_inputs
			.iter()
			.flatten()
			.map(|x| f64::from(*x)),
	);
	let (edit_f64_le_hex, expected_edit_sha256) =
		encoded(input.guard.inputs.iter().flatten().map(|x| f64::from(*x)));
	let (residual_f64_le_hex, expected_residual_sha256) =
		encoded(input.target_increments.iter().flatten().copied());
	let (before_f64_le_hex, expected_before_sha256) = encoded(before.into_iter());
	let (after_f64_le_hex, expected_after_sha256) = encoded(after.into_iter());
	Ok(weight_span::candidate::CandidateParams {
		constraints: weight_span::SpanParams {
			parent_sha256: authority.parent_sha256.clone(),
			feature_generator_sha256: input.feature_generator_sha256.clone(),
			columns: selected.columns,
			outputs: selected.outputs,
			protected_rows: input.protected_inputs.len(),
			edit_rows: input.guard.inputs.len(),
			protected_f64_le_hex,
			expected_protected_sha256,
			edit_f64_le_hex,
			expected_edit_sha256,
			residual_f64_le_hex,
			expected_residual_sha256,
			maximum_update_l2_norm: input.guard.maximum_update_l2_norm,
		},
		before_f64_le_hex,
		expected_before_sha256,
		after_f64_le_hex,
		expected_after_sha256,
	})
}

async fn check(
	input: &SpanGuardInput,
	expected_journal_id: Option<&str>,
	authority: &SessionAuthority,
) -> Result<Value> {
	let permit = weight_span_artifact::planner_permit()?;
	let params = candidate(input, authority)?;
	// This authenticates every old edit operand, the complete immutable parent,
	// complete matrix payload and separately stored bias through the original path.
	let prepared = Box::pin(transaction::prepare(input.guard.clone(), authority.clone())).await?;
	if let Some(expected) = expected_journal_id {
		ensure!(
			prepared["journal_id"] == expected,
			"span request differs from its prepared original journal identity; no effect requested"
		);
	}
	let proof = tokio::task::spawn_blocking(move || {
		let _retained_permit = permit;
		weight_span::candidate::evaluate(params)
	})
	.await
	.context("represented span arithmetic worker failed")??;
	authority.revalidate().await?;
	let qualified = proof["candidate_equations_and_radius_verified"] == true;
	let mut result = prepared;
	result["schema"] = json!("hepta.rea.session-f32-span-preparation.v1");
	result["span_candidate_qualified"] = json!(qualified);
	result["span_contract_sha256"] = json!(authority.span_contract_sha256);
	result["span"] = json!({"proof":proof, "edit_operand_bytes_independently_authenticated":true,
		"complete_parent_and_matrix_payload_independently_authenticated":true,
		"unlisted_coordinates_have_zero_displacement":true, "stored_bias_read_only":true,
		"feature_generator_independently_executed":false,
		"floating_forward_preservation_verified":false, "nonlinear_preservation_verified":false,
		"quality_improvement_verified":false, "listed_source_sha256":implementation_sources(),
		"source_fingerprint_is_complete_execution_closure":false});
	Ok(result)
}

pub(super) async fn prepare(input: SpanGuardInput, authority: SessionAuthority) -> Result<Value> {
	check(&input, None, &authority).await
}

pub(super) async fn roundtrip(
	input: SpanGuardInput,
	expected_journal_id: String,
	authority: SessionAuthority,
	owner_admission: AdmissionPermit,
) -> Result<Value> {
	let prepared = check(&input, Some(&expected_journal_id), &authority).await?;
	if prepared["span_candidate_qualified"] != true {
		return Ok(prepared);
	}
	let mut result = Box::pin(transaction::roundtrip(
		input.guard,
		expected_journal_id,
		authority,
		owner_admission,
	))
	.await?;
	ensure!(
		result.is_object(),
		"existing transaction returned no original identity receipt"
	);
	result["schema"] = json!("hepta.rea.session-f32-span-roundtrip.v1");
	result["span_candidate_qualified"] = json!(true);
	result["span_contract_sha256"] = prepared["span_contract_sha256"].clone();
	result["span"] = prepared
		.get("span")
		.cloned()
		.ok_or_else(|| anyhow!("span proof receipt missing"))?;
	Ok(result)
}
