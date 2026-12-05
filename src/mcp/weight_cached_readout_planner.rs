// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Read-only parent capacity admission. No caller can deserialize a certificate.

use anyhow::{ensure, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::{
	baseline, capacity, deadline, implementation_sha256, journal, packet, semantic,
	ReferenceRequest, SCIENCE_SECONDS,
};

#[derive(Debug, Serialize)]
enum Conclusion {
	IneligibleDomain,
	InconclusiveOverflow,
	BaselineUnavailable,
	RawAccuracyCeiling,
	NativeNestedF32CapacityExcluded,
}

#[derive(Debug, Serialize)]
struct NumericalReport {
	conclusion: Conclusion,
	capacity_screen: Option<capacity::Report>,
	native_parent_baseline: Option<baseline::Report>,
	refusal: Option<String>,
	raw_accuracy_strict_improvement_excluded: bool,
	pair_gap_loss_improvement_excluded: bool,
	brier_or_calibration_improvement_excluded: bool,
	ndu_or_economic_improvement_excluded: bool,
}

fn incomplete(
	conclusion: Conclusion,
	screen: Option<capacity::Report>,
	error: String,
) -> NumericalReport {
	NumericalReport {
		conclusion,
		capacity_screen: screen,
		native_parent_baseline: None,
		refusal: Some(error.chars().take(4096).collect()),
		raw_accuracy_strict_improvement_excluded: false,
		pair_gap_loss_improvement_excluded: false,
		brier_or_calibration_improvement_excluded: false,
		ndu_or_economic_improvement_excluded: false,
	}
}

fn measure(inputs: &packet::Inputs, until: Instant) -> Result<NumericalReport> {
	let input = capacity::Input {
		hidden: &inputs.hidden,
		targets: &inputs.targets,
		base_weight: &inputs.base_weight,
		base_bias: inputs.base_bias,
		parent_a: &inputs.parent_a,
		fixed_b: inputs.fixed_b,
		parent_merged_head: &inputs.parent_merged_head,
	};
	let screen = match capacity::screen(&input, until) {
		Ok(value) => value,
		Err(error) => {
			return Ok(incomplete(
				Conclusion::IneligibleDomain,
				None,
				format!("{error:#}"),
			))
		}
	};
	if screen.inconclusive_overflow_pairs != 0 {
		return Ok(incomplete(
			Conclusion::InconclusiveOverflow,
			Some(screen),
			"At least one row lacks the uniform overflow premise; no family exclusion issued."
				.into(),
		));
	}
	let observed = match baseline::evaluate(&input, until) {
		Ok(value) => value,
		Err(error) => {
			return Ok(incomplete(
				Conclusion::BaselineUnavailable,
				Some(screen),
				format!("{error:#}"),
			))
		}
	};
	ensure!(
		observed.correct_count <= screen.optimistic_training32_argmax_correct_upper,
		"native parent baseline contradicts the proved capacity ceiling; no certificate issued"
	);
	let excluded = observed.correct_count == screen.optimistic_training32_argmax_correct_upper;
	Ok(NumericalReport {
		conclusion: if excluded {
			Conclusion::NativeNestedF32CapacityExcluded
		} else {
			Conclusion::RawAccuracyCeiling
		},
		capacity_screen: Some(screen),
		native_parent_baseline: Some(observed),
		refusal: None,
		raw_accuracy_strict_improvement_excluded: excluded,
		pair_gap_loss_improvement_excluded: false,
		brier_or_calibration_improvement_excluded: false,
		ndu_or_economic_improvement_excluded: false,
	})
}

async fn readonly_roots(roots: &[PathBuf]) -> Result<Vec<PathBuf>> {
	let roots = roots.to_vec();
	tokio::task::spawn_blocking(move || {
		ensure!(
			!roots.is_empty() && roots.len() <= 64,
			"cached capacity roots are missing or excessive"
		);
		roots
			.iter()
			.map(|root| journal::absolute_directory(root, false).map(|value| value.0))
			.collect::<Result<Vec<_>>>()
	})
	.await
	.context("cached capacity root authentication failed")?
}

pub(super) async fn plan(reference: ReferenceRequest, roots: &[PathBuf]) -> Result<Value> {
	let until = Instant::now() + Duration::from_secs(SCIENCE_SECONDS);
	let roots = readonly_roots(roots).await?;
	let mut admitted = packet::Admitted::capture_reference(&reference, &roots, until).await?;
	let inputs = admitted.inputs.clone();
	let result = tokio::task::spawn_blocking(move || measure(&inputs, until))
		.await
		.context("cached capacity numerical worker failed")??;
	admitted.recheck(&roots, until).await?;
	deadline(until)?;
	Ok(json!({
		"schema":"hepta.cached-readout.capacity-plan.v1",
		"scope":{
			"profile":capacity::PROFILE,"semantics":"hepta.laya.cached-capacity-parent-software-f32.v1",
			"numerical_operator_profile":semantic::PROFILE,"implementation_sha256":implementation_sha256(),
			"source_fingerprint_is_complete_execution_closure":false,
			"full_model_feature_provenance_verified":false,"torch_hip_operator_equivalence_proven":false,
			"independent_holdout_proven":false,"ndu_value_proven":false,
			"end_to_end_model_quality_proven":false,"activation_authority":false,
			"maximum_concurrent_workers":1,"science_cooperative_deadline_seconds":SCIENCE_SECONDS,
			"cooperative_deadline_is_hard_wall_limit":false,
		},
		"family":{
			"fixed_cached_rows":semantic::ROWS,"options_per_row":semantic::OPTIONS,"width":semantic::WIDTH,
			"fixed_hidden_targets_base_bias_b_and_other_layers":true,"only_scorer3_a_may_vary":true,
			"finite_f32_candidate_words_required":true,"represented_software_merged_head_squared_multiplier":40000,
			"tighter_global_norm_gate_is_a_subset_only":true,
			"covers_other_backends_or_changed_b_or_features":false,"claims_winners_unchanged":false,
		},
		"source_provenance":admitted.provenance,"source_bytes_and_identity_rechecked":true,
		"candidate_members_authenticated_for_packet_custody_only":true,
		"candidate_parameters_used_in_capacity_arithmetic":false,
		"publication_performed":false,"weight_journal_created":false,"reservation_created":false,
		"native_artifact_created":false,"state_directory_created":false,"parent_path_modified":false,
		"normal_mcp_request_auditing_is_separate":true,"new_model_forwards":0,"new_gradients":0,
		"numerical_report":result,
	}))
}

#[cfg(test)]
#[path = "weight_cached_readout_planner_tests.rs"]
mod tests;
