// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit fixed-envelope action control with immutable source and atomic selector inverse.

use anyhow::{ensure, Context, Result};
use num_bigint::BigInt;
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub use super::weight_policy::{Operation, PublicSchedule};
use super::{
	rea_evidence::parse_unique_json,
	rea_files, runtime, weight_artifact,
	weight_certificate::exact::units,
	weight_config, weight_forward, weight_policy, weight_semantic,
	weight_semantic::core::{policy, policy::selector},
	weight_tensor::{ExactElementEdit, PatchTensorParams},
};

#[path = "weight_bellman_selector_research.rs"]
pub mod research;

const TENSOR: &str = "network.bellman-selector.f64";
const SCHEMA: &str = "hepta.fit53.bellman-envelope-selector-overlay.v1";
const MAX_BYTES: usize = 3 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	pub operation: Operation,
	/// Exactly the explicit bellman-envelope-selector raw policy-delta-guard profile.
	pub profile: String,
	pub expected_implementation_sha256: String,
	/// Original authenticated 4324-word workspace overlay; never edited.
	pub base_path: String,
	pub expected_base_sha256: String,
	/// Canonical neutral overlay: original base, frozen reference Q147, selector zero.
	pub path: String,
	pub expected_sha256: String,
	pub checkpoint_json: String,
	pub expected_checkpoint_sha256: String,
	/// Frozen Q147 plus the declared bank[7] analytic terminal program; original body and Belief stay protected.
	pub reference_checkpoint_json: String,
	pub expected_reference_checkpoint_sha256: String,
	pub worlds: Vec<PublicSchedule>,
	/// Declared one-time frozen-reference import cost in task-utility units.
	pub declared_reference_import_cost: f64,
	/// Separately declared one-time architecture change cost. Recurring inference cost is uncalibrated.
	pub declared_program_change_cost: f64,
	pub minimum_net_gain: f64,
}

fn sha(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

pub fn implementation_sha256() -> String {
	let mut hasher = Sha256::new();
	hasher.update(b"hepta.bellman-envelope-selector-implementation.v1\0");
	hasher.update(weight_policy::implementation_sha256().as_bytes());
	hasher.update(include_bytes!("weight_bellman_selector.rs"));
	hasher.update(include_bytes!("weight_bellman_selector_research.rs"));
	hasher.update(include_bytes!("weight_semantic/analytic_terminal.rs"));
	hasher.update(include_bytes!("weight_semantic/policy_selector.rs"));
	hasher.update(include_bytes!("weight_semantic/selector_exact.rs"));
	hasher.update(include_bytes!("weight_semantic/selector_graph.rs"));
	hasher
		.finalize()
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

/// Canonical in-memory import representation; this does not publish a file.
fn container(checkpoint: &str, reference: &str, base_sha: &str, values: &[f64]) -> Result<Vec<u8>> {
	ensure!(
		values.len() == selector::WORDS && values.iter().all(|x| x.is_finite()),
		"Bellman envelope selector container geometry"
	);
	let checkpoint_sha = sha(checkpoint.as_bytes());
	let reference_sha = sha(reference.as_bytes());
	let metadata = BTreeMap::from([
		("base_overlay_sha256", base_sha),
		("control_arithmetic_profile", selector::ARITHMETIC),
		(
			"layout_version",
			"immutable-base4324-frozen-reference-Q147-selector1.v1",
		),
		("original_checkpoint_json", checkpoint),
		("original_checkpoint_sha256", checkpoint_sha.as_str()),
		("reference_checkpoint_json", reference),
		("reference_checkpoint_sha256", reference_sha.as_str()),
		("reference_score_program", selector::REFERENCE_PROGRAM),
		("schema", SCHEMA),
	]);
	let descriptor = BTreeMap::from([
		("data_offsets", json!([0, selector::WORDS * 8])),
		("dtype", json!("F64")),
		("shape", json!([selector::WORDS])),
	]);
	let header = BTreeMap::from([
		("__metadata__", serde_json::to_value(metadata)?),
		(TENSOR, serde_json::to_value(descriptor)?),
	]);
	let mut header = serde_json::to_vec(&header)?;
	while !header.len().is_multiple_of(8) {
		header.push(b' ');
	}
	let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
	bytes.extend(header);
	bytes.extend(values.iter().flat_map(|x| x.to_le_bytes()));
	ensure!(
		bytes.len() <= MAX_BYTES,
		"Bellman envelope selector container byte budget"
	);
	Ok(bytes)
}

fn prepare(params: &Params) -> Result<(policy::Program, Vec<ExactElementEdit>, Value)> {
	ensure!(
		serde_json::to_vec(params)?.len() <= MAX_BYTES,
		"Bellman envelope selector request byte budget"
	);
	ensure!(
		params.profile == selector::PROFILE,
		"unsupported Bellman envelope selector profile"
	);
	for pin in [
		&params.expected_implementation_sha256,
		&params.expected_base_sha256,
		&params.expected_sha256,
		&params.expected_checkpoint_sha256,
		&params.expected_reference_checkpoint_sha256,
	] {
		ensure!(
			weight_config::valid_sha256(pin),
			"Bellman envelope selector identity encoding"
		);
	}
	ensure!(
		params.expected_implementation_sha256 == implementation_sha256(),
		"Bellman envelope selector compiled implementation identity differs"
	);
	ensure!(
		params.checkpoint_json.len() <= 1024 * 1024
			&& params.reference_checkpoint_json.len() <= 1024 * 1024,
		"Bellman envelope selector checkpoint byte budget"
	);
	ensure!(
		sha(params.checkpoint_json.as_bytes()) == params.expected_checkpoint_sha256
			&& sha(params.reference_checkpoint_json.as_bytes())
				== params.expected_reference_checkpoint_sha256,
		"Bellman envelope selector checkpoint identity differs"
	);
	ensure!(
		!params.worlds.is_empty() && params.worlds.len() <= selector::MAX_WORLDS,
		"Bellman envelope selector cohort size"
	);
	for world in &params.worlds {
		ensure!(
			world.public_json.len() <= 16 * 1024
				&& weight_config::valid_sha256(&world.expected_public_sha256)
				&& sha(world.public_json.as_bytes()) == world.expected_public_sha256,
			"Bellman envelope selector public schedule identity"
		);
		parse_unique_json(world.public_json.as_bytes())?;
	}
	ensure!(
		params.declared_reference_import_cost.is_finite()
			&& params.declared_reference_import_cost >= 0.
			&& params.declared_program_change_cost.is_finite()
			&& params.declared_program_change_cost >= 0.
			&& params.minimum_net_gain.is_finite()
			&& params.minimum_net_gain >= 0.,
		"Bellman envelope selector norm or value threshold"
	);
	let mut program = policy::admit_analytic_terminal(
		parse_unique_json(params.checkpoint_json.as_bytes())?,
		parse_unique_json(params.reference_checkpoint_json.as_bytes())?,
	)?;

	let mut square = BigInt::from(0_u8);
	let mut original_square = BigInt::from(0_u8);
	let mut original_l1 = BigInt::from(0_u8);
	let mut maximum_absolute = BigInt::from(0_u8);
	let mut edits = Vec::new();
	let absolute = |n: BigInt| if n < BigInt::from(0_u8) { -n } else { n };
	for (index, (old, new)) in program.before.iter().zip(&program.after).enumerate() {
		if index < policy::NETWORK_WORDS {
			ensure!(
				old.to_bits() == new.to_bits(),
				"immutable Bellman envelope selector base changed"
			);
		} else if index == selector::SELECTOR_INDEX {
			ensure!(
				old.to_bits() == 0 && new.to_bits() == 1_f64.to_bits(),
				"Bellman envelope selector architecture selector must change exactly zero to one"
			);
		} else {
			let before = units(old.to_bits())?;
			let after = units(new.to_bits())?;
			let difference = after - &before;
			square += &difference * &difference;
			original_square += &before * &before;
			original_l1 += absolute(before);
			maximum_absolute = maximum_absolute.max(absolute(difference));
		}
		if old.to_bits() != new.to_bits() {
			ensure!(
				(policy::NETWORK_WORDS..selector::WORDS).contains(&index),
				"patch leaves declared program tail"
			);
			edits.push(ExactElementEdit {
				index: index as u64,
				expected_hex: old
					.to_le_bytes()
					.iter()
					.map(|b| format!("{b:02x}"))
					.collect(),
				replacement_hex: new
					.to_le_bytes()
					.iter()
					.map(|b| format!("{b:02x}"))
					.collect(),
			});
		}
	}
	// The original Q domain is fixed by this profile, not a caller-widenable radius.
	ensure!(
		&square * 4_u8 <= original_square,
		"Q147 exact displacement exceeds original R0 squared = ||q0|| squared / 4"
	);
	ensure!(
		&maximum_absolute * 2_u8 <= original_l1,
		"Q147 exact displacement exceeds original B0 = ||q0||1 / 2"
	);
	ensure!(
		!edits.is_empty() && edits.len() <= 148,
		"Bellman envelope selector tail edit count"
	);
	let selector_units = units(1_f64.to_bits())?;
	let entire_square = &selector_units * &selector_units;
	let reference_changed_q_words = edits.len() - 1;
	selector::bind_reference(&mut program)?;
	edits = vec![ExactElementEdit {
		index: selector::SELECTOR_INDEX as u64,
		expected_hex: "0000000000000000".into(),
		replacement_hex: "000000000000f03f".into(),
	}];
	let budget = json!({
  "within_Q147_budget":true,"elements_checked":selector::WORDS,"immutable_base_words":policy::NETWORK_WORDS,
  "mutable_Q_words":0,"frozen_reference_Q_words":147,"reference_changed_Q_words_from_original":reference_changed_q_words,
  "architecture_selector_words":1,"actual_changed_words":edits.len(),
  "reference_Q_squared_displacement_from_original_integer_hex":square.to_str_radix(16),"squared_unit_binary_exponent":-2148,
  "original_Q_squared_norm_integer_hex":original_square.to_str_radix(16),
  "original_Q_l1_integer_hex":original_l1.to_str_radix(16),"linear_unit_binary_exponent":-1074,
  "maximum_Q_absolute_displacement_integer_hex":maximum_absolute.to_str_radix(16),
  "R0_definition":"exact ||q0||2 squared / 4; tested as 4 * ||delta||2 squared <= ||q0||2 squared",
  "B0_definition":"exact ||q0||1 / 2; tested separately for every Q coordinate",
  "selector_transition":{"before_word":"0000000000000000","after_word":"000000000000f03f",
    "meaning":"discrete original-score program to fixed-envelope action controller","included_in_Q_radius":false},
  "whole_program_squared_displacement_integer_hex":entire_square.to_str_radix(16),
  "same_architecture_weight_edit_claimed":false,"Q_radius_is_not_whole_program_radius":true,
  "artifact_patch_scope":"standard","generic_edit_limit_unchanged":1024,
  "arithmetic":"reference head admitted under original exact binary64 Q budget; reference stays immutable in this transaction; only structural selector changes",
  "reference_program":selector::REFERENCE_PROGRAM,"reference_Q_words_modified_in_transaction":false});

	Ok((program, edits, budget))
}

async fn authenticate(
	file: &mut tokio::fs::File,
	expected_sha: &str,
	params: &Params,
	values: &[f64],
) -> Result<()> {
	let before = file.metadata().await?;
	ensure!(
		before.is_file() && before.len() <= MAX_BYTES as u64,
		"Bellman envelope selector regular file budget"
	);
	let (digest, bytes) =
		weight_forward::capture(file, before.len(), 0, before.len() as usize).await?;
	#[cfg(unix)]
	rea_files::ensure_unchanged(&before, &file.metadata().await?)?;
	ensure!(
		digest == expected_sha,
		"Bellman envelope selector complete file identity differs"
	);
	ensure!(
		bytes
			== container(
				&params.checkpoint_json,
				&params.reference_checkpoint_json,
				&params.expected_base_sha256,
				values
			)?,
		"Bellman envelope selector complete canonical metadata or payload differs"
	);
	Ok(())
}

fn total_cost_upper(params: &Params) -> Result<f64> {
	let sum = params.declared_reference_import_cost + params.declared_program_change_cost;
	let upper = if sum == 0. { 0. } else { sum.next_up() };
	ensure!(
		upper.is_finite(),
		"declared total edit cost is not finitely enclosed"
	);
	Ok(upper)
}

async fn compare(
	program: policy::Program,
	params: &Params,
	deadline: Instant,
	neutral: bool,
) -> Result<Value> {
	let worlds: Vec<_> = params
		.worlds
		.iter()
		.map(|w| (w.public_json.clone(), w.expected_public_sha256.clone()))
		.collect();
	let cost = if neutral {
		0.
	} else {
		total_cost_upper(params)?
	};
	let minimum = if neutral { 0. } else { params.minimum_net_gain };
	tokio::task::spawn_blocking(move || {
		selector::compare(&program, &worlds, cost, minimum, deadline)
	})
	.await
	.context("Bellman envelope selector value worker failed")?
}

fn neutral_verified(value: &Value) -> bool {
	value["complete_requested_cohort_evaluated"] == true
		&& value["all_state_gross_noninferiority"] == true
		&& value["worlds"].as_array().is_some_and(|rows| {
			rows.iter().all(|row| {
				row["changed_actions"] == 0
					&& row["root_gross_gain"]["lo"] == 0.
					&& row["root_gross_gain"]["hi"] == 0.
			})
		})
}

async fn run_with_roots(params: Params, roots: &[PathBuf], state: &Path) -> Result<Value> {
	let start = Instant::now();
	let deadline = start + Duration::from_secs(30);
	let (program, edits, budget) = prepare(&params)?;
	for path in [&params.base_path, &params.path] {
		ensure!(
			!Path::new(path).starts_with(state),
			"Bellman envelope selector input must be a workspace source"
		);
	}
	let (mut base, _) = rea_files::open_confined(Path::new(&params.base_path), roots).await?;
	let (mut neutral, _) = rea_files::open_confined(Path::new(&params.path), roots).await?;
	tokio::time::timeout(Duration::from_secs(60), async {
		weight_policy::authenticate(
			&mut base,
			&params.expected_base_sha256,
			&params.checkpoint_json,
			&program.before[..policy::NETWORK_WORDS],
		)
		.await?;
		authenticate(
			&mut neutral,
			&params.expected_sha256,
			&params,
			&program.before,
		)
		.await
	})
	.await
	.context("Bellman envelope selector source authentication timeout")??;
	drop(base);
	drop(neutral);
	let patch = PatchTensorParams {
		path: params.path.clone(),
		expected_sha256: params.expected_sha256.clone(),
		tensor_name: TENSOR.into(),
		edits,
	};
	let mut result = json!({
		"schema":"hepta.weight.bellman-envelope-selector-guard.v1","profile":params.profile,
		"implementation_sha256":implementation_sha256(),"request_sha256":sha(&serde_json::to_vec(&params)?),
		"base_sha256":params.expected_base_sha256,"neutral_sha256":params.expected_sha256,
		"checkpoint_sha256":params.expected_checkpoint_sha256,
		"reference_checkpoint_sha256":params.expected_reference_checkpoint_sha256,
		"budget":budget,"source_modified":false,"production_eligible":false,
		"architecture_words":4472,"original_architecture_words":4324,
		"native_neutral_file_creation_claimed":false,"process_crash_compensation_claimed":false,
		"independent_holdout_verified":false,"external_environment_authenticated":false,
		"inference_cost_independently_calibrated":false,"all_state_net_noninferiority_claimed":false,
		"recurring_inference_cost_in_value_objective":false,
		"same_architecture_weight_edit_claimed":false,
		"reference_score_program":selector::REFERENCE_PROGRAM,
		"neural_parameter_mutation_claimed":false,
		"reference_strict_gain_required":false,
		"declared_reference_import_cost":params.declared_reference_import_cost,
		"declared_program_change_cost":params.declared_program_change_cost,
		"declared_total_cost_upper":total_cost_upper(&params)?,
		"cost_semantics":"all-state gross quality plus uniform-cohort mean gain over original KEEP minus separately declared one-time frozen-reference and structural costs; frozen analytic reference requires only all-state noninferiority; total rounded upward",
		"derived_patch":{"tensor":TENSOR,"changed_words":patch.edits.len(),
			"canonical_patch_sha256":sha(&serde_json::to_vec(&patch)?),
			"exact_edit_preview":patch.edits.iter().take(16).collect::<Vec<_>>(),
			"preview_truncated":patch.edits.len()>16},
	});
	if matches!(params.operation, Operation::Plan) {
		result["operation"] = json!("plan");
		result["quality"] = compare(program, &params, deadline, false).await?;
		result["accepted"] = result["quality"]["accepted"].clone();
		result["artifacts_published"] = json!(false);
		result["wall_seconds"] = json!(start.elapsed().as_secs_f64());
		return Ok(result);
	}
	let neutral_program = selector::neutral(&program)?;
	let before = program.before.clone();
	let after = program.after.clone();
	let candidate = weight_artifact::apply_with_roots(patch, roots, state, None, None).await?;
	let id = candidate["artifact_id"]
		.as_str()
		.context("Bellman envelope selector candidate identity missing")?
		.to_string();
	// No ordinary evaluation error escapes publication without the same inverse.
	let quality = async {
		let (mut file, _, digest) = weight_artifact::open_pinned_artifact(&id, state).await?;
		authenticate(&mut file, &digest, &params, &after).await?;
		compare(program, &params, deadline, false).await
	}
	.await;
	let restoration = async {
		let receipt = weight_artifact::restore_with_state(&id, state).await?;
		let restored_id = receipt["artifact_id"]
			.as_str()
			.context("Bellman envelope selector inverse identity missing")?;
		let (mut file, _, digest) =
			weight_artifact::open_pinned_artifact(restored_id, state).await?;
		ensure!(
			digest == params.expected_sha256,
			"inverse did not reproduce neutral container hash"
		);
		authenticate(&mut file, &digest, &params, &before).await?;
		Ok::<_, anyhow::Error>(receipt)
	}
	.await;
	let restored_semantics = if restoration.is_ok() {
		compare(neutral_program, &params, deadline, true).await
	} else {
		Err(anyhow::anyhow!(
			"inverse bytes not authenticated; no restored program forward"
		))
	};
	let base_preserved = async {
		let (mut file, _) = rea_files::open_confined(Path::new(&params.base_path), roots).await?;
		weight_policy::authenticate(
			&mut file,
			&params.expected_base_sha256,
			&params.checkpoint_json,
			&before[..policy::NETWORK_WORDS],
		)
		.await
	}
	.await;
	result["operation"] = json!("roundtrip");
	result["artifacts_published"] = json!(true);
	result["candidate"] = candidate;
	result["quality"] = match quality {
		Ok(value) => value,
		Err(error) => json!({"accepted":false,"verdict":"INCOMPLETE_OR_INVALID_EVALUATION",
			"error":format!("{error:#}"),"full_requested_cohort_qualified":false}),
	};
	match restoration {
		Ok(receipt) => {
			result["restoration"] = receipt;
			result["restored_neutral_bytes"] = json!(true);
		}
		Err(error) => {
			result["restored_neutral_bytes"] = json!(false);
			result["restoration_error"] = json!(format!("{error:#}"));
		}
	}
	result["restoration_semantics"] = match restored_semantics {
		Ok(value) => value,
		Err(error) => {
			json!({"complete_requested_cohort_evaluated":false,"error":format!("{error:#}")})
		}
	};
	result["restored_original_score_program_verified"] =
		json!(neutral_verified(&result["restoration_semantics"]));
	result["original_base_preserved"] = json!(base_preserved.is_ok());
	if let Err(error) = base_preserved {
		result["base_identity_error"] = json!(format!("{error:#}"));
	}
	result["accepted"] = json!(
		result["quality"]["accepted"] == true
			&& result["restored_neutral_bytes"] == true
			&& result["original_base_preserved"] == true
			&& result["restored_original_score_program_verified"] == true
	);
	result["wall_seconds"] = json!(start.elapsed().as_secs_f64());
	Ok(result)
}

pub async fn evaluate(params: Params) -> Result<String> {
	let worker = weight_semantic::acquire_shared_worker()?;
	let config = runtime::runtime_config()?;
	let roots = config.controller_workspace_roots.clone();
	let state = config.state_dir.clone();
	let admission = if matches!(params.operation, Operation::Roundtrip) {
		Some(runtime::effect_owner_fence::admit_new_effect().await?)
	} else {
		None
	};
	tokio::spawn(async move {
		let _worker = worker;
		let _admission = admission;
		let value = run_with_roots(params, &roots, &state).await?;
		weight_semantic::encode_result(&value)
	})
	.await
	.context("Bellman envelope selector retained owner failed")?
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_bellman_selector_tests.rs"]
mod tests;
