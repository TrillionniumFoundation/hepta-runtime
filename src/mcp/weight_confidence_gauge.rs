// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Immutable-base confidence-gauge plans and standard-budget reversible artifacts.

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
	weight_semantic::core::{confidence_gauge as gauge, policy},
	weight_tensor::{ExactElementEdit, PatchTensorParams},
};

#[path = "weight_confidence_gauge_research.rs"]
pub mod research;

const TENSOR: &str = "network.gauge.f64";
const SCHEMA: &str = "hepta.fit53.confidence-gauge-overlay.v1";
const MAX_BYTES: usize = 3 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	pub operation: Operation,
	/// Exactly hepta.joint-renewal.confidence-gauge.normalized-policy-delta-guard.v1.
	pub profile: String,
	pub expected_implementation_sha256: String,
	/// Original authenticated 4324-word workspace overlay; never edited.
	pub base_path: String,
	pub expected_base_sha256: String,
	/// Separately prepared canonical neutral 4373-word workspace overlay.
	pub path: String,
	pub expected_sha256: String,
	pub checkpoint_json: String,
	pub expected_checkpoint_sha256: String,
	/// B-only source: every physical/body/Q word must equal the original checkpoint.
	pub candidate_checkpoint_json: String,
	pub expected_candidate_checkpoint_sha256: String,
	pub worlds: Vec<PublicSchedule>,
	/// Exact F64 radius applied only to the appended 49-word displacement.
	pub maximum_update_l2_norm: f64,
	/// Declared one-time cost; added inference cost is not independently calibrated.
	pub declared_edit_cost: f64,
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
	hasher.update(b"hepta.confidence-gauge-implementation.v1\0");
	hasher.update(weight_policy::implementation_sha256().as_bytes());
	hasher.update(include_bytes!("weight_confidence_gauge.rs"));
	hasher.update(include_bytes!("weight_confidence_gauge_research.rs"));
	hasher
		.finalize()
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

/// Canonical in-memory import representation; this does not publish a file.
pub(super) fn container(checkpoint: &str, base_sha: &str, values: &[f64]) -> Result<Vec<u8>> {
	ensure!(
		values.len() == gauge::WORDS && values.iter().all(|x| x.is_finite()),
		"confidence-gauge container geometry"
	);
	let checkpoint_sha = sha(checkpoint.as_bytes());
	let metadata = BTreeMap::from([
		("base_overlay_sha256", base_sha),
		("control_arithmetic_profile", gauge::ARITHMETIC),
		("layout_version", "immutable-base4324-appended-belief49.v1"),
		("original_checkpoint_json", checkpoint),
		("original_checkpoint_sha256", checkpoint_sha.as_str()),
		("schema", SCHEMA),
	]);
	let descriptor = BTreeMap::from([
		("data_offsets", json!([0, gauge::WORDS * 8])),
		("dtype", json!("F64")),
		("shape", json!([gauge::WORDS])),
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
		"confidence-gauge container byte budget"
	);
	Ok(bytes)
}

fn prepare(params: &Params) -> Result<(policy::Program, Vec<ExactElementEdit>, Value)> {
	ensure!(
		serde_json::to_vec(params)?.len() <= MAX_BYTES,
		"confidence-gauge request byte budget"
	);
	ensure!(
		params.profile == gauge::PROFILE,
		"unsupported confidence-gauge profile"
	);
	for pin in [
		&params.expected_implementation_sha256,
		&params.expected_base_sha256,
		&params.expected_sha256,
		&params.expected_checkpoint_sha256,
		&params.expected_candidate_checkpoint_sha256,
	] {
		ensure!(
			weight_config::valid_sha256(pin),
			"confidence-gauge identity encoding"
		);
	}
	ensure!(
		params.expected_implementation_sha256 == implementation_sha256(),
		"confidence-gauge compiled implementation identity differs"
	);
	ensure!(
		params.checkpoint_json.len() <= 1024 * 1024
			&& params.candidate_checkpoint_json.len() <= 1024 * 1024,
		"confidence-gauge checkpoint byte budget"
	);
	ensure!(
		sha(params.checkpoint_json.as_bytes()) == params.expected_checkpoint_sha256
			&& sha(params.candidate_checkpoint_json.as_bytes())
				== params.expected_candidate_checkpoint_sha256,
		"confidence-gauge checkpoint identity differs"
	);
	ensure!(
		!params.worlds.is_empty() && params.worlds.len() <= 128,
		"confidence-gauge cohort size"
	);
	for world in &params.worlds {
		ensure!(
			world.public_json.len() <= 16 * 1024
				&& weight_config::valid_sha256(&world.expected_public_sha256)
				&& sha(world.public_json.as_bytes()) == world.expected_public_sha256,
			"confidence-gauge public schedule identity"
		);
		parse_unique_json(world.public_json.as_bytes())?;
	}
	ensure!(
		params.maximum_update_l2_norm.is_finite()
			&& params.maximum_update_l2_norm >= 0.
			&& params.declared_edit_cost.is_finite()
			&& params.declared_edit_cost >= 0.
			&& params.minimum_net_gain.is_finite()
			&& params.minimum_net_gain >= 0.,
		"confidence-gauge norm or value threshold"
	);
	let program = policy::admit_confidence_gauge(
		parse_unique_json(params.checkpoint_json.as_bytes())?,
		parse_unique_json(params.candidate_checkpoint_json.as_bytes())?,
	)?;
	let mut square = BigInt::from(0_u8);
	let mut edits = Vec::new();
	for (index, (old, new)) in program.before.iter().zip(&program.after).enumerate() {
		if index < policy::NETWORK_WORDS {
			ensure!(
				old.to_bits() == new.to_bits(),
				"immutable confidence-gauge prefix changed"
			);
		}
		let difference = units(new.to_bits())? - units(old.to_bits())?;
		square += &difference * &difference;
		if old.to_bits() != new.to_bits() {
			ensure!(
				(policy::NETWORK_WORDS..gauge::WORDS).contains(&index),
				"patch leaves B49 tail"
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
	let radius = units(params.maximum_update_l2_norm.to_bits())?;
	ensure!(
		square <= &radius * &radius,
		"confidence-gauge exact displacement exceeds radius"
	);
	ensure!(edits.len() <= 49, "confidence-gauge tail edit count");
	ensure!(
		!edits.is_empty() || matches!(params.operation, Operation::Plan),
		"confidence-gauge roundtrip requires a changed tail word"
	);
	let budget = json!({
		"within_budget":true,"elements_checked":gauge::WORDS,"immutable_prefix_words":4324,
		"mutable_tail_words":49,"actual_changed_words":edits.len(),
		"squared_displacement_integer_hex":square.to_str_radix(16),"unit_binary_exponent":-2148,
		"maximum_update_l2_norm":params.maximum_update_l2_norm,
		"radius_f64_bits":format!("{:016x}",params.maximum_update_l2_norm.to_bits()),
		"artifact_patch_scope":"standard","generic_edit_limit_unchanged":1024,
		"arithmetic":"exact integer interpretation of represented binary64 displacement and radius"});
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
		"confidence-gauge regular file budget"
	);
	let (digest, bytes) =
		weight_forward::capture(file, before.len(), 0, before.len() as usize).await?;
	#[cfg(unix)]
	rea_files::ensure_unchanged(&before, &file.metadata().await?)?;
	ensure!(
		digest == expected_sha,
		"confidence-gauge complete file identity differs"
	);
	ensure!(
		bytes
			== container(
				&params.checkpoint_json,
				&params.expected_base_sha256,
				values
			)?,
		"confidence-gauge complete canonical metadata or payload differs"
	);
	Ok(())
}

async fn compare(program: policy::Program, params: &Params, deadline: Instant) -> Result<Value> {
	let worlds: Vec<_> = params
		.worlds
		.iter()
		.map(|w| (w.public_json.clone(), w.expected_public_sha256.clone()))
		.collect();
	let cost = params.declared_edit_cost;
	let minimum = params.minimum_net_gain;
	tokio::task::spawn_blocking(move || {
		policy::compare_normalized(&program, &worlds, cost, minimum, deadline)
	})
	.await
	.context("confidence-gauge value worker failed")?
}

enum NeutralSource {
	Workspace,
	Owned(Box<weight_artifact::neutral::PinnedNeutral>),
}

async fn run_with_roots(params: Params, roots: &[PathBuf], state: &Path) -> Result<Value> {
	run_with_source(params, roots, state, NeutralSource::Workspace).await
}

pub(super) async fn run_with_owned(
	params: Params,
	roots: &[PathBuf],
	state: &Path,
	source: weight_artifact::neutral::PinnedNeutral,
) -> Result<Value> {
	run_with_source(params, roots, state, NeutralSource::Owned(Box::new(source))).await
}

async fn run_with_source(
	params: Params,
	roots: &[PathBuf],
	state: &Path,
	source: NeutralSource,
) -> Result<Value> {
	let start = Instant::now();
	let deadline = start + Duration::from_secs(30);
	let (program, edits, budget) = prepare(&params)?;
	ensure!(
		!Path::new(&params.base_path).starts_with(state),
		"confidence-gauge original must be a workspace source"
	);
	let neutral_roots = match &source {
		NeutralSource::Workspace => {
			ensure!(
				!Path::new(&params.path).starts_with(state),
				"confidence-gauge input must be a workspace source"
			);
			roots.to_vec()
		}
		NeutralSource::Owned(capability) => {
			capability.require_source(&params)?;
			vec![capability.directory().to_path_buf()]
		}
	};
	let (mut base, _) = rea_files::open_confined(Path::new(&params.base_path), roots).await?;
	let (mut neutral, neutral_metadata) =
		rea_files::open_confined(Path::new(&params.path), &neutral_roots).await?;
	if let NeutralSource::Owned(capability) = &source {
		capability.require_opened(&neutral_metadata)?;
	}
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
	.context("confidence-gauge source authentication timeout")??;
	drop(base);
	drop(neutral);
	let patch = PatchTensorParams {
		path: params.path.clone(),
		expected_sha256: params.expected_sha256.clone(),
		tensor_name: TENSOR.into(),
		edits,
	};
	let mut result = json!({
		"schema":"hepta.weight.confidence-gauge-guard.v1","profile":params.profile,
		"implementation_sha256":implementation_sha256(),"request_sha256":sha(&serde_json::to_vec(&params)?),
		"base_sha256":params.expected_base_sha256,"neutral_sha256":params.expected_sha256,
		"checkpoint_sha256":params.expected_checkpoint_sha256,
		"candidate_checkpoint_sha256":params.expected_candidate_checkpoint_sha256,
		"budget":budget,"source_modified":false,"production_eligible":false,
		"architecture_words":4373,"original_architecture_words":4324,
		"native_neutral_file_creation_claimed":false,"process_crash_compensation_claimed":false,
		"independent_holdout_verified":false,"external_environment_authenticated":false,
		"inference_cost_independently_calibrated":false,"all_state_net_noninferiority_claimed":false,
		"cost_semantics":"all-state gross quality plus uniform-cohort mean minus declared one-time edit cost",
		"derived_patch":{"tensor":TENSOR,"changed_words":patch.edits.len(),
			"canonical_patch_sha256":sha(&serde_json::to_vec(&patch)?),
			"exact_edit_preview":patch.edits.iter().take(16).collect::<Vec<_>>(),
			"preview_truncated":patch.edits.len()>16},
	});
	if matches!(params.operation, Operation::Plan) {
		result["operation"] = json!("plan");
		result["quality"] = compare(program, &params, deadline).await?;
		result["accepted"] = result["quality"]["accepted"].clone();
		result["artifacts_published"] = json!(false);
		result["wall_seconds"] = json!(start.elapsed().as_secs_f64());
		return Ok(result);
	}
	let before = program.before.clone();
	let after = program.after.clone();
	let candidate =
		weight_artifact::apply_with_roots(patch, &neutral_roots, state, None, None).await?;
	let id = candidate["artifact_id"]
		.as_str()
		.context("gauge candidate identity missing")?
		.to_string();
	#[cfg(all(test, target_os = "linux"))]
	super::weight_confidence_gauge_owned::tests::after_candidate(state).await;
	// No ordinary evaluation error escapes publication without the same inverse.
	let quality = async {
		let (mut file, _, digest) = weight_artifact::open_pinned_artifact(&id, state).await?;
		authenticate(&mut file, &digest, &params, &after).await?;
		compare(program, &params, deadline).await
	}
	.await;
	let restoration = async {
		let receipt = weight_artifact::restore_with_state(&id, state).await?;
		let restored_id = receipt["artifact_id"]
			.as_str()
			.context("gauge inverse identity missing")?;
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
	result["original_base_preserved"] = json!(base_preserved.is_ok());
	if let Err(error) = base_preserved {
		result["base_identity_error"] = json!(format!("{error:#}"));
	}
	result["accepted"] = json!(
		result["quality"]["accepted"] == true
			&& result["restored_neutral_bytes"] == true
			&& result["original_base_preserved"] == true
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
	.context("confidence-gauge retained owner failed")?
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_confidence_gauge_tests.rs"]
pub(super) mod tests;
