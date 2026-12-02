// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed 19,008-word flow-fold program with its own compact artifact schema.
//! The retained cohort owner, filesystem lock and two-member artifact quota are shared;
//! generic PatchParams and its 1024-element validator remain unchanged.

use super::*;
use crate::mcp::{
	rea_files,
	rea_model::session::weight::avtext_derived::{Authority, Input},
	runtime,
};
use anyhow::ensure;
use hepta_avtext_lookup_text_research as kernel;

use super::model_clock as clock;
#[path = "weight_artifact_avtext_derived_store.rs"]
mod artifact;
#[path = "weight_artifact_avtext_derived_execution.rs"]
mod execution;
#[path = "weight_artifact_avtext_derived_journal.rs"]
mod journal;
#[path = "weight_artifact_avtext_derived_model.rs"]
mod model;

const ATTEMPT_SECONDS: u64 = 60;
const PHASE_SECONDS: u64 = 20;
const PHASE_BYTES: u64 = 256 * 1024;
const SCOPE: &str = "avtext_lookup_text_flow_fold19008_v1";

fn budget() -> Value {
	json!({"schema":"hepta.avtext-derived.budget.v1","attempt_seconds":ATTEMPT_SECONDS,
		"phase_seconds":PHASE_SECONDS,"maximum_full_text_forwards":3,"phase_forward_caps":{"parent":1,"candidate":1,"restored":1},
		"maximum_changed_words":19008,"tensor_members":12,"compact_pair_hex_bytes":304128,
		"model_bytes":model::MODEL_CAP,"artifact_manifest_bytes":MAX_MANIFEST_BYTES,
		"phase_result_bytes":PHASE_BYTES,"generic_element_cap_unchanged":1024,
		"source_rows":72,"source_ticks":12,"nonrefundable_phases":true,"partial_replay":false,
		"recovery_parent_or_candidate_forwards":0,"recovery_new_window":false,
		"phase_deadline_is_cooperative":true,"os_hard_realtime_guarantee":false,
		"fitting_steps":0,"new_prediction_capability_claim":false})
}

fn implementation() -> String {
	digest(
		&[
			include_bytes!("weight_artifact_avtext_derived.rs").as_slice(),
			include_bytes!("weight_artifact_avtext_derived_model.rs").as_slice(),
			include_bytes!("weight_artifact_avtext_derived_store.rs").as_slice(),
			include_bytes!("weight_artifact_avtext_derived_journal.rs").as_slice(),
			include_bytes!("weight_artifact_avtext_derived_execution.rs").as_slice(),
			include_bytes!("rea_model_session_avtext_derived.rs").as_slice(),
			include_bytes!("weight_artifact_smallhcsn_clock.rs").as_slice(),
			include_bytes!("weight_artifact_cohort.rs").as_slice(),
			include_bytes!("weight_artifact.rs").as_slice(),
			include_bytes!("weight_norm.rs").as_slice(),
		]
		.concat(),
	)
}

async fn executable_sha() -> Result<String> {
	#[cfg(target_os = "linux")]
	let mut file = tokio::fs::File::open("/proc/self/exe").await?;
	#[cfg(not(target_os = "linux"))]
	let mut file = tokio::fs::File::open(std::env::current_exe()?).await?;
	let before = file.metadata().await?;
	ensure!(
		before.is_file() && before.len() <= 512 * 1024 * 1024,
		"bounded executable identity required"
	);
	let sha = file_hash(&mut file, before.len()).await?;
	unchanged(&before, &file.metadata().await?)?;
	Ok(sha)
}

fn token_bytes(input: &Input) -> Result<Vec<u8>> {
	ensure!(
		input.token_u16_hex.len() == 3456 && input.token_u16_hex.is_ascii(),
		"fixed token encoding"
	);
	let bytes = input
		.token_u16_hex
		.as_bytes()
		.chunks_exact(16)
		.map(|chunk| weight_tensor::unhex(std::str::from_utf8(chunk)?))
		.collect::<Result<Vec<_>>>()?
		.concat();
	let _ = model::tokens(&bytes)?;
	Ok(bytes)
}

async fn capture(
	file: &mut tokio::fs::File,
	before: &std::fs::Metadata,
	expected: &str,
) -> Result<Vec<u8>> {
	ensure!(
		(8..=model::MODEL_CAP as u64).contains(&before.len()),
		"fixed AVText artifact extent"
	);
	file.seek(std::io::SeekFrom::Start(0)).await?;
	let mut raw = vec![0; before.len() as usize];
	file.read_exact(&mut raw).await?;
	unchanged(before, &file.metadata().await?)?;
	ensure!(
		digest(&raw) == expected,
		"complete AVText source compare failed"
	);
	Ok(raw)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
	schema: String,
	input: Input,
	authority: Value,
	roots: Vec<PathBuf>,
	state: PathBuf,
	implementation_sha256: String,
	evaluator_source_sha256: String,
	running_executable_sha256: String,
	budget: Value,
	source_size_bytes: u64,
	parent: model::Function,
	candidate: model::Function,
	members: Vec<model::CompactMember>,
	exact_norm_budget: Value,
	admissible: bool,
}

impl Plan {
	fn sha(&self) -> Result<String> {
		Ok(digest(&serde_json::to_vec(self)?))
	}
	fn id(&self) -> Result<String> {
		Ok(digest(&serde_json::to_vec(
			&json!({"schema":"hepta.avtext-derived.original-id.v1","plan_sha256":self.sha()?}),
		)?))
	}
	fn capsule(&self, restored: bool) -> Result<Value> {
		Ok(
			json!({"schema":"hepta.avtext-derived.function-capsule.v1","scope":SCOPE,"original_journal_id":self.id()?,
			"original_plan_sha256":self.sha()?,"role":if restored {"restored"} else {"candidate"},
			"function":if restored {&self.parent} else {&self.candidate},"parent_function":self.parent,
			"running_executable_sha256":self.running_executable_sha256,
			"request_route":"explicit_fixed_text_72x12_v1","live_state_captured":false,
			"normal_or_production_route_activated":false,"new_feature_read_column_is_zero":true}),
		)
	}
	fn validate(&self, authority: &Authority, roots: &[PathBuf], state: &Path) -> Result<()> {
		authority.authorize(&self.input)?;
		let _ = token_bytes(&self.input)?;
		self.parent.validate()?;
		self.candidate.validate()?;
		ensure!(
			self.schema == "hepta.avtext-derived.plan.v1"
				&& self.authority == authority.binding()?
				&& self.roots == roots
				&& self.state == state
				&& self.budget == budget()
				&& self.parent.artifact_sha256 == authority.parent_sha256()
				&& self.parent.graph == model::Graph::OriginalActive
				&& self.candidate.graph == model::Graph::ConditionalZeroShiftPredictive
				&& self.parent.evaluator_source_sha256 == self.evaluator_source_sha256
				&& self.candidate.evaluator_source_sha256 == self.evaluator_source_sha256,
			"saved AVText plan differs from original owner, graph, route, reset or scope"
		);
		for sha in [
			&self.implementation_sha256,
			&self.evaluator_source_sha256,
			&self.running_executable_sha256,
		] {
			ensure!(
				crate::mcp::weight_config::valid_sha256(sha),
				"saved implementation digest"
			);
		}
		let edits = model::expand(&self.members, self.source_size_bytes, false)?;
		let pairs = edits
			.iter()
			.map(|w| {
				Ok((
					represented_value("F32", &w.expected_hex)?,
					represented_value("F32", &w.replacement_hex)?,
				))
			})
			.collect::<Result<Vec<_>>>()?;
		let exact = crate::mcp::weight_norm::check_avtext_derived_pairs(
			pairs,
			self.input.maximum_update_l2_norm,
		)?;
		ensure!(
			self.exact_norm_budget == serde_json::to_value(&exact)?
				&& self.admissible == exact.within_budget,
			"saved exact fixed-program radius differs"
		);
		Ok(())
	}
}

struct Prepared {
	plan: Plan,
	source: tokio::fs::File,
	before: std::fs::Metadata,
	parent: Vec<u8>,
	preparation_wall_seconds: f64,
}

async fn preflight(
	input: Input,
	authority: &Authority,
	roots: &[PathBuf],
	state: &Path,
) -> Result<Prepared> {
	ensure!(
		cfg!(target_os = "linux"),
		"fixed AVText retained artifacts require Linux"
	);
	let start = std::time::Instant::now();
	authority.authorize(&input)?;
	authority.revalidate().await?;
	let _ = token_bytes(&input)?;
	let (mut source, before) =
		rea_files::open_confined(Path::new(authority.source_path()), roots).await?;
	let parent = capture(&mut source, &before, authority.parent_sha256()).await?;
	let (members, candidate) = model::compile(&parent)?;
	let edits = model::expand(&members, before.len(), false)?;
	let pairs = edits
		.iter()
		.map(|w| {
			Ok((
				represented_value("F32", &w.expected_hex)?,
				represented_value("F32", &w.replacement_hex)?,
			))
		})
		.collect::<Result<Vec<_>>>()?;
	let exact =
		crate::mcp::weight_norm::check_avtext_derived_pairs(pairs, input.maximum_update_l2_norm)?;
	let evaluator_source_sha256 = kernel::source_identity();
	let plan = Plan {
		schema: "hepta.avtext-derived.plan.v1".into(),
		input,
		authority: authority.binding()?,
		roots: roots.to_vec(),
		state: state.to_owned(),
		implementation_sha256: implementation(),
		evaluator_source_sha256: evaluator_source_sha256.clone(),
		running_executable_sha256: executable_sha().await?,
		budget: budget(),
		source_size_bytes: before.len(),
		parent: model::Function::new(
			digest(&parent),
			model::Graph::OriginalActive,
			&evaluator_source_sha256,
		),
		candidate: model::Function::new(
			digest(&candidate),
			model::Graph::ConditionalZeroShiftPredictive,
			&evaluator_source_sha256,
		),
		members,
		exact_norm_budget: serde_json::to_value(&exact)?,
		admissible: exact.within_budget,
	};
	plan.validate(authority, roots, state)?;
	ensure!(
		serde_json::to_vec(&plan)?.len() as u64 <= MAX_MANIFEST_BYTES,
		"compact fixed program exceeds existing manifest cap"
	);
	authority.revalidate().await?;
	Ok(Prepared {
		plan,
		source,
		before,
		parent,
		preparation_wall_seconds: start.elapsed().as_secs_f64(),
	})
}

pub(in crate::mcp) async fn prepare(input: Input, authority: Authority) -> Result<Value> {
	let config = runtime::runtime_config()?;
	let p = tokio::time::timeout(
		Duration::from_secs(60),
		preflight(
			input,
			&authority,
			&config.controller_workspace_roots,
			&config.state_dir,
		),
	)
	.await
	.context("AVText preparation deadline")??;
	let manifest = artifact::Manifest::from_plan(&p.plan, false)?;
	Ok(
		json!({"schema":"hepta.avtext-derived.preparation.v1","status":if p.plan.admissible {"PLAN_READY"} else {"ABSTAIN_EXACT_RADIUS"},
		"journal_id":p.plan.id()?,"plan_sha256":p.plan.sha()?,"candidate_artifact_id":manifest.artifact_id,
		"parent_function":p.plan.parent,"candidate_function":p.plan.candidate,"budget":p.plan.budget,
		"exact_norm_budget":p.plan.exact_norm_budget,"compact_manifest_bytes":serde_json::to_vec(&manifest)?.len(),
		"source_admission_and_preparation_wall_seconds":p.preparation_wall_seconds,
		"compiler_forward_calls":0,"labels_read":0,"gradient_steps":0,"journal_written":false,"artifact_published":false,
		"program":"flow=RN32(F64(flow)-F64(active)); predictive=+0; bias=RN32(F64(bias)+ordered_sum16(F64(active)))",
		"scope":"Fixed qualified 126-tensor lookup parent and already observed text cohort; no task-quality or arbitrary reachability claim."}),
	)
}

pub(in crate::mcp) async fn roundtrip(
	input: Input,
	id: String,
	authority: Authority,
	admission: runtime::effect_owner_fence::AdmissionPermit,
) -> Result<Value> {
	let config = runtime::runtime_config()?;
	let guards = owner_guards_from_admission(admission).await?;
	retained_transaction(
		guards,
		execution::roundtrip(
			input,
			id,
			authority,
			config.controller_workspace_roots.clone(),
			config.state_dir.clone(),
		),
	)
	.await
}

pub(in crate::mcp) async fn recover(
	id: String,
	expected_plan: String,
	authority: Authority,
	admission: runtime::effect_owner_fence::AdmissionPermit,
) -> Result<Value> {
	let config = runtime::runtime_config()?;
	let guards = owner_guards_from_admission(admission).await?;
	retained_transaction(
		guards,
		execution::recover(
			id,
			expected_plan,
			authority,
			config.controller_workspace_roots.clone(),
			config.state_dir.clone(),
		),
	)
	.await
}

#[cfg(test)]
#[path = "weight_artifact_avtext_derived_tests.rs"]
mod tests;
