// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed 24,576-word selected projection head with its own compact artifact schema.
//! The retained cohort owner, filesystem lock and two-member artifact quota are shared;
//! generic PatchParams and its 1024-element validator remain unchanged.

use super::*;
use crate::mcp::{
	rea_files,
	rea_model::session::weight::avtext_head::{Authority, Input},
	runtime,
};
use anyhow::ensure;
#[path = "weight_artifact_avtext_head_kernel.rs"]
mod kernel;

use super::model_clock as clock;
#[path = "weight_artifact_avtext_head_store.rs"]
mod artifact;
#[path = "weight_artifact_avtext_head_execution.rs"]
mod execution;
#[path = "weight_artifact_avtext_head_journal.rs"]
mod journal;
#[path = "weight_artifact_avtext_head_model.rs"]
mod model;

const ATTEMPT_SECONDS: u64 = 60;
const PHASE_SECONDS: u64 = 20;
const PHASE_BYTES: u64 = 16 * 1024;
const SCOPE: &str = "avtext_projection_head24576_v1";

fn budget() -> Value {
	json!({"schema":"hepta.avtext-head.budget.v1","attempt_seconds":ATTEMPT_SECONDS,
		"phase_seconds":PHASE_SECONDS,"maximum_head_forward_calls":3,
		"phase_forward_caps":{"parent":1,"candidate":1,"restored":1},
		"maximum_changed_words":24576,"tensor_members":1,"compact_pair_hex_bytes":393216,
		"model_bytes":model::MODEL_BYTES,"artifact_manifest_bytes":MAX_MANIFEST_BYTES,
		"packet_bytes":kernel::profile::PACKET_BYTES,"score_bytes_per_phase":kernel::profile::SCORE_BYTES,
		"phase_result_bytes":PHASE_BYTES,"journal_bytes_upper":12*1024*1024,
		"generic_element_cap_unchanged":1024,"dev_rows":1147,"held_rows":1311,"text_rows":72,
		"linear_scalar_products_per_phase":kernel::LINEAR_SCALAR_PRODUCTS,
		"nonrefundable_phases":true,"partial_replay":false,"recovery_parent_or_candidate_forwards":0,
		"recovery_new_window":false,"phase_deadline_is_cooperative":true,
		"os_hard_realtime_guarantee":false,"fitting_steps":0,"new_torch_projections":0,
		"encoder_forwards":0,"selected_index":5,"selected_gain":[7,32],"new_blind_holdout":false})
}

fn implementation() -> String {
	digest(
		&[
			include_bytes!("weight_artifact_avtext_head.rs").as_slice(),
			include_bytes!("weight_artifact_avtext_head_model.rs").as_slice(),
			include_bytes!("weight_artifact_avtext_head_store.rs").as_slice(),
			include_bytes!("weight_artifact_avtext_head_journal.rs").as_slice(),
			include_bytes!("weight_artifact_avtext_head_execution.rs").as_slice(),
			include_bytes!("rea_model_session_avtext_head.rs").as_slice(),
			include_bytes!("weight_artifact_avtext_head_kernel.rs").as_slice(),
			include_bytes!("weight_artifact_avtext_head_profile.rs").as_slice(),
			include_bytes!("weight_artifact_avtext_head_metrics.rs").as_slice(),
			include_bytes!("rea_model_session_weight.rs").as_slice(),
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

async fn packet_bytes(input: &Input, roots: &[PathBuf]) -> Result<Vec<u8>> {
	let raw = rea_files::read_private_bounded(
		Path::new(&input.packet_path),
		roots,
		kernel::profile::PACKET_BYTES as u64,
	)
	.await?;
	ensure!(
		digest(&raw) == input.packet_sha256,
		"complete fixed head packet SHA differs"
	);
	let _ = kernel::profile::validate(&raw).map_err(anyhow::Error::msg)?;
	Ok(raw)
}

async fn capture(
	file: &mut tokio::fs::File,
	before: &std::fs::Metadata,
	expected: &str,
) -> Result<Vec<u8>> {
	ensure!(
		before.len() == model::MODEL_BYTES as u64,
		"fixed AVText head artifact extent"
	);
	file.seek(std::io::SeekFrom::Start(0)).await?;
	let mut raw = vec![0; before.len() as usize];
	file.read_exact(&mut raw).await?;
	unchanged(before, &file.metadata().await?)?;
	ensure!(
		digest(&raw) == expected,
		"complete AVText head source compare failed"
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
			&json!({"schema":"hepta.avtext-head.original-id.v1","plan_sha256":self.sha()?}),
		)?))
	}
	fn capsule(&self, restored: bool) -> Result<Value> {
		Ok(
			json!({"schema":"hepta.avtext-head.function-capsule.v1","scope":SCOPE,
			"original_journal_id":self.id()?,"original_plan_sha256":self.sha()?,
			"role":if restored {"restored"} else {"candidate"},
			"function":if restored {&self.parent} else {&self.candidate},"parent_function":self.parent,
			"running_executable_sha256":self.running_executable_sha256,
			"request_route":"fixed_cached_dev_held_and_text_projection_v1","live_state_captured":false,
			"normal_or_production_route_activated":false,"original_selected_index":5,
			"original_selected_gain":[7,32],"upstream_model_bytes_unchanged":true}),
		)
	}

	fn validate(&self, authority: &Authority, roots: &[PathBuf], state: &Path) -> Result<()> {
		authority.authorize(&self.input)?;
		self.parent.validate()?;
		self.candidate.validate()?;
		ensure!(
			self.schema == "hepta.avtext-head.plan.v1"
				&& self.authority == authority.binding()?
				&& self.roots == roots
				&& self.state == state
				&& self.budget == budget()
				&& self.source_size_bytes == model::MODEL_BYTES as u64
				&& self.parent.frozen_prefix_packet_sha256 == self.input.packet_sha256
				&& self.candidate.frozen_prefix_packet_sha256 == self.input.packet_sha256
				&& self.parent.artifact_sha256 == authority.parent_sha256()
				&& self.parent.role == model::Role::Parent
				&& self.candidate.role == model::Role::Selected
				&& self.parent.evaluator_source_sha256 == self.evaluator_source_sha256
				&& self.candidate.evaluator_source_sha256 == self.evaluator_source_sha256,
			"saved AVText head plan differs from original owner, checkpoint, cached-function route or scope"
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
		let pairs = model::pairs(&self.members)?;
		let exact = crate::mcp::weight_norm::check_avtext_projection_head_pairs(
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
	packet: Vec<u8>,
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
		"fixed AVText head retained artifacts require Linux"
	);
	let start = std::time::Instant::now();
	authority.authorize(&input)?;
	authority.revalidate().await?;
	let packet = packet_bytes(&input, roots).await?;
	let view = kernel::profile::validate(&packet).map_err(anyhow::Error::msg)?;
	let (mut source, before) =
		rea_files::open_confined(Path::new(authority.source_path()), roots).await?;
	let parent = capture(&mut source, &before, authority.parent_sha256()).await?;
	let (members, candidate) = model::compile(&parent, view.selected_head, view.original_w0)?;
	let pairs = model::pairs(&members)?;
	let exact = crate::mcp::weight_norm::check_avtext_projection_head_pairs(
		pairs,
		input.maximum_update_l2_norm,
	)?;
	let evaluator_source_sha256 = kernel::source_identity();
	let plan = Plan {
		schema: "hepta.avtext-head.plan.v1".into(),
		input: input.clone(),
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
			model::Role::Parent,
			&input.packet_sha256,
			&evaluator_source_sha256,
		),
		candidate: model::Function::new(
			digest(&candidate),
			model::Role::Selected,
			&input.packet_sha256,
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
		packet,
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
	.context("AVText head preparation deadline")??;
	let manifest = artifact::Manifest::from_plan(&p.plan, false)?;
	Ok(
		json!({"schema":"hepta.avtext-head.preparation.v1","status":if p.plan.admissible {"PLAN_READY"} else {"ABSTAIN_EXACT_RADIUS"},
		"journal_id":p.plan.id()?,"plan_sha256":p.plan.sha()?,"candidate_artifact_id":manifest.artifact_id,
		"parent_function":p.plan.parent,"candidate_function":p.plan.candidate,"budget":p.plan.budget,
		"exact_norm_budget":p.plan.exact_norm_budget,"compact_manifest_bytes":serde_json::to_vec(&manifest)?.len(),
		"source_admission_and_preparation_wall_seconds":p.preparation_wall_seconds,
		"compiler_forward_calls":0,"labels_read":0,"gradient_steps":0,"journal_written":false,"artifact_published":false,
		"program":"Copy the exact already selected index5 gain7/32 native head into only out.1.weight; no search or fitting",
		"original_ggn_fit_used_gradients":true,"new_program_uses_gradients":false,
		"scope":"Fixed original parent, selected head, original DEV/held/text cache and original logits. Native quality remains unverified until actual phases; not a new blind study."}),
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
#[path = "weight_artifact_avtext_head_tests.rs"]
mod tests;
