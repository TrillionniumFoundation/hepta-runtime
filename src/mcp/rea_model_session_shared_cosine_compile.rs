// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed server-executed compiler proposal route. No model mutation, quality adoption or caller executable.
use super::super::hash;
use crate::mcp::runtime::effect_owner_fence::AdmissionPermit;
use anyhow::{ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::sync::oneshot;

#[path = "rea_model_session_shared_cosine_compile_contract.rs"]
mod contract;
#[path = "rea_model_session_shared_cosine_compile_fd.rs"]
mod fd;
#[path = "rea_model_session_shared_cosine_inspect.rs"]
mod inspection;
#[path = "rea_model_session_shared_cosine_compile_process.rs"]
mod process;
#[path = "rea_model_session_shared_cosine_source.rs"]
mod source;
#[path = "rea_model_session_shared_cosine_compile_store.rs"]
mod store;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, schemars::JsonSchema)]
pub enum Profile {
	#[serde(rename = "shared_cosine_cremad96x256_source_compiler_v1")]
	SharedCosineCremad96x256SourceCompilerV1,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Artifact {
	Candidate,
	Evidence,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Operation {
	#[serde(rename = "shared_cosine_compiler_inspect")]
	Inspect {},
	#[serde(rename = "shared_cosine_compiler_prepare")]
	Prepare {},
	#[serde(rename = "shared_cosine_compiler_execute")]
	Execute { expected_attempt_id: String },
	#[serde(rename = "shared_cosine_compiler_status")]
	Status { attempt_id: String },
	#[serde(rename = "shared_cosine_compiler_read")]
	Read {
		attempt_id: String,
		artifact: Artifact,
		offset: u64,
		length: usize,
	},
}
#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	/// Owner/policy-bound retained two-tensor safetensors source capsule.
	pub session_id: String,
	pub capsule_sha256: String,
	pub profile: Profile,
	pub operation: Operation,
}

fn not_cancelled(cancel: &mut oneshot::Receiver<()>) -> Result<()> {
	ensure!(
		matches!(cancel.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
		"native compiler caller cancelled; no additional attempt may begin"
	);
	Ok(())
}

async fn execute(
	params: &Params,
	owner: &str,
	source: source::Source,
	executable: fd::Executable,
	binding: (&str, &Value, &std::path::Path),
	cancel: &mut oneshot::Receiver<()>,
) -> Result<Value> {
	let (attempt_id, semantic, state) = binding;
	if let Some(existing) =
		store::existing(state, &source, attempt_id, semantic, &executable.sha256).await?
	{
		return store::status(&existing, &source).await;
	}
	not_cancelled(cancel)?;
	source::revalidate(params, owner, &source).await?;
	let bytes = contract::frame(&source, attempt_id)?;
	let input_sha = hash(&bytes);
	let input = fd::input(bytes).await?;
	not_cancelled(cancel)?;
	let original = store::claim(
		state,
		&source,
		attempt_id,
		semantic,
		&executable.sha256,
		&input_sha,
	)
	.await?;
	let outcome = async {
		// This is the sole spawn path; claim() has completed all durable syncs.
		let collected = process::execute(executable, input, cancel).await?;
		let output = contract::output(&collected.stdout, &source, attempt_id, &input_sha)?;
		source::revalidate(params, owner, &source).await?;
		store::complete(
			&original,
			&source,
			output,
			&collected.stderr_sha256,
			collected.elapsed_seconds,
		)
		.await
	}
	.await;
	match outcome {
		Ok(value) => Ok(value),
		Err(error) => {
			let saved = store::failed(&original, &error).await.is_ok();
			Ok(
				json!({"schema":"hepta.native-compiler.status.v1","attempt_id":attempt_id,
                "status":"failed_or_unknown","failure_record_durable":saved,
                "budget_reserved":true,"budget_refunded":false,"partial_compute_counts_unknown":true,
                "automatic_retry":false,"quality_gate_verified":false,"weight_write_authority":false,
                "model_mutated":false,"promotion":false}),
			)
		}
	}
}

async fn owned(
	params: Params,
	owner: String,
	credential_bound: bool,
	admission: AdmissionPermit,
	mut cancel: oneshot::Receiver<()>,
) -> Result<Value> {
	let _admission = admission;
	if matches!(params.operation, Operation::Inspect {}) {
		return inspection::run(&params, &owner, credential_bound, &mut cancel).await;
	}
	let _capacity = process::slot(&mut cancel).await?;
	not_cancelled(&mut cancel)?;
	let config = crate::mcp::runtime::runtime_config()?;
	let profile = config
		.shared_cosine_compiler
		.as_ref()
		.context("native shared-cosine compiler is disabled by administrator configuration")?
		.clone();
	let source = tokio::time::timeout(
		Duration::from_secs(60),
		source::admit(&params, &owner, credential_bound),
	)
	.await
	.context("native compiler source admission exceeded sixty seconds")??;
	let (attempt_id, semantic) = contract::semantic(&source)?;
	let selected = match &params.operation {
		Operation::Inspect {} | Operation::Prepare {} => None,
		Operation::Execute {
			expected_attempt_id,
		} => Some(expected_attempt_id),
		Operation::Status { attempt_id } | Operation::Read { attempt_id, .. } => Some(attempt_id),
	};
	if let Some(selected) = selected {
		ensure!(
			selected == &attempt_id,
			"fixed compiler semantic attempt ID differs"
		);
	}
	not_cancelled(&mut cancel)?;
	match &params.operation {
		Operation::Inspect {} => anyhow::bail!("inspection cannot enter compiler execution"),
		Operation::Prepare {} => {
			let executable =
				tokio::time::timeout(Duration::from_secs(30), fd::executable(&profile))
					.await
					.context("native compiler executable admission exceeded thirty seconds")??;
			let prior = store::existing(
				&config.state_dir,
				&source,
				&attempt_id,
				&semantic,
				&executable.sha256,
			)
			.await?;
			let status = match prior {
				Some(prior) => store::status(&prior, &source).await?,
				None => json!({"status":"not_claimed","budget_reserved":false}),
			};
			Ok(
				json!({"schema":"hepta.native-compiler.prepare.v1","attempt_id":attempt_id,
                "semantic":semantic,"configured_executable_sha256":executable.sha256,
                "prior":status,"prepare_model_forwards":0,"prepare_gradient_evaluations":0,
                "budget_key_excludes_wrapping_session_owner_policy_and_elf":true,
                "owner_and_policy_revalidated_each_call":true,"compiler_execution_authenticated":false,
                "quality_gate_verified":false,"weight_write_authority":false,"promotion":false}),
			)
		}
		Operation::Execute { .. } => {
			let executable =
				tokio::time::timeout(Duration::from_secs(30), fd::executable(&profile))
					.await
					.context("native compiler executable admission exceeded thirty seconds")??;
			execute(
				&params,
				&owner,
				source,
				executable,
				(&attempt_id, &semantic, &config.state_dir),
				&mut cancel,
			)
			.await
		}
		Operation::Status { .. } | Operation::Read { .. } => {
			let prior = store::existing(
				&config.state_dir,
				&source,
				&attempt_id,
				&semantic,
				&profile.executable_sha256,
			)
			.await?
			.context("native compiler attempt unavailable or not authorized")?;
			match &params.operation {
				Operation::Read {
					artifact,
					offset,
					length,
					..
				} => {
					store::read(
						&prior,
						&source,
						matches!(artifact, Artifact::Candidate),
						*offset,
						*length,
					)
					.await
				}
				_ => store::status(&prior, &source).await,
			}
		}
	}
}

pub(super) async fn run(
	params: Params,
	owner: &str,
	credential_bound: bool,
	admission: AdmissionPermit,
) -> Result<String> {
	serde_json::to_writer(&mut super::BoundedRequest(0), &params)?;
	let (sender, receiver) = oneshot::channel();
	let _cancellation = process::Cancellation(Some(sender));
	let owner = owner.to_owned();
	// Dropping the request only signals cancellation; this task retains ownership until reap/publication.
	let task = tokio::spawn(owned(params, owner, credential_bound, admission, receiver));
	let value = task
		.await
		.context("native compiler owner task failed; reconcile original attempt only")??;
	let encoded = serde_json::to_string(&value)?;
	let wire =
		rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(&encoded)]);
	ensure!(
		serde_json::to_vec(&wire)?.len() <= 60 * 1024,
		"compiler response exceeds fixed wire cap"
	);
	Ok(encoded)
}

/// Server-created handoff. A caller cannot deserialize or construct a completed proposal.
pub(in crate::mcp) struct CompletedProposal {
	parent: Vec<u8>,
	parent_head: Vec<u8>,
	candidate: Vec<u8>,
	binding: Value,
}

impl CompletedProposal {
	pub(in crate::mcp) fn parent(&self) -> &[u8] {
		&self.parent
	}
	pub(in crate::mcp) fn parent_head(&self) -> &[u8] {
		&self.parent_head
	}
	pub(in crate::mcp) fn candidate(&self) -> &[u8] {
		&self.candidate
	}
	pub(in crate::mcp) fn binding(&self) -> &Value {
		&self.binding
	}
}

/// Reads an already completed same-owner attempt. There is no compiler spawn or retry path.
pub(in crate::mcp) async fn checkpoint_proposal(
	session_id: String,
	capsule_sha256: String,
	attempt_id: &str,
	owner: &str,
	credential_bound: bool,
) -> Result<CompletedProposal> {
	let params = Params {
		session_id,
		capsule_sha256,
		profile: Profile::SharedCosineCremad96x256SourceCompilerV1,
		operation: Operation::Status {
			attempt_id: attempt_id.into(),
		},
	};
	let source = source::admit(&params, owner, credential_bound).await?;
	let (actual_id, semantic) = contract::semantic(&source)?;
	ensure!(
		actual_id == attempt_id,
		"completed compiler attempt differs"
	);
	let config = crate::mcp::runtime::runtime_config()?;
	let executable = config
		.shared_cosine_compiler
		.as_ref()
		.context("native compiler disabled; no new checkpoint trial admitted")?;
	let original = store::existing(
		&config.state_dir,
		&source,
		attempt_id,
		&semantic,
		&executable.executable_sha256,
	)
	.await?
	.context("native compiler attempt unavailable or not authorized")?;
	let (candidate, record) = store::checkpoint_proposal(&original, &source).await?;
	source::revalidate(&params, owner, &source).await?;
	let binding = json!({
		"schema":"hepta.native-compiler.checkpoint-handoff.v1",
		"attempt_id":attempt_id,
		"claim_sha256":hash(&serde_json::to_vec(&original.claim)?),
		"complete_sha256":hash(&serde_json::to_vec(&record)?),
		"source":source.identity(),"function":super::shared_cosine::capsule::function(),
		"owner_sha256":source.owner_sha256,"policy_sha256":source.policy_sha256,
		"credential_bound":source.credential_bound,"semantic":semantic,
		"candidate_sha256":hash(&candidate),"evidence_sha256":record["evidence_sha256"],
		"executed_elf_sha256":record["executable_sha256"],
		"configured_elf_execution_authenticated":true,
		"complete_execution_closure_authenticated":false,
		"dev_selection_recomputed_independently":false,"quality_gate_verified":false,
		"proposal_grants_write_authority":false,"promotion":false
	});
	Ok(CompletedProposal {
		parent: source.parent,
		parent_head: source.authenticated.head,
		candidate,
		binding,
	})
}

pub(in crate::mcp) fn freeze_admission() {
	process::freeze();
}
pub(in crate::mcp) async fn shutdown() {
	process::shutdown().await;
}

#[cfg(all(test, target_os = "linux"))]
#[path = "rea_model_session_shared_cosine_compile_tests.rs"]
mod tests;
