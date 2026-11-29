// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Native complete PT trial from a completed compiler capability. Always compensate; never activate.
use super::*;
use crate::mcp::{
	rea_model::session::weight::shared_cosine_checkpoint::{Authority, Input, Operation},
	runtime,
};
use anyhow::ensure;
#[path = "weight_artifact_shared_cosine_store.rs"]
mod artifact;
#[path = "weight_artifact_shared_cosine_model.rs"]
mod model;

fn budget() -> Value {
	json!({
		"schema":"hepta.shared-checkpoint.budget.v1","preparation_seconds":60,
		"complete_checkpoint_bytes":model::BYTES,"head_words":24576,
		"artifact_manifest_bytes":MAX_MANIFEST_BYTES,"artifact_files_per_directory":2,
		"generic_edit_cap_unchanged":1024,"request_cap_unchanged":1024*1024,
		"new_compiler_executions":0,"gradient_evaluations":0,"model_forwards":0,
		"encoder_forwards":0,"optimizer_updates":0,
		"mandatory_inverse":true,"durable_inverse_bytes_and_slot_reserved":true,
		"inverse_requires_no_additional_store_capacity":true,"publication_is_not_hard_realtime":true,
		"caller_timeout_does_not_cancel_retained_inverse":true
	})
}

async fn test_boundary(name: &str) -> Result<()> {
	#[cfg(test)]
	{
		if name == "inverse-published"
			&& std::env::var("HEPTA_TEST_SHARED_PT_ACK_ERROR").as_deref() == Ok("1")
		{
			bail!("injected lost inverse publication acknowledgement");
		}
		if std::env::var("HEPTA_TEST_SHARED_PT_PHASE").as_deref() == Ok(name) {
			let marker = std::env::var("HEPTA_TEST_SHARED_PT_MARKER")?;
			tokio::fs::write(marker, name).await?;
			loop {
				tokio::time::sleep(Duration::from_millis(20)).await;
			}
		}
	}
	let _ = name;
	Ok(())
}

async fn preflight(input: &Input, authority: &Authority) -> Result<model::Prepared> {
	let start = std::time::Instant::now();
	let proposal = authority.proposal(input).await?;
	let mut prepared = model::prepare(proposal, authority)?;
	authority.revalidate_source(input).await?;
	prepared.seconds = start.elapsed().as_secs_f64();
	Ok(prepared)
}

async fn prepare(input: Input, authority: &Authority) -> Result<Value> {
	let p = tokio::time::timeout(Duration::from_secs(60), preflight(&input, authority))
		.await
		.context("complete checkpoint preparation exceeded sixty seconds")??;
	Ok(json!({
		"schema":"hepta.shared-checkpoint.preparation.v1","status":"PLAN_READY",
		"journal_id":p.plan.id()?,"plan_sha256":p.plan.sha()?,
		"compiler_attempt_id":p.plan.compiler["attempt_id"],
		"parent_sha256":p.plan.parent_sha256,"candidate_sha256":p.plan.candidate_sha256,
		"candidate_artifact_id":p.plan.artifact_id(false)?,
		"inverse_artifact_id":p.plan.artifact_id(true)?,"exact_radius":p.plan.exact_radius,
		"byte_transform":p.plan.byte_transform,"budget":budget(),
		"preparation_wall_seconds":p.seconds,
		"compact_plan_bytes":serde_json::to_vec(&p.plan)?.len(),
		"journal_written":false,"artifact_published":false,
		"quality_gate_verified":false,"weight_write_authority":false,"promotion":false
	}))
}

fn seal(plan: &model::Plan) -> Result<Value> {
	Ok(json!({
		"schema":"hepta.shared-checkpoint.original-seal.v1","journal_id":plan.id()?,
		"plan_sha256":plan.sha()?,"budget":budget(),
		"forward_replay_allowed":false,"mandatory_inverse":true
	}))
}

async fn load(
	state: &Path,
	id: &str,
	expected_plan: &str,
	authority: &Authority,
) -> Result<(PathBuf, model::Plan)> {
	ensure!(
		crate::mcp::weight_config::valid_sha256(id)
			&& crate::mcp::weight_config::valid_sha256(expected_plan),
		"original checkpoint journal and plan digests required"
	);
	let root = state.join("weight-cohort-journal-v1");
	verify_private_directory(&root).await?;
	let directory = root.join(id);
	verify_private_directory(&directory).await?;
	let value = artifact::read(&directory, "shared-pt-plan.json").await?;
	ensure!(
		value["authority"] == *authority.binding(),
		"checkpoint trial unavailable or not authorized"
	);
	let plan: model::Plan = serde_json::from_value(value)?;
	plan.validate(authority)?;
	ensure!(
		plan.id()? == id
			&& plan.sha()? == expected_plan
			&& artifact::read(&directory, "shared-pt-seal.json").await? == seal(&plan)?,
		"original complete-checkpoint plan or seal differs"
	);
	Ok((directory, plan))
}

fn note(errors: &mut Vec<Value>, phase: &str, error: anyhow::Error) {
	errors.push(json!({"phase":phase,"error_sha256":digest(error.to_string().as_bytes())}));
}

async fn compensate(
	root: &Path,
	directory: &Path,
	plan: &model::Plan,
	errors: &mut Vec<Value>,
) -> Result<(Value, Value, bool)> {
	// Reconciliation is essential: exclusive publication can succeed before its acknowledgement fails.
	let candidate = artifact::reconcile(root, directory, plan, false).await?;
	let Some(candidate) = candidate else {
		return Ok((Value::Null, Value::Null, false));
	};
	if let Some(restored) = artifact::reconcile(root, directory, plan, true).await? {
		let actual = artifact::present(root, plan, true)
			.await?
			.context("restored full checkpoint disappeared")?;
		ensure!(
			digest(&actual) == plan.parent_sha256,
			"restored original SHA differs"
		);
		return Ok((candidate, restored, true));
	}
	let actual = artifact::present(root, plan, false)
		.await?
		.context("retained complete candidate missing for mandatory inverse")?;
	let restored = model::restore(plan, &actual)?;
	let publication = artifact::publish(root, directory, plan, true, &restored).await;
	if let Err(error) = publication {
		note(errors, "inverse_publication", error);
	}
	let receipt = artifact::reconcile(root, directory, plan, true)
		.await?
		.context("mandatory complete-checkpoint inverse remains pending")?;
	let readback = artifact::present(root, plan, true)
		.await?
		.context("published original checkpoint is missing")?;
	ensure!(
		readback == restored,
		"actual inverse readback differs from original reconstructed bytes"
	);
	Ok((candidate, receipt, true))
}

async fn finish(
	root: &Path,
	directory: &Path,
	plan: &model::Plan,
	mut errors: Vec<Value>,
	recovered: bool,
) -> Result<Value> {
	let (candidate, inverse, verified) = match compensate(root, directory, plan, &mut errors).await
	{
		Ok(value) => value,
		Err(error) => {
			note(&mut errors, "mandatory_inverse", error);
			(Value::Null, Value::Null, false)
		}
	};
	let status = if verified {
		"RESTORED"
	} else if errors.is_empty() {
		"ABORTED_NO_PUBLISHED_CANDIDATE"
	} else {
		"UNKNOWN_INVERSE_REQUIRED"
	};
	let result = json!({
		"schema":"hepta.shared-checkpoint.roundtrip-result.v1","status":status,
		"journal_id":plan.id()?,"plan_sha256":plan.sha()?,
		"compiler_attempt_id":plan.compiler["attempt_id"],"candidate":candidate,
		"restoration":inverse,"restoration_verified":verified,"recovered":recovered,
		"parent_sha256":plan.parent_sha256,"candidate_sha256":plan.candidate_sha256,
		"budget":budget(),"errors":errors,
		"source_modified":false,"live_pointer_modified":false,
		"configured_compiler_completion_authenticated":true,
		"quality_gate_verified":false,"framework_load_verified_here":false,
		"encoder_executed":false,"production_eligible":false,"promotion":false,
		"automatic_retry":false,"inverse_does_not_require_source_or_compiler":true
	});
	// A failed record does not become completion and cannot authorize another candidate.
	let name = if verified || status == "ABORTED_NO_PUBLISHED_CANDIDATE" {
		if recovered {
			"shared-pt-recovery.json"
		} else {
			"shared-pt-complete.json"
		}
	} else {
		"shared-pt-unknown.json"
	};
	if artifact::exists(directory, name).await? {
		let prior = artifact::read(directory, name).await?;
		let mut expected = result.clone();
		// Preserve the first durable diagnostics. Later successful reconciliation
		// must not erase an earlier publication-ack error or rewrite completion.
		ensure!(
			prior["recovered"].is_boolean()
				&& prior["errors"]
					.as_array()
					.is_some_and(|rows| rows.len() <= 8
						&& rows.iter().all(|row| row["phase"]
							.as_str()
							.is_some_and(|phase| phase.len() <= 64)
							&& row["error_sha256"]
								.as_str()
								.is_some_and(crate::mcp::weight_config::valid_sha256))),
			"bounded original checkpoint completion diagnostics required"
		);
		expected["errors"] = prior["errors"].clone();
		expected["recovered"] = prior["recovered"].clone();
		ensure!(
			expected == prior,
			"saved complete-checkpoint outcome differs from actual revalidation"
		);
		return Ok(prior);
	}
	artifact::write(directory, name, &result).await?;
	Ok(result)
}

async fn roundtrip(
	input: Input,
	id: String,
	expected_plan: String,
	authority: &Authority,
	state: &Path,
) -> Result<Value> {
	ensure!(
		crate::mcp::weight_config::valid_sha256(&id)
			&& crate::mcp::weight_config::valid_sha256(&expected_plan),
		"original checkpoint journal and plan digests required"
	);
	authority.revalidate_source(&input).await?;
	let root = store_root(state).await?;
	let _lock = lock_store(&root).await?;
	let journals = state.join("weight-cohort-journal-v1");
	if artifact::exists(&journals, &id).await? {
		let (directory, plan) = load(state, &id, &expected_plan, authority).await?;
		ensure!(
			plan.compiler["attempt_id"] == input.compiler_attempt_id,
			"completed checkpoint trial differs from original compiler"
		);
		ensure!(
			artifact::exists(&directory, "shared-pt-complete.json").await?
				|| artifact::exists(&directory, "shared-pt-recovery.json").await?,
			"checkpoint trial uncertain; explicit original recovery required"
		);
		return finish(&root, &directory, &plan, Vec::new(), true).await;
	}
	let prepared = tokio::time::timeout(Duration::from_secs(60), preflight(&input, authority))
		.await
		.context("original complete-checkpoint preparation deadline")??;
	ensure!(
		prepared.plan.id()? == id && prepared.plan.sha()? == expected_plan,
		"prepared complete checkpoint differs; no publication"
	);
	artifact::reserve_pair(&root).await?;
	let directory = journal_directory(state, &id).await?;
	artifact::write(
		&directory,
		"shared-pt-plan.json",
		&serde_json::to_value(&prepared.plan)?,
	)
	.await?;
	artifact::write(&directory, "shared-pt-seal.json", &seal(&prepared.plan)?).await?;
	test_boundary("plan-sealed").await?;
	artifact::reserve_inverse(&root, &directory, &prepared.plan, &prepared.candidate).await?;
	let mut errors = Vec::new();
	let publication = async {
		authority.revalidate_source(&input).await?;
		artifact::publish(
			&root,
			&directory,
			&prepared.plan,
			false,
			&prepared.candidate,
		)
		.await
	}
	.await;
	if let Err(error) = publication {
		note(&mut errors, "candidate_publication", error);
	}
	// No authority recheck, source read or remaining forward budget can prevent the original inverse.
	finish(&root, &directory, &prepared.plan, errors, false).await
}

async fn recover(
	id: String,
	expected_plan: String,
	authority: &Authority,
	state: &Path,
) -> Result<Value> {
	authority.revalidate()?;
	let root = store_root(state).await?;
	let _lock = lock_store(&root).await?;
	let (directory, plan) = load(state, &id, &expected_plan, authority).await?;
	finish(&root, &directory, &plan, Vec::new(), true).await
}

pub(in crate::mcp) async fn run(
	operation: Operation,
	authority: Authority,
	admission: runtime::effect_owner_fence::AdmissionPermit,
) -> Result<Value> {
	ensure!(
		cfg!(target_os = "linux"),
		"fixed complete-checkpoint publication requires Linux"
	);
	let state = runtime::runtime_config()?.state_dir.clone();
	let guards = owner_guards_from_admission(admission).await?;
	retained_transaction(guards, async move {
		match operation {
			Operation::Prepare { source } => prepare(source, &authority).await,
			Operation::Roundtrip {
				source,
				expected_journal_id,
				expected_plan_sha256,
			} => {
				roundtrip(
					source,
					expected_journal_id,
					expected_plan_sha256,
					&authority,
					&state,
				)
				.await
			}
			Operation::Recover {
				journal_id,
				expected_plan_sha256,
			} => recover(journal_id, expected_plan_sha256, &authority, &state).await,
		}
	})
	.await
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_artifact_shared_cosine_crash_tests.rs"]
mod tests;
