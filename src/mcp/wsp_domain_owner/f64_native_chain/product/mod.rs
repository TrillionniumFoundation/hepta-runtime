// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Registered research model transactions. No live training/serving pointer is
//! imported. A private ModelStore owns one administrator-installed fixed pair.
mod io;
mod negative_full64;
mod profile;
mod store;
mod two_coordinate;
mod two_coordinate_native;
mod two_coordinate_negative;
mod two_coordinate_quality;
mod two_coordinate_rational;

use super::{artifact, packet};
use crate::mcp::runtime::{
	caller_scope::OwnerScope, config::RuntimeConfig, effect_owner_fence, jobs,
};
use crate::mcp::wsp_model::{Handle, Request};
use crate::native;
use anyhow::{bail, Context, Result};
use profile::Loaded;
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Arc, time::Duration};
use store::{Intent, State};

fn response(
	p: &Loaded,
	state: &State,
	status: &str,
	stage: Option<usize>,
	retained: bool,
) -> Result<Value> {
	let mut reply = json!({"schema":"wsp-f64-model-response.v1", "status":status,
		"profile":p.profile.id, "handle":state.handle()?, "phase":state.phase,
		"stage":stage, "retained_commit_recovery":retained,
		"quality_scope":p.plan.retained_quality_scope, "fresh_model_quality_proved":false,
		"production_adoption":false, "default_live_model_modified":false,
		"host_implementation":"Rust", "native_kernel_implementation":"qualified_HIA_images",
		"automatic_retry":false, "fixed_pair_single_cycle":true,
		"product_source_manifest_sha256":p.profile.product_source_manifest_sha256});
	if let profile::PreparedChain::TwoCoordinate(prepared) = &p.chain {
		reply["schema"] = json!("wsp-f64-two-coordinate-model-response.v1");
		reply["support"] = json!([113, 146]);
		reply["native_operations"] =
			json!(["local_Q60_admission", "full196_patch", "full196_inverse"]);
		reply["full64_gate_implementation"] =
			json!("Rust exact rationals from retained original Actor outputs");
		reply["retained_full64_acceptance"] = json!(prepared.quality.accepted);
		reply["retained_full64_original"] = json!(prepared.quality.result);
		reply["local_gate_does_not_replace_full64"] = json!(true);
		reply["legacy_native192_controller_used"] = json!(false);
	}
	if let profile::PreparedChain::NegativeFull64(prepared) = &p.chain {
		reply["schema"] = json!("wsp-f64-two-coordinate-negative-model-response.v1");
		reply["support"] = json!([113, 146]);
		reply["native_operations"] =
			json!(["local_Q60_admission", "full196_patch", "full196_inverse"]);
		reply["full64_gate_implementation"] =
			json!("Rust exact rationals from all retained original local-exec scientific outputs");
		reply["retained_full64_acceptance"] = json!(prepared.quality.accepted);
		reply["retained_full64_original"] = json!(prepared.quality.result);
		reply["local_gate_does_not_replace_full64"] = json!(true);
		reply["old98_qualifies_current_candidate"] = json!(false);
		reply["historical_positive_reference_qualifies_same_program_only"] = json!(true);
		reply["candidate_publication_permitted"] = json!(false);
		reply["legacy_native192_controller_used"] = json!(false);
	}
	Ok(reply)
}

async fn read_intent(p: &Loaded, file: &str) -> Result<Option<Intent>> {
	let path = p.root.join(file);
	if !io::exists(&path).await? {
		return Ok(None);
	}
	let raw = io::read(&path, 16384).await?;
	let intent: Intent =
		serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&raw)?)?;
	profile::name(&intent.request_id)?;
	if intent.schema != "wsp-f64-model-intent.v1"
		|| intent.plan_sha256 != p.profile.plan.pin.sha256
		|| intent.expected.profile_sha256 != p.profile_sha
		|| store::bytes(&intent)? != raw
	{
		bail!("retained model transaction identity differs");
	}
	Ok(Some(intent))
}

fn require_intent(
	intent: &Intent,
	id: &str,
	operation: &str,
	expected: Option<&Handle>,
) -> Result<()> {
	if intent.request_id != id
		|| intent.operation != operation
		|| expected.is_some_and(|e| *e != intent.expected)
	{
		bail!("WSP_MODEL original transaction/request CAS differs; new key cannot replace pending work");
	}
	Ok(())
}

async fn begin(
	p: &Loaded,
	state: &State,
	id: &str,
	operation: &str,
	expected: &Handle,
) -> Result<()> {
	state.require(expected)?;
	let valid = (operation == "apply" && state.phase == "parent")
		|| (operation == "rollback"
			&& state.phase == "candidate"
			&& state.transaction.as_deref() == Some(id));
	if !valid {
		bail!("fixed-pair ModelStore operation unavailable in this phase");
	}
	io::retain(&p.root, "PROFILE.original.json", &p.profile_raw).await?;
	io::retain(&p.root, "PLAN.original.json", &p.plan_raw).await?;
	store::snapshot(&p.root, &p.pair.parent).await?;
	store::snapshot(&p.root, &p.pair.candidate).await?;
	if !io::exists(&p.root.join("CURRENT.json")).await? {
		io::publish(&p.root.join("CURRENT.json"), &store::bytes(state)?, None).await?;
	}
	let intent = Intent {
		schema: "wsp-f64-model-intent.v1".into(),
		request_id: id.into(),
		operation: operation.into(),
		expected: expected.clone(),
		plan_sha256: p.profile.plan.pin.sha256.clone(),
	};
	io::retain(
		&p.root,
		&format!("{operation}.request.json"),
		&store::bytes(&intent)?,
	)
	.await
}

/// Existing intent is always observation-only, including a crash before spawn.
/// An absent local job binding cannot prove that a remote effect did not happen.
async fn native_step(
	p: &Loaded,
	lease: &Arc<io::ModelLease>,
	state: &State,
	index: usize,
	allow_new: bool,
) -> Result<Option<PathBuf>> {
	let dir = p.root.join(format!("native_{}", index + 1));
	io::directory(&dir, true).await?;
	let request = &p.plan.calls[index].request;
	let raw = store::bytes(request)?;
	let path = dir.join("REQUEST.original.json");
	if io::exists(&path).await? {
		if io::read(&path, 16384).await? != raw {
			bail!("original native request differs");
		}
		return Ok(Some(dir));
	}
	if !allow_new {
		return Ok(None);
	}
	if std::env::var("HEPTA_EFFECT_OWNER_FENCE_REQUIRED").as_deref() != Ok("1") {
		bail!("WSP_MODEL new native effects require the installed global owner fence");
	}
	let permit = effect_owner_fence::admit_new_effect().await?;
	permit.require_new_process_identity(&request.host, request.idempotency_key.as_deref())?;
	if native::observe_request(request.clone()).await?.is_some() {
		bail!("unowned preexisting native key cannot be adopted into this model transaction");
	}
	let current = io::read(&p.root.join("CURRENT.json"), 16384).await?;
	if current != store::bytes(state)? {
		bail!("model version changed before native intent");
	}
	io::retain(&dir, "REQUEST.original.json", &raw).await?;
	let expected_digest = jobs::request_digest(request)?;
	let guards = vec![
		(p.profile_path.clone(), p.profile_sha.clone()),
		(
			p.profile.plan.path.clone(),
			p.profile.plan.pin.sha256.clone(),
		),
		(p.root.join("CURRENT.json"), artifact::sha(&current)),
		(path, artifact::sha(&raw)),
	];
	let retained_lease = Arc::clone(lease);
	let result = tokio::time::timeout(
		Duration::from_secs(30),
		native::execute_or_observe_with_entry(request.clone(), move |actual| {
			if jobs::request_digest(actual)? != expected_digest {
				bail!("native final-use request changed");
			}
			retained_lease.check(&guards)?;
			// The existing independent transport owns both capabilities through actual
			// child reap, even if the MCP request is cancelled or times out.
			Ok((permit, retained_lease))
		}),
	)
	.await;
	let original = match result {
		Ok(Ok(raw)) => raw,
		Ok(Err(e)) => format!("START_ERROR_PENDING_ORIGINAL: {e:#}"),
		Err(e) => format!("START_UNKNOWN_PENDING_ORIGINAL: {e}"),
	};
	if original.len() > 65536 {
		bail!("bounded original native launch response exceeded; pending retained");
	}
	io::retain(&dir, "START_RESPONSE.original", original.as_bytes()).await?;
	Ok(Some(dir))
}

async fn drive(
	p: &Loaded,
	lease: &Arc<io::ModelLease>,
	before: &State,
	id: &str,
	rollback: bool,
	allow_new: bool,
) -> Result<Value> {
	let (verify, verify_expected, rollback_state, rollback_expected) = match &p.chain {
		profile::PreparedChain::TwoCoordinate(prepared) => {
			return two_coordinate::drive(p, prepared, lease, before, id, rollback, allow_new)
				.await;
		}
		profile::PreparedChain::NegativeFull64(prepared) => {
			return two_coordinate_negative::drive(
				p, prepared, lease, before, id, rollback, allow_new,
			)
			.await;
		}
		profile::PreparedChain::Axis1(prepared) => (
			&prepared.verify,
			&prepared.verify_expected,
			&prepared.rollback,
			&prepared.rollback_expected,
		),
	};
	let file = if rollback {
		"rollback.commit.json"
	} else {
		"apply.commit.json"
	};
	if let Some(commit) = store::retained_commit(p, file).await? {
		if commit.request_id != id {
			bail!("retained commit belongs to another transaction");
		}
		let after = store::finish(p, &commit, file).await?;
		return response(p, &after, "COMMITTED_RETAINED", None, true);
	}
	let forward = packet::PatchExpected {
		payload: p.pair.parent.payload.clone(),
		patch: p.pair.forward.clone(),
		target: p.pair.candidate.payload.clone(),
		spec_sha256: p.plan.calls[0].spec.pin.sha256.clone(),
	};
	let Some(fdir) = native_step(p, lease, before, 0, allow_new && !rollback).await? else {
		return response(p, before, "READY_NEXT_ORIGINAL_REQUEST", Some(1), false);
	};
	let Some(f) = packet::observe_patch(&p.plan.calls[0].request, &forward, &fdir).await? else {
		return response(p, before, "PENDING_ORIGINAL", Some(1), false);
	};
	if f.output() != p.pair.candidate.payload {
		bail!("native candidate head differs");
	}
	let Some(vdir) = native_step(p, lease, before, 1, allow_new && !rollback).await? else {
		return response(p, before, "READY_NEXT_ORIGINAL_REQUEST", Some(2), false);
	};
	let Some(v) =
		packet::observe_gate(&p.plan.calls[1].request, verify_expected, verify, &vdir).await?
	else {
		return response(p, before, "PENDING_ORIGINAL", Some(2), false);
	};
	let rejected = v.semantics().disposition.requires_artifact_rollback();
	if !rollback && !rejected {
		let commit = store::commit(
			p,
			before,
			id,
			false,
			json!({"forward":f.record(), "verify":v.record(), "semantics":v.semantics()}),
		)?;
		let after = store::finish(p, &commit, file).await?;
		return response(p, &after, "COMMITTED_RESEARCH_CANDIDATE", None, false);
	}
	// A failed fixed risk/NDU gate automatically continues the already-authorized
	// recovery path. Unknown or malformed output never reaches this branch.
	if v.after() != rollback_state.before {
		bail!("observed gate is not the rollback predecessor");
	}
	store::check_snapshot(&p.root, &p.pair.candidate.pins).await?;
	let inverse = packet::PatchExpected {
		payload: p.pair.candidate.payload.clone(),
		patch: p.pair.inverse.clone(),
		target: p.pair.parent.payload.clone(),
		spec_sha256: p.plan.calls[2].spec.pin.sha256.clone(),
	};
	let Some(idir) = native_step(p, lease, before, 2, allow_new).await? else {
		return response(p, before, "READY_NEXT_ORIGINAL_REQUEST", Some(3), false);
	};
	let Some(i) = packet::observe_patch(&p.plan.calls[2].request, &inverse, &idir).await? else {
		return response(p, before, "PENDING_ORIGINAL", Some(3), false);
	};
	let parent = profile::snapshot(&p.plan.parent).await?;
	p.pair.restored(i.output(), &parent)?;
	store::check_snapshot(&p.root, &parent.pins).await?;
	let Some(rdir) = native_step(p, lease, before, 3, allow_new).await? else {
		return response(p, before, "READY_NEXT_ORIGINAL_REQUEST", Some(4), false);
	};
	let Some(r) = packet::observe_rollback(
		&p.plan.calls[3].request,
		rollback_expected,
		rollback_state,
		&rdir,
	)
	.await?
	else {
		return response(p, before, "PENDING_ORIGINAL", Some(4), false);
	};
	if r.after() != rollback_state.after {
		bail!("native rollback after-state differs");
	}
	let commit = store::commit(
		p,
		before,
		id,
		true,
		json!({"forward":f.record(), "verify":v.record(), "semantics":v.semantics(),
		"inverse":i.record(), "rollback":r.record(), "native_after_sha256":artifact::sha(r.after()),
		"automatic_risk_rollback":!rollback && rejected}),
	)?;
	let after = store::finish(p, &commit, file).await?;
	response(p, &after, "COMMITTED_RESTORED_PARENT", None, false)
}

pub(crate) async fn execute(
	request: Request,
	scope: OwnerScope,
	config: &RuntimeConfig,
) -> Result<Value> {
	let p = profile::load(request.profile(), &scope, config).await?;
	if matches!(request, Request::Inspect { .. }) {
		if io::exists(&p.root).await? {
			io::directory(&p.root, false).await?;
		}
		let state = store::read(&p).await?;
		let mut answer = response(&p, &state, "INSPECTED", None, true)?;
		for operation in ["apply", "rollback"] {
			let intent = read_intent(&p, &format!("{operation}.request.json")).await?;
			let file = format!("{operation}.commit.json");
			let completion = store::inspect_completion(&p.root, &file, intent.as_ref()).await?;
			let pending = match completion {
				store::Completion::NotStarted => false,
				store::Completion::Pending => true,
				store::Completion::Complete(commit) => {
					store::verify_commit(&p, &commit, &file)?;
					false
				}
			};
			answer[format!("pending_{operation}")] = json!(pending);
		}
		return Ok(answer);
	}
	let (id, operation, expected, allow_new) = match request {
		Request::Apply {
			request_id,
			expected,
			..
		} => (request_id, "apply", Some(expected), true),
		Request::Rollback {
			request_id,
			expected,
			..
		} => (request_id, "rollback", Some(expected), true),
		Request::Reconcile { request_id, .. } => (request_id, "reconcile", None, false),
		Request::Inspect { .. } => bail!("inspect route already handled"),
	};
	profile::name(&id)?;
	if std::env::var("HEPTA_EFFECT_OWNER_FENCE_REQUIRED").as_deref() != Ok("1") {
		bail!("WSP_MODEL publication requires the installed global owner fence");
	}
	let _owner_admission = effect_owner_fence::admit_new_effect().await?;
	let parent = p.root.parent().context("model registry parent")?;
	io::directory(parent, true).await?;
	let lease = Arc::new(io::ModelLease::acquire(&p.root).await?);
	let mut state = store::read(&p).await?;
	let apply = read_intent(&p, "apply.request.json").await?;
	if operation == "apply" {
		let expected = expected.as_ref().context("apply expected version")?;
		if let Some(intent) = &apply {
			require_intent(intent, &id, "apply", Some(expected))?;
		} else {
			begin(&p, &state, &id, "apply", expected).await?;
		}
		if io::exists(&p.root.join("rollback.request.json")).await? {
			return response(
				&p,
				&state,
				"ROLLBACK_ALREADY_AUTHORIZED_USE_ORIGINAL_ROLLBACK",
				None,
				true,
			);
		}
		return drive(&p, &lease, &state, &id, false, true).await;
	}
	let apply = apply.context("no original apply transaction; reconcile cannot create one")?;
	require_intent(&apply, &id, "apply", None)?;
	let mut reversal = read_intent(&p, "rollback.request.json").await?;
	if operation == "rollback" {
		let expected = expected.as_ref().context("rollback expected version")?;
		if let Some(intent) = &reversal {
			require_intent(intent, &id, "rollback", Some(expected))?;
		} else {
			let commit = store::retained_commit(&p, "apply.commit.json")
				.await?
				.context("apply is pending; use original apply/reconcile")?;
			if commit.request_id != id || commit.after.phase != "candidate" {
				bail!("no accepted candidate for explicit rollback");
			}
			state = store::finish(&p, &commit, "apply.commit.json").await?;
			begin(&p, &state, &id, "rollback", expected).await?;
			reversal = read_intent(&p, "rollback.request.json").await?;
		}
	}
	if let Some(intent) = reversal {
		require_intent(&intent, &id, "rollback", None)?;
		drive(&p, &lease, &state, &id, true, allow_new).await
	} else {
		drive(&p, &lease, &state, &id, false, false).await
	}
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
#[path = "two_coordinate_tests.rs"]
mod two_coordinate_tests;

#[cfg(test)]
#[path = "completion_tests.rs"]
mod completion_tests;
