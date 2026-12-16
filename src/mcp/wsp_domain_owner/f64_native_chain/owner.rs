// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Operator-only four-call research chain. No MCP registration or production pointer.
//! Every resume reobserves original terminal authority; serialized records grant nothing.
use super::super::{
	native_domain_verify::PreparedVerify, native_receipt_adapter::ExpectedGateReturn,
};
use super::{
	artifact::{self, Pair, Pin, Snapshot, Triplet},
	journal, packet,
	rollback::PreparedRollback,
};
use crate::{
	mcp::runtime::jobs::{self, ProcessStartParams},
	native,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
	collections::BTreeSet,
	path::{Path, PathBuf},
	time::Duration,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct File {
	pub path: PathBuf,
	pub pin: Pin,
}
impl File {
	async fn read(&self, cap: usize) -> Result<Vec<u8>> {
		let raw = journal::read(&self.path, cap).await?;
		self.pin.check(&raw, cap)?;
		Ok(raw)
	}
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Model {
	artifact: File,
	canonical: File,
	pins: Triplet,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Call {
	request: ProcessStartParams,
	spec: File,
	context: Option<File>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
	schema: String,
	namespace: String,
	directory: PathBuf,
	worker: File,
	worker_sha256: String,
	operator_owner_closure_sha256: String,
	retained_quality_scope: String,
	parent: Model,
	candidate: Model,
	support: Vec<usize>,
	authority_files: Vec<File>,
	rollback_controller: File,
	calls: Vec<Call>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Spec {
	pub schema: String,
	pub ordinal: String,
	pub kind: String,
	pub claim_directory: String,
	pub python_image_sha256: String,
	pub worker_sha256: String,
	pub image_path: String,
	pub image_pin: Pin,
	pub input0_hex: String,
	pub input1_hex: String,
	pub output_bytes: String,
	pub context_path: Option<String>,
}
fn field(v: &serde_json::Value, key: &str) -> Result<String> {
	Ok(v.get(key)
		.and_then(|x| x.as_str())
		.with_context(|| format!("string {key} required"))?
		.to_owned())
}
fn expected(call: &Call, spec: &Spec, context: &[u8]) -> Result<ExpectedGateReturn> {
	let v = crate::mcp::rea_evidence::parse_unique_json(context)?;
	let protocol_sha256 = field(&v, "source_protocol_sha256")?;
	if protocol_sha256 != super::rollback::PROTOCOL {
		bail!("fixed qualified native domain protocol required")
	}
	Ok(ExpectedGateReturn {
		protocol_sha256,
		qualified_image_sha256: spec.image_pin.sha256.clone(),
		before_state_sha256: artifact::sha(&artifact::unhex(&spec.input0_hex, 1024)?),
		event_sha256: artifact::sha(&artifact::unhex(&spec.input1_hex, 2048)?),
		event_manifest_sha256: artifact::sha(context),
		original_request_digest: jobs::request_digest(&call.request)?,
		controller_authority_sha256: field(&v, "controller_authority_sha256")?,
		ndu_authority_sha256: field(&v, "ndu_authority_sha256")?,
	})
}
fn validate_request(call: &Call, spec: &Spec, index: usize, namespace: &str) -> Result<()> {
	let r = &call.request;
	// Epoch2 is an explicit AI395 execution profile. Historical namespaces keep
	// the original ROG profile; no host, interpreter or permission is inferred.
	let (host, executable, python_sha) = if namespace == "wsp-f64-native-chain-axis1-mcp-5177-v2" {
		(
			"ai395",
			"/usr/bin/python3.14",
			"52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41",
		)
	} else {
		(
			"rog",
			"/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12",
			"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff",
		)
	};
	if spec.schema != "wsp-f64-single-native-call.v1"
		|| spec.ordinal != (index + 1).to_string()
		|| r.host != host
		|| r.executable != executable
		|| spec.python_image_sha256 != python_sha
		|| r.timeout_seconds != Some(12)
		|| r.cpu_quota_percent != Some(100)
		|| r.memory_max_bytes != Some(268435456)
		|| r.stdin.is_some()
		|| r.nice.is_some()
		|| r.idempotency_key.as_deref() != Some(format!("{namespace}-{}", index + 1).as_str())
		|| r.args.len() != 6
		|| r.args[0] != "-I"
		|| r.args[1] != "-B"
		|| r.args[2] != "-u"
		|| r.args[5] != call.spec.pin.sha256
		|| r.cwd.as_deref()
			!= Path::new(&spec.claim_directory)
				.parent()
				.and_then(|p| p.to_str())
	{
		bail!("frozen same-key one-call Runtime request differs")
	}
	// Local immutable custody and remote immutable staging have explicit different
	// paths. Contents are bound by one full spec SHA and a closed remote basename.
	if !Path::new(&r.executable).is_absolute()
		|| !Path::new(&r.args[3]).is_absolute()
		|| !Path::new(&spec.claim_directory).is_absolute()
	{
		bail!("absolute sealed paths required")
	}
	let cwd = r.cwd.as_deref().context("remote staging root required")?;
	if r.args[3] != format!("{cwd}/worker.py")
		|| r.args[4] != format!("{cwd}/call_{:02}.json", index + 1)
		|| spec.claim_directory != format!("{cwd}/claim_{:02}", index + 1)
	{
		bail!("closed remote stage paths differ")
	}
	let allowed = [
		("OPENBLAS_NUM_THREADS", "1"),
		("OMP_NUM_THREADS", "1"),
		("MKL_NUM_THREADS", "1"),
	];
	if r.env.len() != 3
		|| allowed
			.iter()
			.any(|(k, v)| r.env.get(*k).map(String::as_str) != Some(*v))
	{
		bail!("closed worker environment differs")
	}
	Ok(())
}
async fn start_or_original(call: &Call, dir: &Path) -> Result<()> {
	let raw = serde_json::to_vec(&call.request)?;
	let intent = dir.join("REQUEST.original.json");
	if journal::exists(&intent).await? {
		if journal::read(&intent, journal::SMALL_CAP).await? != raw {
			bail!("original request changed")
		}
		return Ok(()); // Existing intent, including pre-launch crash, is observe-only.
	}
	journal::retain(dir, "REQUEST.original.json", &raw, journal::SMALL_CAP).await?;
	// Cancellation may leave an unknown effect. The existing durable owner retains
	// the original request; never replace it or use another key.
	let response = tokio::time::timeout(
		Duration::from_secs(30),
		native::execute_or_observe(call.request.clone()),
	)
	.await;
	let raw = match response {
		Ok(Ok(raw)) => raw.into_bytes(),
		Ok(Err(e)) => format!("START_ERROR: {e:#}").into_bytes(),
		Err(e) => format!("START_UNKNOWN: {e}").into_bytes(),
	};
	journal::retain(dir, "START_RESPONSE.original", &raw, journal::SMALL_CAP).await?;
	Ok(())
}
async fn snapshot(m: &Model) -> Result<Snapshot> {
	Snapshot::from_bytes(
		m.artifact.read(artifact::CONTAINER_CAP).await?,
		m.canonical.read(artifact::JSON_CAP).await?,
		&m.pins,
	)
}
fn pending(stage: usize) -> serde_json::Value {
	serde_json::json!({"schema":"wsp-f64-chain-progress.v1","state":"PENDING_ORIGINAL",
		"stage":stage,"observe_only":true,"model_quality_claimed":false,"production_adoption":false})
}
pub(crate) async fn run(
	plan_path: &Path,
	plan_sha: &str,
	execute: bool,
) -> Result<serde_json::Value> {
	artifact::digest(plan_sha)?;
	let raw = journal::read(plan_path, 262144).await?;
	if artifact::sha(&raw) != plan_sha {
		bail!("operator exact plan commitment differs")
	}
	let plan: Plan = serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&raw)?)?;
	if plan.schema != "wsp-f64-native-chain-plan.v1"
		|| plan.namespace.len() > 150
		|| !plan.namespace.starts_with("wsp-f64-native-chain-")
		|| !plan
			.namespace
			.bytes()
			.all(|c| c.is_ascii_alphanumeric() || c == b'-')
		|| plan.calls.len() != 4
		|| plan.support != [97]
		|| plan.authority_files.is_empty()
		|| plan.authority_files.len() > 256
		|| plan.retained_quality_scope != "AXIS1_RETAINED_ACTUAL_PLUS_NATIVE192"
	{
		bail!("only the frozen retained AXIS1 research plan is supported")
	}
	artifact::digest(&plan.worker_sha256)?;
	artifact::digest(&plan.operator_owner_closure_sha256)?;
	let _lock = journal::lock(&plan.directory).await?;
	journal::retain(&plan.directory, "PLAN.original.json", &raw, 262144).await?;
	let mut total = 0usize;
	let mut paths = BTreeSet::new();
	for file in &plan.authority_files {
		if !paths.insert(&file.path) {
			bail!("duplicate original authority")
		}
		let raw = file.read(16 * 1024 * 1024).await?;
		total = total
			.checked_add(raw.len())
			.context("authority total overflow")?;
		if total > 64 * 1024 * 1024 {
			bail!("bounded historical authority")
		}
	}
	let pair = Pair::new(
		snapshot(&plan.parent).await?,
		snapshot(&plan.candidate).await?,
		&plan.support,
	)?;
	if pair.changed != plan.support {
		bail!("exact changed continuation-bias support differs")
	}
	let worker = plan.worker.read(65536).await?;
	if artifact::sha(&worker) != plan.worker_sha256 {
		bail!("whole worker source differs")
	}
	let mut specs = Vec::new();
	for (i, call) in plan.calls.iter().enumerate() {
		let raw = call.spec.read(32768).await?;
		let spec: Spec =
			serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&raw)?)?;
		validate_request(call, &spec, i, &plan.namespace)?;
		if spec.worker_sha256 != plan.worker_sha256 {
			bail!("different worker closure")
		}
		specs.push(spec);
	}
	let verify_context = plan.calls[1]
		.context
		.as_ref()
		.context("VERIFY context required")?
		.read(32768)
		.await?;
	let verify_expected = expected(&plan.calls[1], &specs[1], &verify_context)?;
	let verify = PreparedVerify::from_operator_manifest(&verify_context, &verify_expected)?;
	if verify.owner_closure_sha256() != plan.operator_owner_closure_sha256
		|| verify.parent_artifact_sha256() != pair.parent.pins.artifact.sha256
		|| verify.candidate_artifact_sha256() != pair.candidate.pins.artifact.sha256
	{
		bail!("retained quality belongs to different owner/model bytes")
	}
	for (index, input, patch, target) in [
		(
			0,
			&pair.parent.payload,
			&pair.forward,
			&pair.candidate.payload,
		),
		(
			2,
			&pair.candidate.payload,
			&pair.inverse,
			&pair.parent.payload,
		),
	] {
		let s = &specs[index];
		if s.kind != "patch"
			|| s.image_pin.sha256 != packet::PATCH_SHA
			|| s.image_pin.bytes != 27632
			|| s.output_bytes != "1568"
			|| s.context_path.is_some()
			|| plan.calls[index].context.is_some()
			|| artifact::unhex(&s.input0_hex, 1568)? != *input
			|| artifact::unhex(&s.input1_hex, patch.len())? != *patch
			|| target.len() != 1568
		{
			bail!("whole forward/inverse specification differs")
		}
	}
	let vm = crate::mcp::rea_evidence::parse_unique_json(&verify_context)?;
	let expected_models = [
		&pair.parent.pins.artifact.sha256,
		&pair.parent.pins.canonical.sha256,
		&pair.parent.pins.payload.sha256,
		&pair.candidate.pins.artifact.sha256,
		&pair.candidate.pins.canonical.sha256,
		&pair.candidate.pins.payload.sha256,
	];
	for (i, pin) in expected_models.iter().enumerate() {
		if vm["bindings"][i + 6].as_str() != Some(pin.as_str()) {
			bail!("all6 F64 model commitments required")
		}
	}
	let verify_after = verify.expected_after_bytes();
	let rollback_controller = plan.rollback_controller.read(800).await?;
	let rollback_context = plan.calls[3]
		.context
		.as_ref()
		.context("ROLLBACK context required")?
		.read(32768)
		.await?;
	let rv = crate::mcp::rea_evidence::parse_unique_json(&rollback_context)?;
	let mut receipt_preimage = serde_json::to_vec(&serde_json::json!({
		"schema":"wsp-f64-planned-inverse-dependency.v1","namespace":plan.namespace,
		"inverse_request_digest":jobs::request_digest(&plan.calls[2].request)?,
		"parent":pair.parent.pins.payload.sha256,"candidate":pair.candidate.pins.payload.sha256,
		"verify_after":artifact::sha(&verify_after),"dispatch_requires_fresh_observed_inverse":true}))?;
	receipt_preimage.push(b'\n');
	if field(&rv, "inverse_bound_receipt_sha256")? != artifact::sha(&receipt_preimage) {
		bail!("inverse receipt does not bind this exact dependency")
	}
	let rollback = PreparedRollback::build(
		&verify_after,
		&rollback_controller,
		&plan.rollback_controller.pin.sha256,
		&field(&rv, "inverse_bound_receipt_sha256")?,
	)?;
	let rollback_expected = expected(&plan.calls[3], &specs[3], &rollback_context)?;
	if field(&rv, "schema")? != "wsp-f64-native-rollback-context.v1"
		|| field(&rv, "original_request_digest")? != rollback_expected.original_request_digest
		|| field(&rv, "inverse_original_request_digest")?
			!= jobs::request_digest(&plan.calls[2].request)?
		|| field(&rv, "parent_payload_sha256")? != pair.parent.pins.payload.sha256
		|| field(&rv, "candidate_payload_sha256")? != pair.candidate.pins.payload.sha256
		|| field(&rv, "expected_after_sha256")? != artifact::sha(&rollback.after)
		|| artifact::unhex(&specs[3].input0_hex, 1024)? != rollback.before
		|| artifact::unhex(&specs[3].input1_hex, 2048)? != rollback.event
	{
		bail!("inverse-bound exact rollback contract differs")
	}
	for i in [1, 3] {
		if specs[i].kind != "gate"
			|| specs[i].output_bytes != "1024"
			|| specs[i].image_pin.sha256 != super::rollback::GATE_SHA
			|| specs[i].image_pin.bytes != 167232
			|| specs[i].context_path
				!= Some(format!(
					"{}/call_{:02}.context.json",
					plan.calls[i]
						.request
						.cwd
						.as_deref()
						.context("remote stage root")?,
					i + 1
				)) {
			bail!("fixed original gate profile differs")
		}
	}
	if !execute {
		return Ok(serde_json::json!({"schema":"wsp-f64-chain-preflight.v1",
		"status":"BOUND_NOT_EXECUTED","planned_native_calls":4,"new_native_calls":0,
		"quality_scope":plan.retained_quality_scope,"plan_sha256":plan_sha,
		"fresh_model_quality_proved":false,"production_adoption":false}));
	}
	// Private immutable snapshots are distinct from native byte state, and are never
	// a live model pointer. Unknown or damaged custody makes this namespace unusable.
	journal::retain(
		&plan.directory,
		"PARENT.original.gz",
		&pair.parent.raw,
		artifact::CONTAINER_CAP,
	)
	.await?;
	journal::retain(
		&plan.directory,
		"PARENT.canonical.json",
		&pair.parent.canonical,
		artifact::JSON_CAP,
	)
	.await?;
	let fdir = journal::subdir(&plan.directory, "call_01").await?;
	start_or_original(&plan.calls[0], &fdir).await?;
	let forward = packet::PatchExpected {
		payload: pair.parent.payload.clone(),
		patch: pair.forward.clone(),
		target: pair.candidate.payload.clone(),
		spec_sha256: plan.calls[0].spec.pin.sha256.clone(),
	};
	let Some(f) = packet::observe_patch(&plan.calls[0].request, &forward, &fdir).await? else {
		return Ok(pending(1));
	};
	journal::retain(&plan.directory, "CANDIDATE.native.bin", f.output(), 1568).await?;
	journal::retain(
		&plan.directory,
		"CANDIDATE.retained.gz",
		&pair.candidate.raw,
		artifact::CONTAINER_CAP,
	)
	.await?;
	journal::retain(
		&plan.directory,
		"CANDIDATE.canonical.json",
		&pair.candidate.canonical,
		artifact::JSON_CAP,
	)
	.await?;
	let vdir = journal::subdir(&plan.directory, "call_02").await?;
	start_or_original(&plan.calls[1], &vdir).await?;
	let Some(v) =
		packet::observe_gate(&plan.calls[1].request, &verify_expected, &verify, &vdir).await?
	else {
		return Ok(pending(2));
	};
	journal::retain_json(&vdir, "SEMANTICS.json", v.semantics()).await?;
	journal::retain(&vdir, "STATE.after.bin", v.after(), 1024).await?;
	// Independent whole candidate/generation identity before inverse. No accepted
	// production handle is ever issued, including when all original risks pass.
	if journal::read(&plan.directory.join("CANDIDATE.native.bin"), 1568).await?
		!= pair.candidate.payload
		|| journal::read(
			&plan.directory.join("CANDIDATE.retained.gz"),
			artifact::CONTAINER_CAP,
		)
		.await? != pair.candidate.raw
		|| journal::read(
			&plan.directory.join("CANDIDATE.canonical.json"),
			artifact::JSON_CAP,
		)
		.await? != pair.candidate.canonical
	{
		bail!("candidate compare-and-swap failed; quarantine, no inverse on unknown bytes")
	}
	let idir = journal::subdir(&plan.directory, "call_03").await?;
	start_or_original(&plan.calls[2], &idir).await?;
	let inverse = packet::PatchExpected {
		payload: pair.candidate.payload.clone(),
		patch: pair.inverse.clone(),
		target: pair.parent.payload.clone(),
		spec_sha256: plan.calls[2].spec.pin.sha256.clone(),
	};
	let Some(i) = packet::observe_patch(&plan.calls[2].request, &inverse, &idir).await? else {
		return Ok(pending(3));
	};
	let parent_fresh = snapshot(&plan.parent).await?;
	pair.restored(i.output(), &parent_fresh)?;
	journal::retain(&plan.directory, "RESTORED.native.bin", i.output(), 1568).await?;
	journal::retain(
		&plan.directory,
		"RESTORED.original.gz",
		&parent_fresh.raw,
		artifact::CONTAINER_CAP,
	)
	.await?;
	journal::retain(
		&plan.directory,
		"RESTORED.canonical.json",
		&parent_fresh.canonical,
		artifact::JSON_CAP,
	)
	.await?;
	let rdir = journal::subdir(&plan.directory, "call_04").await?;
	start_or_original(&plan.calls[3], &rdir).await?;
	let Some(r) =
		packet::observe_rollback(&plan.calls[3].request, &rollback_expected, &rollback, &rdir)
			.await?
	else {
		return Ok(pending(4));
	};
	journal::retain(&rdir, "STATE.after.bin", r.after(), 1024).await?;
	let result = serde_json::json!({"schema":"wsp-f64-native-chain-result.v1",
		"state":"RESEARCH_CHAIN_RESTORED","quality_scope":plan.retained_quality_scope,
		"verify":v.semantics(),"restored_handle":rollback.handle(),
		"chain_total_native_calls":4,"chain_total_patch_calls":2,"chain_total_gate_calls":2,"new_model_forward":0,
		"new_DP":0,"new_planner":0,"production_adoption":false,"crash_automatic_restore_proved":false,
		"parent":pair.parent.pins,"candidate":pair.candidate.pins,
		"original_observations":[f.record(),v.record(),i.record(),r.record()]});
	journal::retain_json(&plan.directory, "COMPLETE.json", &result).await?;
	Ok(result)
}
#[cfg(test)]
#[path = "owner_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "lint_amendment_tests.rs"]
mod lint_amendment_tests;

#[cfg(test)]
#[path = "owner_epoch2_tests.rs"]
mod epoch2_tests;
