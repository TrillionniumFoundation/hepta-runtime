// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Explicit Q60/two-coordinate profile. Three original native calls are local
//! admission, forward physical patch and inverse physical patch. Full64 quality
//! arithmetic and durable publication are Rust, never labelled native192.
use super::profile::{File, Loaded, Plan, Profile};
use super::store::State;
use super::{artifact, io, packet, profile, store, two_coordinate_native, two_coordinate_quality};
use crate::mcp::runtime::jobs::{self, ProcessStartParams};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;

const WORKER_SHA: &str = "3a3ea8116a37fe823c3c120c3b36c02a80881e6fed84b1e8fdbc9a941905102d";
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Config {
	schema: String,
	arm: String,
	qualification: two_coordinate_native::Qualification,
	full64_authority: File,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
	schema: String,
	ordinal: String,
	kind: String,
	claim_directory: String,
	python_image_sha256: String,
	worker_sha256: String,
	image_path: String,
	image_pin: artifact::Pin,
	input0_hex: String,
	input1_hex: String,
	output_bytes: String,
	protocol_sha256: String,
	entry: String,
}
pub(super) struct Prepared {
	pub local: two_coordinate_native::Prepared,
	pub quality: two_coordinate_quality::Quality,
	pub configuration: artifact::Pin,
}
pub(super) async fn read_private(file: &File, cap: usize, profile: &Profile) -> Result<Vec<u8>> {
	io::normalized(&file.path)?;
	if !file.path.starts_with(&profile.asset_root)
		|| tokio::fs::canonicalize(&file.path).await? != file.path
	{
		bail!("new private authority escaped the administrator asset root");
	}
	file.read(cap).await
}
fn request(
	r: &ProcessStartParams,
	s: &Spec,
	spec_pin: &artifact::Pin,
	index: usize,
	plan: &Plan,
	profile: &Profile,
) -> Result<()> {
	let ordinal = index + 1;
	let cwd = r
		.cwd
		.as_deref()
		.context("fixed remote original call root")?;
	if r.host != profile.native_host
		|| r.executable != profile.native_executable
		|| s.python_image_sha256 != profile.python_image_sha256
		|| r.timeout_seconds != Some(12)
		|| r.cpu_quota_percent != Some(100)
		|| r.memory_max_bytes != Some(268435456)
		|| r.stdin.is_some()
		|| r.nice.is_some()
		|| r.idempotency_key.as_deref() != Some(format!("{}-{}", plan.namespace, ordinal).as_str())
		|| r.args
			!= vec![
				"-I".to_owned(),
				"-B".to_owned(),
				"-u".to_owned(),
				format!("{cwd}/worker.py"),
				format!("{cwd}/call_{ordinal:02}.json"),
				spec_pin.sha256.clone(),
			] || s.claim_directory != format!("{cwd}/claim_{ordinal:02}")
		|| !Path::new(cwd).is_absolute()
		|| !Path::new(&r.executable).is_absolute()
		|| !Path::new(&s.image_path).is_absolute()
		|| s.schema != "wsp-f64-two-coordinate-single-native-call.v1"
		|| s.ordinal != ordinal.to_string()
		|| s.worker_sha256 != WORKER_SHA
	{
		bail!("closed original two-coordinate call/source/namespace differs");
	}
	for path in [
		cwd,
		r.executable.as_str(),
		s.image_path.as_str(),
		s.claim_directory.as_str(),
	] {
		io::normalized(Path::new(path))?;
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
		bail!("closed original native environment differs");
	}
	Ok(())
}
pub(super) async fn prepare(
	plan: &Plan,
	profile: &Profile,
	pair: &artifact::Pair,
) -> Result<Prepared> {
	if plan.schema != "wsp-f64-two-coordinate-chain-plan.v1"
		|| plan.support != [113, 146]
		|| plan.calls.len() != 3
		|| plan.rollback_controller.is_some()
		|| !plan.authority_files.is_empty()
		|| plan.calls.iter().any(|c| c.context.is_some())
	{
		bail!("no old controller/native192/alternate support in two-coordinate profile");
	}
	artifact::digest(&plan.operator_owner_closure_sha256)?;
	if plan.operator_owner_closure_sha256 != profile.product_source_manifest_sha256 {
		bail!("complete current product source closure must bind the installed profile");
	}
	let config_file = plan
		.two_coordinate
		.as_ref()
		.context("explicit new profile attachment")?;
	let config_raw = read_private(config_file, 65536, profile).await?;
	let config: Config =
		serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&config_raw)?)?;
	if config.schema != "wsp-two-coordinate-product-admission.v1"
		|| !matches!(config.arm.as_str(), "direct" | "gradient")
	{
		bail!("one named saved actual endpoint required");
	}
	let worker = read_private(&plan.worker, 65536, profile).await?;
	if plan.worker_sha256 != WORKER_SHA || artifact::sha(&worker) != WORKER_SHA {
		bail!("entire closed three-call worker differs");
	}
	let local =
		two_coordinate_native::prepare(&config.qualification, &config.arm, pair, profile).await?;
	let authority_raw = read_private(&config.full64_authority, 65536, profile).await?;
	let authority: two_coordinate_quality::Authority =
		serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&authority_raw)?)?;
	if authority.arm != config.arm || authority.point.pin != local.point {
		bail!("quality and local native admission use different saved points");
	}
	let quality =
		two_coordinate_quality::prepare(&authority, &config.full64_authority.pin, pair, profile)
			.await?;
	let mut digests = std::collections::BTreeSet::new();
	for (index, call) in plan.calls.iter().enumerate() {
		let spec: Spec = serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(
			&call.spec.read(32768).await?,
		)?)?;
		request(&call.request, &spec, &call.spec.pin, index, plan, profile)?;
		if !digests.insert(jobs::request_digest(&call.request)?)
			|| spec.protocol_sha256 != local.protocol_sha256
		{
			bail!("independent original native keys and one local protocol required");
		}
		let (input, patch, output) = if index == 0 {
			if spec.kind != "local_admission"
				|| spec.entry != "wspq60_f17"
				|| spec.image_pin != local.image
			{
				bail!("new original local admission must use the qualified private image");
			}
			(&local.input0, &local.input1, &local.output)
		} else {
			if spec.kind != "patch"
				|| spec.entry != "wsp18_patch_f0"
				|| spec.image_pin.bytes != 27632
				|| spec.image_pin.sha256 != packet::PATCH_SHA
			{
				bail!("original196 physical patch/inverse image required");
			}
			if index == 1 {
				(&pair.parent.payload, &pair.forward, &pair.candidate.payload)
			} else {
				(&pair.candidate.payload, &pair.inverse, &pair.parent.payload)
			}
		};
		if artifact::unhex(&spec.input0_hex, input.len())? != *input
			|| artifact::unhex(&spec.input1_hex, patch.len())? != *patch
			|| spec.output_bytes != output.len().to_string()
		{
			bail!("exact original two-coordinate input/forward/inverse bytes differ");
		}
	}
	Ok(Prepared {
		local,
		quality,
		configuration: config_file.pin.clone(),
	})
}

pub(super) async fn drive(
	p: &Loaded,
	prepared: &Prepared,
	lease: &Arc<io::ModelLease>,
	before: &State,
	id: &str,
	rollback: bool,
	allow_new: bool,
) -> Result<Value> {
	let file = if rollback {
		"rollback.commit.json"
	} else {
		"apply.commit.json"
	};
	if let Some(commit) = store::retained_commit(p, file).await? {
		if commit.request_id != id {
			bail!("retained new-profile commit belongs to another request");
		}
		let after = store::finish(p, &commit, file).await?;
		return super::response(p, &after, "COMMITTED_RETAINED", None, true);
	}
	// Every original must have its own durable intent. Reconcile cannot fill an
	// absent intent or infer that an unobserved effect did not happen.
	let Some(ldir) = super::native_step(p, lease, before, 0, allow_new && !rollback).await? else {
		return super::response(p, before, "READY_NEXT_ORIGINAL_REQUEST", Some(1), false);
	};
	let expected = prepared
		.local
		.expected(p.plan.calls[0].spec.pin.sha256.clone());
	let Some(local) = packet::observe_local(&p.plan.calls[0].request, &expected, &ldir).await?
	else {
		return super::response(p, before, "PENDING_ORIGINAL", Some(1), false);
	};
	let Some(fdir) = super::native_step(p, lease, before, 1, allow_new && !rollback).await? else {
		return super::response(p, before, "READY_NEXT_ORIGINAL_REQUEST", Some(2), false);
	};
	let forward = packet::PatchExpected {
		payload: p.pair.parent.payload.clone(),
		patch: p.pair.forward.clone(),
		target: p.pair.candidate.payload.clone(),
		spec_sha256: p.plan.calls[1].spec.pin.sha256.clone(),
	};
	let Some(f) = packet::observe_patch(&p.plan.calls[1].request, &forward, &fdir).await? else {
		return super::response(p, before, "PENDING_ORIGINAL", Some(2), false);
	};
	if f.output() != p.pair.candidate.payload {
		bail!("native complete candidate head differs");
	}
	let quality = &prepared.quality;
	if !rollback && quality.accepted {
		let commit = store::commit(
			p,
			before,
			id,
			false,
			json!({
			"local_admission":local.record(),"forward":f.record(),"full64":quality,
			"configuration":prepared.configuration,"qualified_local_native":{"result":prepared.local.qualification,
			"original_outer_terminal":prepared.local.original_terminal,
			"original_job_id":prepared.local.original_job_id,
			"original_request_digest":prepared.local.original_request_digest,
			"terminal_fields_validated":true,"origin_authentication_required_from_private_operator":true},
			"local_predicate_is_not_global_quality":true,"legacy_native192_controller_used":false,
			"whole_prepared_candidate_matches_native_head":true}),
		)?;
		let after = store::finish(p, &commit, file).await?;
		return super::response(p, &after, "COMMITTED_RESEARCH_CANDIDATE", None, false);
	}
	store::check_snapshot(&p.root, &p.pair.candidate.pins).await?;
	let Some(idir) = super::native_step(p, lease, before, 2, allow_new).await? else {
		return super::response(p, before, "READY_NEXT_ORIGINAL_REQUEST", Some(3), false);
	};
	let inverse = packet::PatchExpected {
		payload: p.pair.candidate.payload.clone(),
		patch: p.pair.inverse.clone(),
		target: p.pair.parent.payload.clone(),
		spec_sha256: p.plan.calls[2].spec.pin.sha256.clone(),
	};
	let Some(i) = packet::observe_patch(&p.plan.calls[2].request, &inverse, &idir).await? else {
		return super::response(p, before, "PENDING_ORIGINAL", Some(3), false);
	};
	let parent = profile::snapshot(&p.plan.parent).await?;
	p.pair.restored(i.output(), &parent)?;
	store::check_snapshot(&p.root, &parent.pins).await?;
	let commit = store::commit(
		p,
		before,
		id,
		true,
		json!({
		"local_admission":local.record(),"forward":f.record(),"inverse":i.record(),"full64":quality,
		"configuration":prepared.configuration,"qualified_local_native":{"result":prepared.local.qualification,
			"original_outer_terminal":prepared.local.original_terminal,
			"original_job_id":prepared.local.original_job_id,
			"original_request_digest":prepared.local.original_request_digest,
			"terminal_fields_validated":true,"origin_authentication_required_from_private_operator":true},
		"automatic_full64_rejection_rollback":!rollback&&!quality.accepted,
		"original_gzip_canonical_all196_restored":true,"legacy_native192_controller_used":false}),
	)?;
	let after = store::finish(p, &commit, file).await?;
	super::response(p, &after, "COMMITTED_RESTORED_PARENT", None, false)
}
