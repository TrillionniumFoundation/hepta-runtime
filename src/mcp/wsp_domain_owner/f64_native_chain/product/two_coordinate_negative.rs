// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Isolated real negative-full64 fixed-pair profile. A historical positive pair
//! qualifies only the same program. The current candidate needs its own fresh
//! Q60 return, full196 forward, and full196 inverse before restored publication.
use super::profile::{File, Loaded, Model, Plan, Profile};
use super::store::State;
use super::{
	artifact, io, negative_full64, packet, profile, store, two_coordinate, two_coordinate_native,
};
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
	qualification: two_coordinate_native::Qualification,
	qualified_reference_arm: String,
	qualified_reference_candidate: Model,
	full64_authority: File,
}
pub(super) struct Prepared {
	pub program_reference: two_coordinate_native::Prepared,
	pub qualified_reference_arm: String,
	pub qualified_reference_candidate: artifact::Triplet,
	pub input0: Vec<u8>,
	pub input1: Vec<u8>,
	pub output: Vec<u8>,
	pub quality: negative_full64::Quality,
	pub configuration: artifact::Pin,
}
impl Prepared {
	fn expected(&self, spec_sha256: String) -> packet::LocalExpected {
		packet::LocalExpected {
			image_sha256: self.program_reference.image.sha256.clone(),
			protocol_sha256: self.program_reference.protocol_sha256.clone(),
			spec_sha256,
			input0: self.input0.clone(),
			input1: self.input1.clone(),
			target: self.output.clone(),
		}
	}
	fn historical_program(&self) -> Value {
		json!({
			"schema":"wsp-positive-program-reference-not-new-candidate-qualification.v1",
			"qualified_image":self.program_reference.image,
			"original98_result":self.program_reference.qualification,
			"original98_outer":self.program_reference.original_terminal,
			"original98_job_id":self.program_reference.original_job_id,
			"original98_request_digest":self.program_reference.original_request_digest,
			"qualified_reference_arm":self.qualified_reference_arm,
			"qualified_reference_candidate":self.qualified_reference_candidate,
			"new_candidate_qualified_by_original98":false,
			"current_candidate_local_call_must_be_fresh_observed":true,
			"origin_authentication_required_from_private_operator":true
		})
	}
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
	if plan.schema != "wsp-f64-two-coordinate-negative-chain-plan.v1"
		|| plan.retained_quality_scope
			!= "TWO_COORDINATE_Q60_LOCAL_EXEC_POLICY_CACHE_NEGATIVE_FULL64"
		|| plan.support != [113, 146]
		|| plan.calls.len() != 3
		|| plan.rollback_controller.is_some()
		|| !plan.authority_files.is_empty()
		|| plan.calls.iter().any(|c| c.context.is_some())
	{
		bail!("distinct closed three-call negative-full64 plan required");
	}
	artifact::digest(&plan.operator_owner_closure_sha256)?;
	if plan.operator_owner_closure_sha256 != profile.product_source_manifest_sha256 {
		bail!("full current product source closure differs");
	}
	let config_file = plan
		.two_coordinate
		.as_ref()
		.context("new negative profile attachment")?;
	let config_raw = two_coordinate::read_private(config_file, 65536, profile).await?;
	let config: Config =
		serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&config_raw)?)?;
	if config.schema != "wsp-two-coordinate-negative-policy-cache-admission.v1"
		|| !matches!(
			config.qualified_reference_arm.as_str(),
			"direct" | "gradient"
		) {
		bail!("historical program reference must have an explicit old endpoint identity");
	}
	let worker = two_coordinate::read_private(&plan.worker, 65536, profile).await?;
	if plan.worker_sha256 != WORKER_SHA || artifact::sha(&worker) != WORKER_SHA {
		bail!("same closed original three-call worker required");
	}
	// The reference is read through the same private asset root before snapshot
	// construction. Old endpoint/native qualification checks remain unchanged.
	two_coordinate::read_private(
		&config.qualified_reference_candidate.artifact,
		artifact::CONTAINER_CAP,
		profile,
	)
	.await?;
	two_coordinate::read_private(
		&config.qualified_reference_candidate.canonical,
		artifact::JSON_CAP,
		profile,
	)
	.await?;
	let reference = artifact::Pair::new_two_coordinate(
		profile::snapshot(&plan.parent).await?,
		profile::snapshot(&config.qualified_reference_candidate).await?,
	)?;
	if reference.parent.pins != pair.parent.pins || reference.candidate.pins == pair.candidate.pins
	{
		bail!("new negative candidate and historical positive reference must remain distinct");
	}
	let program_reference = two_coordinate_native::prepare(
		&config.qualification,
		&config.qualified_reference_arm,
		&reference,
		profile,
	)
	.await?;
	let constants = crate::mcp::rea_evidence::parse_unique_json(
		&two_coordinate::read_private(&config.qualification.constants, 65536, profile).await?,
	)?;
	let (input0, input1, output) = two_coordinate_native::expected(pair, &constants)?;
	let authority_raw =
		two_coordinate::read_private(&config.full64_authority, 262144, profile).await?;
	let authority: negative_full64::Authority =
		serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&authority_raw)?)?;
	let quality = negative_full64::prepare(
		&authority,
		&config.full64_authority.pin,
		pair,
		profile,
		&config.qualification.constants.pin,
		&output,
	)
	.await?;
	if quality.accepted {
		bail!("this isolated negative profile cannot adopt a candidate");
	}
	let mut digests = std::collections::BTreeSet::new();
	for (index, call) in plan.calls.iter().enumerate() {
		let spec: Spec = serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(
			&call.spec.read(32768).await?,
		)?)?;
		request(&call.request, &spec, &call.spec.pin, index, plan, profile)?;
		if !digests.insert(jobs::request_digest(&call.request)?)
			|| spec.protocol_sha256 != program_reference.protocol_sha256
		{
			bail!("distinct original native keys and unchanged local protocol required");
		}
		let (input, patch, target) = if index == 0 {
			if spec.kind != "local_admission"
				|| spec.entry != "wspq60_f17"
				|| spec.image_pin != program_reference.image
			{
				bail!("new original candidate admission must use the same qualified HIA program");
			}
			(&input0, &input1, &output)
		} else {
			if spec.kind != "patch"
				|| spec.entry != "wsp18_patch_f0"
				|| spec.image_pin.bytes != 27632
				|| spec.image_pin.sha256 != packet::PATCH_SHA
			{
				bail!("original full196 patch/inverse image required");
			}
			if index == 1 {
				(&pair.parent.payload, &pair.forward, &pair.candidate.payload)
			} else {
				(&pair.candidate.payload, &pair.inverse, &pair.parent.payload)
			}
		};
		if artifact::unhex(&spec.input0_hex, input.len())? != *input
			|| artifact::unhex(&spec.input1_hex, patch.len())? != *patch
			|| spec.output_bytes != target.len().to_string()
		{
			bail!("exact current-candidate local/forward/inverse bytes differ");
		}
	}
	Ok(Prepared {
		program_reference,
		qualified_reference_arm: config.qualified_reference_arm,
		qualified_reference_candidate: reference.candidate.pins,
		input0,
		input1,
		output,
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
	// This apply performs its mandatory inverse inside the same original intent.
	// It has no "adopt candidate then explicit rollback" branch.
	if rollback || prepared.quality.accepted {
		bail!("negative-full64 profile is a single rejecting apply with mandatory inverse");
	}
	let file = "apply.commit.json";
	if let Some(commit) = store::retained_commit(p, file).await? {
		if commit.request_id != id || commit.after.phase != "restored" {
			bail!("retained negative commit belongs to another operation");
		}
		let after = store::finish(p, &commit, file).await?;
		return super::response(p, &after, "COMMITTED_RETAINED", None, true);
	}
	let Some(ldir) = super::native_step(p, lease, before, 0, allow_new).await? else {
		return super::response(p, before, "READY_NEXT_ORIGINAL_REQUEST", Some(1), false);
	};
	let expected = prepared.expected(p.plan.calls[0].spec.pin.sha256.clone());
	let Some(local) = packet::observe_local(&p.plan.calls[0].request, &expected, &ldir).await?
	else {
		return super::response(p, before, "PENDING_ORIGINAL", Some(1), false);
	};
	let Some(fdir) = super::native_step(p, lease, before, 1, allow_new).await? else {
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
		bail!("whole native candidate head differs");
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
			"local_admission":local.record(),"forward":f.record(),"inverse":i.record(),
			"full64":prepared.quality,"configuration":prepared.configuration,
			"historical_program_reference":prepared.historical_program(),
			"automatic_full64_rejection_rollback":true,
			"candidate_was_ever_published_as_CURRENT":false,
			"original_gzip_canonical_all196_restored":true,
			"all4322_other_network_words_protected":true,
			"hardcrash_injected":false,"post_publication_IO_fault_injected":false,
			"legacy_native192_controller_used":false,
			"new_actor_or_DP_calls":0
		}),
	)?;
	let after = store::finish(p, &commit, file).await?;
	super::response(p, &after, "COMMITTED_RESTORED_PARENT", None, false)
}

#[cfg(test)]
#[path = "two_coordinate_negative_tests.rs"]
mod tests;
