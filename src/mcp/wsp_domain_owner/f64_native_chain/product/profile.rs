// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Administrator-pinned fixed-pair plans. Clients cannot install profiles, submit
//! weights, choose native programs or provide alleged native result packets.
use super::super::super::{
	native_domain_verify::PreparedVerify, native_receipt_adapter::ExpectedGateReturn,
};
use super::super::{
	artifact::{self, Pair, Pin, Snapshot, Triplet},
	packet,
	rollback::PreparedRollback,
};
use super::io as journal;
use super::{two_coordinate, two_coordinate_negative};
use crate::mcp::runtime::{
	caller_scope::OwnerScope,
	config::RuntimeConfig,
	jobs::{self, ProcessStartParams},
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
	collections::BTreeSet,
	path::{Path, PathBuf},
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
	pub schema: String,
	pub id: String,
	pub model_id: String,
	pub principal_sha256: String,
	pub policy_sha256: String,
	pub feature_pipeline_sha256: String,
	pub numerical_profile_sha256: String,
	pub asset_root: PathBuf,
	pub plan: File,
	pub native_host: String,
	pub native_executable: String,
	pub python_image_sha256: String,
	pub product_source_manifest_sha256: String,
	pub production_adoption: bool,
}

pub(super) struct Loaded {
	pub profile: Profile,
	pub profile_path: PathBuf,
	pub profile_raw: Vec<u8>,
	pub profile_sha: String,
	pub root: PathBuf,
	pub plan: Plan,
	pub plan_raw: Vec<u8>,
	pub pair: Pair,
	pub chain: PreparedChain,
}

pub(super) struct LegacyPrepared {
	pub verify: PreparedVerify,
	pub verify_expected: ExpectedGateReturn,
	pub rollback: PreparedRollback,
	pub rollback_expected: ExpectedGateReturn,
}
pub(super) enum PreparedChain {
	Axis1(Box<LegacyPrepared>),
	TwoCoordinate(Box<two_coordinate::Prepared>),
	NegativeFull64(Box<two_coordinate_negative::Prepared>),
}

pub(super) fn name(value: &str) -> Result<()> {
	if value.is_empty()
		|| value.len() > 96
		|| !value
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
	{
		bail!("bounded ASCII profile/request/model name required");
	}
	Ok(())
}

pub(super) async fn load(id: &str, scope: &OwnerScope, config: &RuntimeConfig) -> Result<Loaded> {
	name(id)?;
	if !scope.authenticated() {
		bail!("authenticated WSP_MODEL principal required");
	}
	let registry = config.state_dir.join("wsp-f64-model-profiles-v1");
	if !journal::exists(&registry).await? {
		bail!("WSP_MODEL_DISABLED: no administrator profile registry");
	}
	journal::directory(&registry, false).await?;
	let profile_path = registry.join(format!("{id}.json"));
	let profile_raw = journal::read(&profile_path, 16384).await?;
	let profile: Profile =
		serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&profile_raw)?)?;
	let profile_sha = artifact::sha(&profile_raw);
	let policy_sha = artifact::sha(&serde_json::to_vec(config)?);
	for value in [
		&profile.principal_sha256,
		&profile.policy_sha256,
		&profile.feature_pipeline_sha256,
		&profile.numerical_profile_sha256,
		&profile.python_image_sha256,
		&profile.product_source_manifest_sha256,
	] {
		artifact::digest(value)?;
	}
	name(&profile.model_id)?;
	if !matches!(
		profile.schema.as_str(),
		"wsp-f64-model-profile.v1"
			| "wsp-f64-two-coordinate-model-profile.v1"
			| "wsp-f64-two-coordinate-negative-model-profile.v1"
	) || profile.id != id
		|| profile.production_adoption
		|| profile.principal_sha256 != artifact::sha(scope.owner().as_bytes())
		|| profile.policy_sha256 != policy_sha
	{
		bail!("WSP_MODEL profile identity, policy or research boundary differs");
	}
	config.host(&profile.native_host)?;
	for workspace in &config.controller_workspace_roots {
		let exposed = tokio::fs::canonicalize(workspace).await?;
		for private in [&config.state_dir, &profile.asset_root] {
			if private.starts_with(&exposed) || exposed.starts_with(private) {
				bail!("WSP_MODEL private authority must not overlap a generic controller file workspace");
			}
		}
	}
	journal::directory(&profile.asset_root, false).await?;
	journal::normalized(&profile.plan.path)?;
	if !profile.plan.path.starts_with(&profile.asset_root) {
		bail!("plan must be in the private admitted asset root");
	}
	let plan_raw = profile.plan.read(262144).await?;
	let plan_value = crate::mcp::rea_evidence::parse_unique_json(&plan_raw)?;
	let plan: Plan = serde_json::from_value(plan_value.clone())?;
	let legacy = profile.schema == "wsp-f64-model-profile.v1";
	let negative = profile.schema == "wsp-f64-two-coordinate-negative-model-profile.v1";
	let shared_invalid = plan.namespace.len() > 150
		|| plan.namespace != format!("wsp-f64-native-chain-product-{}", profile.id)
		|| !plan
			.namespace
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || b == b'-')
		|| plan.authority_files.len() > 256;
	if legacy {
		if plan_value.get("two_coordinate").is_some() {
			bail!("new profile fields are forbidden in the legacy schema");
		}
		if shared_invalid
			|| plan.schema != "wsp-f64-native-chain-plan.v1"
			|| plan.calls.len() != 4
			|| plan.support != [97]
			|| plan.authority_files.is_empty()
			|| plan.retained_quality_scope != "AXIS1_RETAINED_ACTUAL_PLUS_NATIVE192"
			|| plan.two_coordinate.is_some()
			|| plan.rollback_controller.is_none()
		{
			bail!("only an explicitly installed fixed AXIS1 research pair is supported");
		}
	} else if negative {
		if shared_invalid
			|| plan.schema != "wsp-f64-two-coordinate-negative-chain-plan.v1"
			|| plan.calls.len() != 3
			|| plan.support != [113, 146]
			|| plan.two_coordinate.is_none()
			|| plan.rollback_controller.is_some()
			|| !plan.authority_files.is_empty()
			|| plan.retained_quality_scope
				!= "TWO_COORDINATE_Q60_LOCAL_EXEC_POLICY_CACHE_NEGATIVE_FULL64"
		{
			bail!("distinct complete negative local-exec research plan required");
		}
	} else if shared_invalid
		|| plan.schema != "wsp-f64-two-coordinate-chain-plan.v1"
		|| plan.calls.len() != 3
		|| plan.support != [113, 146]
		|| plan.two_coordinate.is_none()
		|| plan.rollback_controller.is_some()
		|| plan.retained_quality_scope != "TWO_COORDINATE_Q60_RETAINED_ACTUAL64_NO_NATIVE192"
	{
		bail!("explicit three-call two-coordinate research plan required");
	}
	// Every local input is an independently pinned private file. Remote paths have
	// separate fixed process-policy authorization and worker-side whole-file pins.
	let mut files = vec![
		&plan.worker,
		&plan.parent.artifact,
		&plan.parent.canonical,
		&plan.candidate.artifact,
		&plan.candidate.canonical,
	];
	files.extend(plan.rollback_controller.iter());
	files.extend(plan.two_coordinate.iter());
	files.extend(plan.authority_files.iter());
	for call in &plan.calls {
		files.push(&call.spec);
		if let Some(context) = &call.context {
			files.push(context);
		}
	}
	for file in files {
		journal::normalized(&file.path)?;
		if !file.path.starts_with(&profile.asset_root)
			|| tokio::fs::canonicalize(&file.path).await? != file.path
		{
			bail!("local input escaped the fixed private asset root");
		}
	}
	let (pair, chain) = if legacy {
		let (pair, verify, verify_expected, rollback, rollback_expected) =
			prepare(&plan, &profile).await?;
		if verify.feature_pipeline_sha256() != profile.feature_pipeline_sha256
			|| verify.numerical_profile_sha256() != profile.numerical_profile_sha256
		{
			bail!("fixed model pipeline or numerical profile differs");
		}
		(
			pair,
			PreparedChain::Axis1(Box::new(LegacyPrepared {
				verify,
				verify_expected,
				rollback,
				rollback_expected,
			})),
		)
	} else {
		let pair = Pair::new_two_coordinate(
			snapshot(&plan.parent).await?,
			snapshot(&plan.candidate).await?,
		)?;
		let chain = if negative {
			PreparedChain::NegativeFull64(Box::new(
				two_coordinate_negative::prepare(&plan, &profile, &pair).await?,
			))
		} else {
			PreparedChain::TwoCoordinate(Box::new(
				two_coordinate::prepare(&plan, &profile, &pair).await?,
			))
		};
		(pair, chain)
	};
	let root = config.state_dir.join("wsp-f64-models-v1").join(id);
	Ok(Loaded {
		profile,
		profile_path,
		profile_raw,
		profile_sha,
		root,
		plan,
		plan_raw,
		pair,
		chain,
	})
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct File {
	pub path: PathBuf,
	pub pin: Pin,
}
impl File {
	pub(super) async fn read(&self, cap: usize) -> Result<Vec<u8>> {
		let raw = journal::read(&self.path, cap).await?;
		self.pin.check(&raw, cap)?;
		Ok(raw)
	}
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Model {
	pub(super) artifact: File,
	pub(super) canonical: File,
	pub(super) pins: Triplet,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Call {
	pub(super) request: ProcessStartParams,
	pub(super) spec: File,
	pub(super) context: Option<File>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
	pub(super) schema: String,
	pub(super) namespace: String,
	pub(super) directory: PathBuf,
	pub(super) worker: File,
	pub(super) worker_sha256: String,
	pub(super) operator_owner_closure_sha256: String,
	pub(super) retained_quality_scope: String,
	pub(super) parent: Model,
	pub(super) candidate: Model,
	pub(super) support: Vec<usize>,
	pub(super) authority_files: Vec<File>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub(super) rollback_controller: Option<File>,
	pub(super) calls: Vec<Call>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub(super) two_coordinate: Option<File>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Spec {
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
	if protocol_sha256 != super::super::rollback::PROTOCOL {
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
fn validate_request(
	call: &Call,
	spec: &Spec,
	index: usize,
	namespace: &str,
	profile: &Profile,
) -> Result<()> {
	let r = &call.request;
	let (host, executable, python_sha) = (
		profile.native_host.as_str(),
		profile.native_executable.as_str(),
		profile.python_image_sha256.as_str(),
	);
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
pub(super) async fn snapshot(m: &Model) -> Result<Snapshot> {
	Snapshot::from_bytes(
		m.artifact.read(artifact::CONTAINER_CAP).await?,
		m.canonical.read(artifact::JSON_CAP).await?,
		&m.pins,
	)
}
async fn prepare(
	plan: &Plan,
	profile: &Profile,
) -> Result<(
	Pair,
	PreparedVerify,
	ExpectedGateReturn,
	PreparedRollback,
	ExpectedGateReturn,
)> {
	artifact::digest(&plan.worker_sha256)?;
	artifact::digest(&plan.operator_owner_closure_sha256)?;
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
	if artifact::sha(&worker) != plan.worker_sha256
		|| plan.worker_sha256 != "0e6774c99b4cc2a2073172c5c0ed8d6423668fc802ad190953bb75d35b9b8d35"
	{
		bail!("whole worker source differs")
	}
	let mut specs = Vec::new();
	for (i, call) in plan.calls.iter().enumerate() {
		let raw = call.spec.read(32768).await?;
		let spec: Spec =
			serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&raw)?)?;
		validate_request(call, &spec, i, &plan.namespace, profile)?;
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
	let rollback_file = plan
		.rollback_controller
		.as_ref()
		.context("legacy original rollback controller required")?;
	let rollback_controller = rollback_file.read(800).await?;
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
		&rollback_file.pin.sha256,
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
			|| specs[i].image_pin.sha256 != super::super::rollback::GATE_SHA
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

	Ok((pair, verify, verify_expected, rollback, rollback_expected))
}
