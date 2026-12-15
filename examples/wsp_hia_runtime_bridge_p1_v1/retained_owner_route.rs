// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! P1 request preparation for an installed retained HIA owner.
//!
//! No I/O, process start, native call, model, authority discovery or MCP registration.
//! The Runtime owner must durably reserve the returned intent before dispatch.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const ENGINE: &str = "local_hia_retained_v2";
pub const PROFILE: &str = "fit53-retained-f64-local-v1";
pub const SCHEMA: &str = "hepta.weight.local-hia-retained-request.v1";
pub const MAX_WIRE: usize = 65_536;

fn sha(raw: &[u8]) -> String {
	Sha256::digest(raw).iter().map(|b| format!("{b:02x}")).collect()
}
struct BoundedJson {
	bytes: Vec<u8>,
	cap: usize,
}
impl std::io::Write for BoundedJson {
	fn write(&mut self, raw: &[u8]) -> std::io::Result<usize> {
		let next = self.bytes.len().checked_add(raw.len()).ok_or_else(|| {
			std::io::Error::new(std::io::ErrorKind::InvalidData, "JSON byte count overflow")
		})?;
		if next > self.cap {
			return Err(std::io::Error::new(
				std::io::ErrorKind::InvalidData, "local owner JSON byte cap",
			));
		}
		self.bytes.extend_from_slice(raw);
		Ok(raw.len())
	}
	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}
fn bounded_json<T: Serialize>(value: &T, cap: usize) -> Result<Vec<u8>> {
	let mut out = BoundedJson { bytes: Vec::new(), cap };
	serde_json::to_writer(&mut out, value).context("bounded owner JSON")?;
	Ok(out.bytes)
}

fn need(ok: bool, message: &str) -> Result<()> {
	if !ok {
		bail!("{message}");
	}
	Ok(())
}
fn digest(s: &str) -> Result<()> {
	need(
		s.len() == 64
			&& s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
			&& s.bytes().any(|b| b != b'0'),
		"nonzero lowercase SHA-256 required",
	)
}
fn session(s: &str) -> Result<()> {
	need(
		s.len() == 27 && s.starts_with("ws_")
			&& s.as_bytes()[3..].iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)),
		"local session spelling differs",
	)
}
fn name(s: &str) -> Result<()> {
	need(
		!s.is_empty() && s.len() <= 128
			&& s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
		"owner/configured-host/job spelling differs",
	)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Pin {
	pub path: String,
	pub bytes: u64,
	pub sha256: String,
}
impl Pin {
	fn validate(&self, cap: u64) -> Result<()> {
		need(
			self.path.starts_with('/')
				&& !self.path.contains(['\0', '\r', '\n'])
				&& self.path.split('/').skip(1).all(|s| !s.is_empty() && s != "." && s != ".."),
			"installed path must be absolute and normalized",
		)?;
		need(self.bytes > 0 && self.bytes <= cap, "installed byte bound")?;
		digest(&self.sha256)
	}
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Op {
	Patch,
	Query,
}

/// Original four fields: no id alias or injected params.timeout_ms.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
	pub session_id: String,
	pub request_id: String,
	pub op: Op,
	pub params: Value,
}

/// Field declaration order is Python canonical order, independent of Map features.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
	pub code_sha256: String,
	pub data_manifest_sha256: String,
	pub dependency_manifest_sha256: String,
	pub objective_sha256: String,
	pub tensor_map_sha256: String,
}
impl Identity {
	fn validate(&self) -> Result<()> {
		for x in [
			&self.code_sha256,
			&self.data_manifest_sha256,
			&self.dependency_manifest_sha256,
			&self.objective_sha256,
			&self.tensor_map_sha256,
		] {
			digest(x)?;
		}
		Ok(())
	}
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Training {
	policy: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Patch {
	expected_goal_sha256: String,
	feature_pipeline_manifest_sha256: String,
	identity: Identity,
	input_binding_sha256: String,
	parent_artifact_sha256: String,
	profile_id: String,
	recipe_id: String,
	registry_sha256: String,
	schema: String,
	training: Training,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Query {
	expected_request_sha256: String,
	profile_id: String,
	registry_sha256: String,
	schema: String,
	target_request_id: String,
}
#[derive(Serialize)]
struct Wire<'a, T: Serialize> {
	op: Op,
	params: &'a T,
	request_id: &'a str,
	session_id: &'a str,
}
#[derive(Debug)]
struct Parsed {
	canonical: Vec<u8>,
	registry: String,
}
fn parse(call: &Call) -> Result<Parsed> {
	// Bound serialization before cloning a caller-controlled params tree.
	bounded_json(call, MAX_WIRE)?;
	session(&call.session_id)?;
	digest(&call.request_id)?;
	let (canonical, registry) = match call.op {
		Op::Patch => {
			let p: Patch = serde_json::from_value(call.params.clone()).context("patch fields")?;
			need(p.schema == SCHEMA && p.profile_id == PROFILE, "local schema/profile differs")?;
			need(
				matches!(
					p.recipe_id.as_str(),
					"q26_wsp32_current_profile" | "b35_fourarm_v4_allstate_non_drop"
				),
				"unregistered recipe",
			)?;
			need(p.training.policy == "inference_only", "training not admitted")?;
			p.identity.validate()?;
			for s in [
				&p.expected_goal_sha256,
				&p.feature_pipeline_manifest_sha256,
				&p.input_binding_sha256,
				&p.parent_artifact_sha256,
				&p.registry_sha256,
			] {
				digest(s)?;
			}
			need(p.identity.objective_sha256 == p.expected_goal_sha256, "objective/goal mismatch")?;
			let raw = serde_json::to_vec(&Wire {
				op: call.op, params: &p, request_id: &call.request_id, session_id: &call.session_id,
			}).context("canonical patch")?;
			(raw, p.registry_sha256)
		}
		Op::Query => {
			let p: Query = serde_json::from_value(call.params.clone()).context("query fields")?;
			need(
				p.schema == SCHEMA && p.profile_id == PROFILE,
				"local query schema/profile differs",
			)?;
			digest(&p.expected_request_sha256)?;
			digest(&p.target_request_id)?;
			digest(&p.registry_sha256)?;
			let raw = serde_json::to_vec(&Wire {
				op: call.op, params: &p, request_id: &call.request_id, session_id: &call.session_id,
			}).context("canonical query")?;
			(raw, p.registry_sha256)
		}
	};
	need(!canonical.is_empty() && canonical.len() <= MAX_WIRE, "wire size")?;
	Ok(Parsed { canonical, registry })
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Cap {
	pub controller: u64,
	pub patch: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Admission {
	adapter_protocol_sha256: String,
	effect: String,
	native_hard_cap: Cap,
	production_eligible: bool,
	profile_sha256: String,
	request_sha256: String,
	retry: u64,
	schema: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RegisteredWire {
	pub request_file: Pin,
	pub request_utf8: String,
	pub admission_file: Option<Pin>,
	pub admission_utf8: Option<String>,
}

/// Installed owner configuration, never a field of Call. An empty registry admits
/// no effects. The installation receipt refers to a separately qualified entry.
/// This pure module cannot manufacture source/resource/path admission evidence.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OwnerProfile {
	pub configured_name: String,
	pub engine: String,
	pub enabled_for_new_calls: bool,
	pub owner_generation: String,
	pub session_id: String,
	pub configured_host: String,
	pub install_receipt_sha256: String,
	pub source_protocol_sha256: String,
	pub profile_file: Pin,
	pub registry_sha256: String,
	pub process_timeout_seconds: u64,
	pub request_limit: u64,
	pub registered: BTreeMap<String, RegisteredWire>,
}
impl OwnerProfile {
	pub fn identity(&self) -> Result<String> {
		Ok(sha(&bounded_json(self, MAX_WIRE)?))
	}
	pub fn validate(&self) -> Result<()> {
		name(&self.configured_name)?;
		name(&self.configured_host)?;
		need(self.engine == ENGINE, "wrong owner engine; no legacy worker fallback")?;
		session(&self.session_id)?;
		digest(&self.owner_generation)?;
		digest(&self.install_receipt_sha256)?;
		digest(&self.source_protocol_sha256)?;
		digest(&self.registry_sha256)?;
		self.profile_file.validate(262_144)?;
		need(
			(1..=100).contains(&self.process_timeout_seconds),
			"process timeout outside the local owner bound",
		)?;
		need(
			(1..=16).contains(&self.request_limit)
				&& self.registered.len() as u64 <= self.request_limit,
			"owner registration budget",
		)?;
		let record = bounded_json(self, MAX_WIRE)?;
		need(record.len() <= MAX_WIRE, "owner catalog exceeds 64 KiB")?;
		for (id, wire) in &self.registered {
			validate_registered(self, id, wire)?;
		}
		Ok(())
	}
}

fn validate_registered(profile: &OwnerProfile, id: &str, wire: &RegisteredWire) -> Result<Call> {
	digest(id)?;
	wire.request_file.validate(MAX_WIRE as u64)?;
	let raw = wire.request_utf8.as_bytes();
	need(
		raw.len() as u64 == wire.request_file.bytes && sha(raw) == wire.request_file.sha256,
		"installed exact request bytes differ",
	)?;
	let call: Call = serde_json::from_slice(raw).context("installed request JSON")?;
	let parsed = parse(&call)?;
	// This registration is canonical-only. Never trim a newline, silently drop a
	// duplicate field or rewrite a registered wire. User MCP input is semantic;
	// the installed original file supplies the independently preserved wire bytes.
	need(parsed.canonical == raw, "installed wire is not exact canonical v1")?;
	need(
		call.request_id == id
			&& call.session_id == profile.session_id
			&& parsed.registry == profile.registry_sha256,
		"installed request/session/registry mismatch",
	)?;
	match call.op {
		Op::Patch => {
			let f = wire.admission_file.as_ref().context("patch admission absent")?;
			let text = wire.admission_utf8.as_ref().context("patch admission bytes absent")?;
			f.validate(MAX_WIRE as u64)?;
			need(
				text.len() as u64 == f.bytes && sha(text.as_bytes()) == f.sha256,
				"installed admission bytes differ",
			)?;
			let a: Admission = serde_json::from_str(text).context("installed admission JSON")?;
			need(
				serde_json::to_vec(&a).context("admission canonical serialization")?
					== text.as_bytes(),
				"admission canonical identity differs",
			)?;
			need(
				a.schema == "wsp-local-hia-effect-admission-v1"
					&& a.effect == "one_isolated_retained_transaction"
					&& a.adapter_protocol_sha256 == profile.source_protocol_sha256
					&& a.profile_sha256 == profile.profile_file.sha256
					&& a.request_sha256 == wire.request_file.sha256
					&& a.native_hard_cap == (Cap { controller: 11, patch: 2 })
					&& a.retry == 0 && !a.production_eligible,
				"admission does not bind this exact local request",
			)?;
		}
		Op::Query => {
			need(
				wire.admission_file.is_none() && wire.admission_utf8.is_none(),
				"query must not carry effect admission",
			)?;
		}
	}
	Ok(call)
}

/// Data contract for the existing Runtime jobs owner, not a command or transport.
/// Its engine resolver must independently qualify source pins, original paths
/// and RLIMIT/affinity enforcement before mapping this into ProcessStartParams.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct PreparedCall {
	pub schema: String,
	pub engine: String,
	pub configured_host: String,
	pub install_receipt_sha256: String,
	pub owner_profile_sha256: String,
	pub owner_generation: String,
	pub session_id: String,
	pub request_id: String,
	pub operation: Op,
	pub canonical_request_sha256: String,
	pub wire_request_sha256: String,
	pub wire_request_file: Pin,
	pub wire_request_utf8: String,
	pub profile_file: Pin,
	pub source_protocol_sha256: String,
	pub effect_admission_file: Option<Pin>,
	pub process_timeout_seconds: u64,
	pub original_process_key: String,
	pub expected_native_cap: Cap,
	pub production_eligible: bool,
	pub scientific_pass: bool,
}
impl PreparedCall {
	pub fn identity(&self) -> Result<String> {
		Ok(sha(&bounded_json(self, 128 * 1024)?))
	}
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BoundJob {
	pub prepared_call_sha256: String,
	pub owner_profile_sha256: String,
	pub configured_host: String,
	pub original_process_key: String,
	pub session_id: String,
	pub request_id: String,
	pub job_id: String,
}

/// These observations come from the existing private owner journal, not client JSON.
#[derive(Clone, Debug)]
pub enum PriorCall {
	Absent,
	ReservedWithoutObservedJob { prepared_call_sha256: String },
	OriginalJob(BoundJob),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
	/// Not permission to dispatch before durable owner publication.
	ReserveBeforeExistingOwnerDispatch(PreparedCall),
	/// Unknown does not become absent. Observe the same original key only.
	ObserveOriginalKey { key: String, prepared_call_sha256: String },
	ReadOriginal(BoundJob),
}

pub fn prepare(profile: &OwnerProfile, input: &Call) -> Result<PreparedCall> {
	profile.validate()?;
	need(input.session_id == profile.session_id, "route session mismatch")?;
	let parsed = parse(input)?;
	let wire = profile.registered.get(&input.request_id).context("request not installed")?;
	let original = validate_registered(profile, &input.request_id, wire)?;
	need(
		original.op == input.op && parsed.canonical == wire.request_utf8.as_bytes(),
		"request identity reused with different fields",
	)?;
	let owner_profile_sha256 = profile.identity()?;
	let original_process_key = format!(
		"weight-local-v1-{}-{}", &owner_profile_sha256[..24], input.request_id,
	);
	Ok(PreparedCall {
		schema: "hepta.weight.local-owner-prepared.v1".into(),
		engine: ENGINE.into(),
		configured_host: profile.configured_host.clone(),
		install_receipt_sha256: profile.install_receipt_sha256.clone(),
		owner_profile_sha256,
		owner_generation: profile.owner_generation.clone(),
		session_id: input.session_id.clone(),
		request_id: input.request_id.clone(),
		operation: input.op,
		canonical_request_sha256: sha(&parsed.canonical),
		wire_request_sha256: wire.request_file.sha256.clone(),
		wire_request_file: wire.request_file.clone(),
		wire_request_utf8: wire.request_utf8.clone(),
		profile_file: profile.profile_file.clone(),
		source_protocol_sha256: profile.source_protocol_sha256.clone(),
		effect_admission_file: wire.admission_file.clone(),
		process_timeout_seconds: profile.process_timeout_seconds,
		original_process_key,
		expected_native_cap: match input.op {
			Op::Patch => Cap { controller: 11, patch: 2 },
			Op::Query => Cap { controller: 0, patch: 0 },
		},
		production_eligible: false,
		scientific_pass: false,
	})
}

/// Historical observation is resolved before demanding today's enabled profile.
/// It stays on the original host/profile/wire and cannot create a replacement job.
/// Only genuinely absent admission can become a new durable reservation.
pub fn decide(
	stored: &OwnerProfile,
	current: Option<&OwnerProfile>,
	input: &Call,
	prior: PriorCall,
) -> Result<Decision> {
	let call = prepare(stored, input)?;
	let call_sha = call.identity()?;
	match prior {
		PriorCall::OriginalJob(job) => {
			need(
				job.prepared_call_sha256 == call_sha
					&& job.owner_profile_sha256 == call.owner_profile_sha256
					&& job.configured_host == call.configured_host
					&& job.original_process_key == call.original_process_key
					&& job.session_id == call.session_id && job.request_id == call.request_id,
				"original job binding mismatch",
			)?;
			name(&job.job_id)?;
			need(job.job_id != "open" && job.job_id != "close", "reserved job spelling")?;
			Ok(Decision::ReadOriginal(job))
		}
		PriorCall::ReservedWithoutObservedJob { prepared_call_sha256 } => {
			need(prepared_call_sha256 == call_sha, "reserved request content changed")?;
			Ok(Decision::ObserveOriginalKey {
				key: call.original_process_key,
				prepared_call_sha256: call_sha,
			})
		}
		PriorCall::Absent => {
			let now = current.context("owner profile is disabled")?;
			now.validate()?;
			need(
				now.enabled_for_new_calls && now == stored,
				"owner profile/generation changed; no new effect",
			)?;
			Ok(Decision::ReserveBeforeExistingOwnerDispatch(call))
		}
	}
}

/// Called only with a trusted reply from the existing jobs owner. Neither job ID
/// existence nor source hashes provide a scientific PASS or effect authorization.
pub fn bind_original_job(
	call: &PreparedCall,
	observed_host: &str,
	job_id: &str,
) -> Result<BoundJob> {
	need(observed_host == call.configured_host, "jobs owner returned a different host")?;
	name(job_id)?;
	need(job_id != "open" && job_id != "close", "reserved job spelling")?;
	Ok(BoundJob {
		prepared_call_sha256: call.identity()?,
		owner_profile_sha256: call.owner_profile_sha256.clone(),
		configured_host: call.configured_host.clone(),
		original_process_key: call.original_process_key.clone(),
		session_id: call.session_id.clone(),
		request_id: call.request_id.clone(),
		job_id: job_id.into(),
	})
}

#[cfg(test)]
#[path = "retained_owner_route_tests.rs"]
mod retained_owner_route_tests;
