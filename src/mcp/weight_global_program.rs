// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Isolated cost-dependent program publication, exact proof and full inverse.
//! This is an auxiliary rational network, not an edit to the source encoder.

use anyhow::{ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::{runtime, weight_config, weight_global_program_capture::SourceInput, weight_semantic};

#[path = "weight_global_program_documents.rs"]
mod documents;
#[path = "weight_global_program_identity.rs"]
mod identity;
#[cfg(target_os = "linux")]
#[path = "weight_global_program_owner.rs"]
mod owner;

pub const PROFILE: &str = weight_semantic::core::policy::GLOBAL_Q32_PROFILE;
pub const CONSTRUCT_PROFILE: &str =
	"hepta.joint-renewal.fixed-reference.global-gain-q32.construct.v1";
const MAX_REQUEST: usize = 3 * 1024 * 1024;
const MAX_DOCUMENT: usize = 8 * 1024 * 1024;
const MAX_DOCUMENT_TOTAL: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemberInput {
	/// Existing regular workspace member, opened with confined NOFOLLOW reads.
	pub path: String,
	pub expected_sha256: String,
	pub expected_bytes: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProgramInput {
	pub certificate: MemberInput,
	pub network: MemberInput,
	pub table: MemberInput,
	/// Recomputed from the real model, fixed law, world and this compiled implementation.
	pub expected_source_binding_sha256: String,
	/// Historical environment graph identity; it is a consistency check, not authority.
	pub historical_graph_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DrySession {
	pub state_index: usize,
	pub cost_q32: u64,
	/// Environment occurrences only. Action, fee and next-state fields are forbidden.
	pub occurrences: Vec<usize>,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	pub profile: String,
	pub expected_implementation_sha256: String,
	pub source: SourceInput,
	pub environment_reference: super::weight_policy::ReferenceInput,
	pub world: super::weight_policy::PublicSchedule,
	/// One fully enumerated native graph, 1..1024 states and tick at most six.
	pub expected_state_count: usize,
	pub program: ProgramInput,
	/// At most sixteen sandbox episodes; no external trading action is performed.
	pub dry_sessions: Vec<DrySession>,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConstructionInput {
	/// Consistency provenance only; the real graph is reconstructed internally.
	pub historical_graph_sha256: String,
	/// Historical proof identity is metadata, never admission authority.
	pub historical_proof_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConstructParams {
	pub profile: String,
	pub expected_implementation_sha256: String,
	pub source: SourceInput,
	pub environment_reference: super::weight_policy::ReferenceInput,
	pub world: super::weight_policy::PublicSchedule,
	pub expected_state_count: usize,
	pub construction: ConstructionInput,
	pub dry_sessions: Vec<DrySession>,
}

pub(super) fn digest_hex(raw: &[u8]) -> String {
	const DIGITS: &[u8; 16] = b"0123456789abcdef";
	let mut out = String::with_capacity(raw.len() * 2);
	for &byte in raw {
		out.push(char::from(DIGITS[usize::from(byte >> 4)]));
		out.push(char::from(DIGITS[usize::from(byte & 15)]));
	}
	out
}
pub(super) fn sha(raw: &[u8]) -> String {
	digest_hex(&Sha256::digest(raw))
}
pub(super) fn implementation_sha256() -> String {
	identity::implementation_sha256()
}

fn validate(params: &Params) -> Result<()> {
	ensure!(
		serde_json::to_vec(params)?.len() <= MAX_REQUEST,
		"global typed request exceeds 3 MiB"
	);
	ensure!(
		params.profile == PROFILE
			&& params.expected_implementation_sha256 == implementation_sha256(),
		"global profile or compiled implementation identity differs"
	);
	ensure!(
		(1..=1024).contains(&params.expected_state_count),
		"global state-count domain"
	);
	ensure!(
		params.world.public_json.len() <= 16 * 1024
			&& sha(params.world.public_json.as_bytes()) == params.world.expected_public_sha256,
		"global complete public schedule identity differs"
	);
	// The compiled packet is admitted before any journal or program publication.
	weight_semantic::core::policy_reference::ReferenceLaw::admit(
		&params.environment_reference.packet_json,
		&params.environment_reference.expected_packet_sha256,
	)?;
	let members = [
		&params.program.certificate,
		&params.program.network,
		&params.program.table,
	];
	let mut total = 0usize;
	for member in members {
		ensure!(
			(1..=MAX_DOCUMENT).contains(&member.expected_bytes)
				&& weight_config::valid_sha256(&member.expected_sha256)
				&& member.path.len() <= 4096
				&& Path::new(&member.path).is_absolute()
				&& !Path::new(&member.path)
					.components()
					.any(|c| matches!(c, std::path::Component::ParentDir)),
			"global member path, bytes or digest outside bounded contract"
		);
		total = total
			.checked_add(member.expected_bytes)
			.context("global member total overflow")?;
	}
	ensure!(
		total <= MAX_DOCUMENT_TOTAL,
		"global three-member total exceeds 16 MiB"
	);
	for pin in [
		&params.program.expected_source_binding_sha256,
		&params.program.historical_graph_sha256,
	] {
		ensure!(
			weight_config::valid_sha256(pin),
			"global full lowercase SHA256 required"
		);
	}
	validate_sessions(&params.dry_sessions, params.expected_state_count)
}

fn validate_construct(params: &ConstructParams) -> Result<()> {
	ensure!(
		serde_json::to_vec(params)?.len() <= MAX_REQUEST,
		"global construction typed request exceeds 3 MiB"
	);
	ensure!(
		params.profile == CONSTRUCT_PROFILE
			&& params.expected_implementation_sha256 == implementation_sha256(),
		"global construction profile or compiled identity differs"
	);
	ensure!(
		(1..=1024).contains(&params.expected_state_count),
		"global construction state-count domain"
	);
	ensure!(
		params.world.public_json.len() <= 16 * 1024
			&& sha(params.world.public_json.as_bytes()) == params.world.expected_public_sha256,
		"global construction complete public identity differs"
	);
	weight_semantic::core::policy_reference::ReferenceLaw::admit(
		&params.environment_reference.packet_json,
		&params.environment_reference.expected_packet_sha256,
	)?;
	for pin in [
		&params.construction.historical_graph_sha256,
		&params.construction.historical_proof_sha256,
	] {
		ensure!(
			weight_config::valid_sha256(pin),
			"construction provenance SHA domain"
		);
	}
	validate_sessions(&params.dry_sessions, params.expected_state_count)
}

fn validate_sessions(sessions: &[DrySession], states: usize) -> Result<()> {
	ensure!(
		sessions.len() <= 16,
		"global sandbox-session count exceeds sixteen"
	);
	for session in sessions {
		// Occurrence is the index in the complete native state's edge row, not the
		// index inside one action. Session::observe additionally binds pending action.
		ensure!(
			session.state_index < states
				&& session.occurrences.len() <= 6
				&& session.occurrences.iter().all(|&index| index < 9),
			"global sandbox-session domain"
		);
	}
	Ok(())
}

pub async fn evaluate(params: Params) -> Result<String> {
	validate(&params)?;
	ensure!(
		cfg!(target_os = "linux"),
		"global program owner requires qualified Linux primitives"
	);
	let config = runtime::runtime_config()?;
	let worker = Arc::new(weight_semantic::acquire_shared_worker()?);
	let admission = Arc::new(runtime::effect_owner_fence::admit_new_effect().await?);
	let roots = config.controller_workspace_roots.clone();
	let state = config.state_dir.clone();
	// Dropping the RPC waiter does not drop this owner or its compensation.
	tokio::spawn(async move {
		let retained = (worker, admission);
		let output = run_with_roots(params, &roots, &state, retained).await?;
		weight_semantic::encode_result(&output)
	})
	.await
	.context("retained global program owner failed")?
}

async fn run_with_roots<G: Send + Sync + 'static>(
	params: Params,
	roots: &[PathBuf],
	state: &Path,
	retained: (Arc<tokio::sync::OwnedSemaphorePermit>, Arc<G>),
) -> Result<serde_json::Value> {
	#[cfg(target_os = "linux")]
	{
		owner::execute(params, roots, state, retained).await
	}
	#[cfg(not(target_os = "linux"))]
	{
		let _ = (params, roots, state, retained);
		anyhow::bail!("global program owner requires Linux")
	}
}

pub async fn construct(params: ConstructParams) -> Result<String> {
	validate_construct(&params)?;
	ensure!(
		cfg!(target_os = "linux"),
		"global construction owner requires Linux"
	);
	let config = runtime::runtime_config()?;
	let worker = Arc::new(weight_semantic::acquire_shared_worker()?);
	let admission = Arc::new(runtime::effect_owner_fence::admit_new_effect().await?);
	let roots = config.controller_workspace_roots.clone();
	let state = config.state_dir.clone();
	// The same retained ownership protects construction and any later inverse.
	tokio::spawn(async move {
		let retained = (worker, admission);
		let output = run_construct_with_roots(params, &roots, &state, retained).await?;
		weight_semantic::encode_result(&output)
	})
	.await
	.context("retained global construction owner failed")?
}

async fn run_construct_with_roots<G: Send + Sync + 'static>(
	params: ConstructParams,
	roots: &[PathBuf],
	state: &Path,
	retained: (Arc<tokio::sync::OwnedSemaphorePermit>, Arc<G>),
) -> Result<serde_json::Value> {
	#[cfg(target_os = "linux")]
	{
		owner::execute_construct(params, roots, state, retained).await
	}
	#[cfg(not(target_os = "linux"))]
	{
		let _ = (params, roots, state, retained);
		anyhow::bail!("global construction owner requires Linux")
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn construction_request_rejects_caller_candidates_and_authority_fields() {
		let request = serde_json::json!({
			"profile":CONSTRUCT_PROFILE,"expected_implementation_sha256":"1".repeat(64),
			"source":{"path":"/anonymous/model.safetensors","expected_sha256":"2".repeat(64),
				"checkpoint_json":"{}","expected_checkpoint_sha256":"3".repeat(64)},
			"environment_reference":{"packet_json":"{}","expected_packet_sha256":"4".repeat(64)},
			"world":{"public_json":"{}","expected_public_sha256":"5".repeat(64)},
			"expected_state_count":1,
			"construction":{"historical_graph_sha256":"6".repeat(64),"historical_proof_sha256":"7".repeat(64)},
			"dry_sessions":[]
		});
		let typed: ConstructParams = serde_json::from_value(request.clone()).unwrap();
		assert_eq!(typed.profile, CONSTRUCT_PROFILE);
		for field in [
			"program",
			"graph",
			"hidden",
			"candidate",
			"certificate",
			"network",
			"table",
			"basis",
			"budget",
			"authority",
			"admission_token",
		] {
			let mut extra = request.clone();
			extra[field] = serde_json::json!({});
			assert!(
				serde_json::from_value::<ConstructParams>(extra).is_err(),
				"unexpected field {field}"
			);
			let mut nested = request.clone();
			nested["construction"][field] = serde_json::json!({});
			assert!(
				serde_json::from_value::<ConstructParams>(nested).is_err(),
				"unexpected construction field {field}"
			);
		}
	}

	#[test]
	fn global_occurrence_domain_retains_later_action_groups() {
		let mut session = DrySession {
			state_index: 0,
			cost_q32: 0,
			occurrences: vec![7, 8],
		};
		assert!(validate_sessions(&[session.clone()], 1).is_ok());
		session.occurrences = vec![9];
		assert!(validate_sessions(&[session], 1).is_err());
	}
	#[test]
	fn state_count_range_gate_has_exact_1024_boundary() {
		// A deliberately wrong public digest identifies the next preflight guard.
		// These twelve validations never open a model, enumerate a graph or encode.
		for count in [0usize, 1, 512, 513, 1024, 1025] {
			let common = serde_json::json!({
				"profile": CONSTRUCT_PROFILE,
				"expected_implementation_sha256": implementation_sha256(),
				"source": {"path": "/anonymous/model.safetensors", "expected_sha256": "2".repeat(64),
					"checkpoint_json": "{}", "expected_checkpoint_sha256": "3".repeat(64)},
				"environment_reference": {"packet_json": "{}", "expected_packet_sha256": "4".repeat(64)},
				"world": {"public_json": "{}", "expected_public_sha256": "0".repeat(64)},
				"expected_state_count": count,
				"dry_sessions": []
			});
			let mut construction = common.clone();
			construction["construction"] = serde_json::json!({
				"historical_graph_sha256": "6".repeat(64),
				"historical_proof_sha256": "7".repeat(64)
			});
			let typed: ConstructParams = serde_json::from_value(construction).unwrap();
			let error = validate_construct(&typed).unwrap_err().to_string();
			assert_eq!(
				error,
				if (1..=1024).contains(&count) {
					"global construction complete public identity differs"
				} else {
					"global construction state-count domain"
				},
				"construction count {count}"
			);
			let mut imported = common;
			imported["profile"] = serde_json::json!(PROFILE);
			let member = serde_json::json!({
				"path": "/anonymous/member.json", "expected_bytes": 1,
				"expected_sha256": "8".repeat(64)
			});
			imported["program"] = serde_json::json!({
				"certificate": member.clone(), "network": member.clone(), "table": member,
				"expected_source_binding_sha256": "9".repeat(64),
				"historical_graph_sha256": "6".repeat(64)
			});
			let typed: Params = serde_json::from_value(imported).unwrap();
			let error = validate(&typed).unwrap_err().to_string();
			assert_eq!(
				error,
				if (1..=1024).contains(&count) {
					"global complete public schedule identity differs"
				} else {
					"global state-count domain"
				},
				"supplied count {count}"
			);
		}
	}
}
