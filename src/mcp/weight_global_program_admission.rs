// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One scientific admission per authenticated baseline, fixed law and world.
//! A caller cannot mint this capability from a token, graph, expected count or
//! proposed program. It requires the retained owner's authenticated model.

use anyhow::{ensure, Result};
use serde::Serialize;
use serde_json::Value;

use super::super::{implementation_sha256, sha, Params, PROFILE};
use crate::mcp::{
	weight_global_program_capture::AuthenticatedModel,
	weight_semantic::core::policy_reference::ReferenceLaw,
};

const DOMAIN: &[u8] = b"hepta.global-q32.owner-admission.v1\0";
const COVERAGE: &str = "complete-native-legal-graph;states<=1024;tick<=6;branches/action<=3;all-C>=0;unit-discount;nonnegative-per-edge-RNE-Q32-fee;baseline-only-encode";

#[derive(Serialize)]
struct Identity {
	schema: &'static str,
	profile: &'static str,
	implementation_sha256: String,
	complete_container_sha256: String,
	complete_checkpoint_sha256: String,
	fixed_reference_sha256: String,
	complete_public_sha256: String,
	full_coverage_contract: &'static str,
}

/// Fields and construction are private. The journal receives the whole payload
/// as well as its key so it cannot silently bind a request to different semantics.
pub(super) struct Admission {
	key: String,
	payload: Value,
}

impl Admission {
	pub(super) fn mint(model: &AuthenticatedModel, params: &Params) -> Result<Self> {
		ensure!(
			params.profile == PROFILE
				&& params.expected_implementation_sha256 == implementation_sha256(),
			"global admission compiled identity differs"
		);
		ensure!(
			sha(model.checkpoint_json().as_bytes()) == model.checkpoint_sha256(),
			"global admission authenticated checkpoint differs"
		);
		ReferenceLaw::admit(
			&params.environment_reference.packet_json,
			&params.environment_reference.expected_packet_sha256,
		)?;
		ensure!(
			sha(params.world.public_json.as_bytes()) == params.world.expected_public_sha256,
			"global admission complete public identity differs"
		);
		Self::from_identity(Identity {
			schema: "hepta.global-q32.owner-admission.v1",
			profile: PROFILE,
			implementation_sha256: implementation_sha256(),
			complete_container_sha256: model.container_sha256().to_owned(),
			complete_checkpoint_sha256: model.checkpoint_sha256().to_owned(),
			fixed_reference_sha256: sha(params.environment_reference.packet_json.as_bytes()),
			complete_public_sha256: sha(params.world.public_json.as_bytes()),
			full_coverage_contract: COVERAGE,
		})
	}

	pub(super) fn mint_construct(
		model: &AuthenticatedModel,
		params: &super::super::ConstructParams,
	) -> Result<Self> {
		ensure!(
			params.profile == super::super::CONSTRUCT_PROFILE
				&& params.expected_implementation_sha256 == implementation_sha256(),
			"global construction admission compiled identity differs"
		);
		ensure!(
			sha(model.checkpoint_json().as_bytes()) == model.checkpoint_sha256(),
			"global construction authenticated checkpoint differs"
		);
		ReferenceLaw::admit(
			&params.environment_reference.packet_json,
			&params.environment_reference.expected_packet_sha256,
		)?;
		ensure!(
			sha(params.world.public_json.as_bytes()) == params.world.expected_public_sha256,
			"global construction complete public identity differs"
		);
		Self::from_identity(Identity {
			schema: "hepta.global-q32.owner-admission.v1",
			profile: super::super::CONSTRUCT_PROFILE,
			implementation_sha256: implementation_sha256(),
			complete_container_sha256: model.container_sha256().to_owned(),
			complete_checkpoint_sha256: model.checkpoint_sha256().to_owned(),
			fixed_reference_sha256: sha(params.environment_reference.packet_json.as_bytes()),
			complete_public_sha256: sha(params.world.public_json.as_bytes()),
			full_coverage_contract: COVERAGE,
		})
	}

	fn from_identity(identity: Identity) -> Result<Self> {
		let payload = serde_json::to_value(identity)?;
		let encoded = serde_json::to_vec(&payload)?;
		let mut bound = Vec::with_capacity(DOMAIN.len() + encoded.len());
		bound.extend_from_slice(DOMAIN);
		bound.extend_from_slice(&encoded);
		Ok(Self {
			key: sha(&bound),
			payload,
		})
	}

	pub(super) fn key(&self) -> &str {
		&self.key
	}
	pub(super) fn payload(&self) -> &Value {
		&self.payload
	}
}

// Journal-only tests have no model authority and cannot enter the native owner.
#[cfg(test)]
pub(super) fn anonymous_journal_fixture() -> Admission {
	Admission::from_identity(Identity {
		schema: "hepta.global-q32.owner-admission.v1",
		profile: PROFILE,
		implementation_sha256: "1".repeat(64),
		complete_container_sha256: "2".repeat(64),
		complete_checkpoint_sha256: "3".repeat(64),
		fixed_reference_sha256: "4".repeat(64),
		complete_public_sha256: "5".repeat(64),
		full_coverage_contract: COVERAGE,
	})
	.unwrap()
}

#[cfg(test)]
mod tests {
	use super::*;
	fn identity() -> Identity {
		Identity {
			schema: "hepta.global-q32.owner-admission.v1",
			profile: PROFILE,
			implementation_sha256: "1".repeat(64),
			complete_container_sha256: "2".repeat(64),
			complete_checkpoint_sha256: "3".repeat(64),
			fixed_reference_sha256: "4".repeat(64),
			complete_public_sha256: "5".repeat(64),
			full_coverage_contract: COVERAGE,
		}
	}

	#[test]
	fn stable_identity_has_no_proposal_or_caller_scope_fields() {
		let admission = Admission::from_identity(identity()).unwrap();
		let actual = admission.payload().as_object().unwrap();
		assert_eq!(actual.len(), 8);
		for forbidden in [
			"path",
			"expected_state_count",
			"program",
			"dry_sessions",
			"token",
			"budget",
			"roots",
			"state_dir",
			"expected_source_binding_sha256",
		] {
			assert!(!actual.contains_key(forbidden));
		}
		assert_eq!(
			admission.key(),
			Admission::from_identity(identity()).unwrap().key()
		);
	}

	#[test]
	fn constructor_and_supplied_program_have_distinct_admission_profiles() {
		let imported = Admission::from_identity(identity()).unwrap();
		let mut construction = identity();
		construction.profile = super::super::super::CONSTRUCT_PROFILE;
		let constructed = Admission::from_identity(construction).unwrap();
		assert_ne!(imported.key(), constructed.key());
		assert_eq!(
			constructed.payload()["profile"],
			super::super::super::CONSTRUCT_PROFILE
		);
		assert_eq!(
			imported.payload()["complete_checkpoint_sha256"],
			constructed.payload()["complete_checkpoint_sha256"]
		);
		assert_eq!(
			imported.payload()["full_coverage_contract"],
			constructed.payload()["full_coverage_contract"]
		);
	}

	#[test]
	fn actual_baseline_or_world_changes_have_explicit_distinct_identity() {
		let original = Admission::from_identity(identity()).unwrap();
		let mut different = identity();
		different.complete_checkpoint_sha256 = "6".repeat(64);
		assert_ne!(
			original.key(),
			Admission::from_identity(different).unwrap().key()
		);
		let mut different = identity();
		different.complete_public_sha256 = "6".repeat(64);
		assert_ne!(
			original.key(),
			Admission::from_identity(different).unwrap().key()
		);
	}
}

#[cfg(test)]
#[path = "weight_global_program_persistence_fixture_tests.rs"]
mod persistence_fixture_tests;
