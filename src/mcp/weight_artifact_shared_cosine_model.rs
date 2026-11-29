// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed original-byte proof, compact inverse and shared-head exact radius.
use super::*;
use crate::mcp::rea_model::session::weight::{
	shared_cosine as capsule, shared_cosine_compile::CompletedProposal,
};
#[path = "../../qualification/shared_cosine_checkpoint_core_20261129/src/lib.rs"]
mod core;

pub(super) const BYTES: usize = core::CHECKPOINT_BYTES;
const STORAGE: usize = core::STORAGE_OFFSET;
const HEAD: usize = core::STORAGE_BYTES;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
	pub schema: String,
	pub authority: Value,
	pub compiler: Value,
	pub transform_source_sha256: String,
	pub function: Value,
	pub parent_sha256: String,
	pub candidate_sha256: String,
	pub original_storage_hex: String,
	pub candidate_storage_hex: String,
	pub exact_radius: Value,
	pub byte_transform: Value,
}

pub(super) fn implementation() -> String {
	digest(include_bytes!(
		"../../qualification/shared_cosine_checkpoint_core_20261129/src/lib.rs"
	))
}

fn storage_bytes(value: &str) -> Result<Vec<u8>> {
	ensure!(
		value.len() == HEAD * 2
			&& value
				.bytes()
				.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
		"fixed compact checkpoint storage encoding"
	);
	value
		.as_bytes()
		.chunks_exact(16)
		.map(|part| weight_tensor::unhex(std::str::from_utf8(part)?))
		.collect::<Result<Vec<_>>>()
		.map(|parts| parts.concat())
}

fn logical_head(storage: &[u8]) -> Result<Vec<u8>> {
	ensure!(storage.len() == HEAD, "fixed checkpoint storage extent");
	let mut head = vec![0; HEAD];
	for row in 0..96 {
		for col in 0..256 {
			head[(row * 256 + col) * 4..(row * 256 + col + 1) * 4]
				.copy_from_slice(&storage[(col * 96 + row) * 4..(col * 96 + row + 1) * 4]);
		}
	}
	Ok(head)
}

fn exact_radius(parent: &[u8], candidate: &[u8]) -> Result<Value> {
	ensure!(
		parent.len() == HEAD && candidate.len() == HEAD,
		"fixed head extent"
	);
	let pairs = parent
		.chunks_exact(4)
		.zip(candidate.chunks_exact(4))
		.map(|(a, b)| {
			Ok((
				f32::from_le_bytes(a.try_into()?),
				f32::from_le_bytes(b.try_into()?),
			))
		})
		.collect::<Result<Vec<_>>>()?;
	let exact = crate::mcp::weight_norm::check_shared_cosine_ratio(pairs)?;
	ensure!(
		exact.within_budget,
		"checkpoint candidate exceeds exact F32 1/5 radius"
	);
	Ok(serde_json::to_value(exact)?)
}

impl Plan {
	pub fn sha(&self) -> Result<String> {
		Ok(digest(&serde_json::to_vec(self)?))
	}
	pub fn id(&self) -> Result<String> {
		Ok(digest(&serde_json::to_vec(&json!({
			"schema":"hepta.shared-checkpoint.original-id.v1","plan_sha256":self.sha()?
		}))?))
	}
	pub fn validate(&self, authority: &Authority) -> Result<()> {
		// Real caller identity is checked before any old path, claim or result is returned.
		ensure!(
			self.authority == *authority.binding(),
			"checkpoint trial unavailable or not authorized"
		);
		let parent = logical_head(&storage_bytes(&self.original_storage_hex)?)?;
		let candidate = logical_head(&storage_bytes(&self.candidate_storage_hex)?)?;
		let valid = crate::mcp::weight_config::valid_sha256;
		ensure!(
			self.schema == "hepta.shared-checkpoint.plan.v1"
				&& self.transform_source_sha256 == implementation()
				&& self.function == capsule::function()
				&& valid(&self.parent_sha256)
				&& valid(&self.candidate_sha256)
				&& self.compiler["schema"] == "hepta.native-compiler.checkpoint-handoff.v1"
				&& self.compiler["source"]["checkpoint_sha256"] == self.parent_sha256
				&& self.compiler["source"]["parent_head_sha256"] == digest(&parent)
				&& self.compiler["candidate_sha256"] == digest(&candidate)
				&& self.compiler["function"] == self.function
				&& self.compiler["owner_sha256"] == self.authority["owner_sha256"]
				&& self.compiler["policy_sha256"] == self.authority["policy_sha256"]
				&& self.compiler["configured_elf_execution_authenticated"] == true
				&& self.compiler["proposal_grants_write_authority"] == false
				&& self.compiler["quality_gate_verified"] == false
				&& self.compiler["promotion"] == false
				&& self.exact_radius == exact_radius(&parent, &candidate)?
				&& serde_json::to_vec(self)?.len() as u64 <= MAX_MANIFEST_BYTES,
			"fixed checkpoint plan, source, graph or compact inverse differs"
		);
		for key in [
			"attempt_id",
			"claim_sha256",
			"complete_sha256",
			"evidence_sha256",
			"executed_elf_sha256",
		] {
			ensure!(
				self.compiler[key].as_str().is_some_and(valid),
				"original compiler completion commitment missing"
			);
		}
		Ok(())
	}
	pub fn artifact_id(&self, inverse: bool) -> Result<String> {
		Ok(format!(
			"wc1_{}",
			digest(&serde_json::to_vec(&json!({
				"schema":"hepta.shared-checkpoint.artifact-id.v1",
				"plan_sha256":self.sha()?,"inverse":inverse
			}))?)
		))
	}
	pub fn target_sha(&self, inverse: bool) -> &str {
		if inverse {
			&self.parent_sha256
		} else {
			&self.candidate_sha256
		}
	}
	pub fn function_capsule(&self, inverse: bool) -> Value {
		json!({
			"schema":"hepta.shared-checkpoint.function-capsule.v1",
			"artifact_sha256":self.target_sha(inverse),"function":self.function,
			"head_sha256":if inverse {&self.compiler["source"]["parent_head_sha256"]} else {&self.compiler["candidate_sha256"]},
			"graph_and_opaque_metadata_bytes_preserved":true,
			"full_graph_interpreted":false,"full_encoder_executed":false,
			"framework_load_verified_here":false,"live_state_captured":false,
			"normal_or_production_route_activated":false
		})
	}
}

pub(super) struct Prepared {
	pub plan: Plan,
	pub candidate: Vec<u8>,
	pub seconds: f64,
}

pub(super) fn prepare(proposal: CompletedProposal, authority: &Authority) -> Result<Prepared> {
	let start = std::time::Instant::now();
	let original = capsule::authenticate_checkpoint(proposal.parent())?;
	ensure!(
		original.head == proposal.parent_head()
			&& original.checkpoint_sha256 == proposal.binding()["source"]["checkpoint_sha256"]
			&& original.basis_sha256 == proposal.binding()["source"]["basis_sha256"]
			&& proposal.binding()["owner_sha256"] == authority.binding()["owner_sha256"]
			&& proposal.binding()["policy_sha256"] == authority.binding()["policy_sha256"],
		"server-created proposal differs from the original checkpoint and real owner"
	);
	let radius = exact_radius(proposal.parent_head(), proposal.candidate())?;
	let (candidate, byte_transform) =
		core::replace_fixed_head(proposal.parent(), proposal.candidate())
			.map_err(anyhow::Error::msg)?;
	let plan = Plan {
		schema: "hepta.shared-checkpoint.plan.v1".into(),
		authority: authority.binding().clone(),
		compiler: proposal.binding().clone(),
		transform_source_sha256: implementation(),
		function: capsule::function(),
		parent_sha256: digest(proposal.parent()),
		candidate_sha256: digest(&candidate),
		original_storage_hex: hex(&proposal.parent()[STORAGE..STORAGE + HEAD]),
		candidate_storage_hex: hex(&candidate[STORAGE..STORAGE + HEAD]),
		exact_radius: radius,
		byte_transform,
	};
	plan.validate(authority)?;
	let restored = restore(&plan, &candidate)?;
	ensure!(
		restored == proposal.parent(),
		"preflight complete inverse differs from original bytes"
	);
	Ok(Prepared {
		plan,
		candidate,
		seconds: start.elapsed().as_secs_f64(),
	})
}

/// Inverse depends only on the saved compact plan and the retained complete candidate.
pub(super) fn restore(plan: &Plan, candidate: &[u8]) -> Result<Vec<u8>> {
	ensure!(
		candidate.len() == BYTES && digest(candidate) == plan.candidate_sha256,
		"retained checkpoint candidate failed full-byte verification"
	);
	let original_storage = storage_bytes(&plan.original_storage_hex)?;
	let candidate_storage = storage_bytes(&plan.candidate_storage_hex)?;
	ensure!(
		candidate[STORAGE..STORAGE + HEAD] == candidate_storage,
		"retained checkpoint head differs from its admitted proposal"
	);
	let (parent, _) =
		core::replace_fixed_storage(candidate, &original_storage).map_err(anyhow::Error::msg)?;
	let original = capsule::authenticate_checkpoint(&parent)?;
	ensure!(
		digest(&parent) == plan.parent_sha256
			&& original.checkpoint_sha256 == plan.compiler["source"]["checkpoint_sha256"]
			&& original.basis_sha256 == plan.compiler["source"]["basis_sha256"]
			&& original.seed as u64
				== plan.compiler["source"]["seed"]
					.as_u64()
					.context("fixed seed")?
			&& digest(&original.head) == plan.compiler["source"]["parent_head_sha256"],
		"complete inverse does not equal the authenticated original"
	);
	let head = logical_head(&candidate_storage)?;
	ensure!(
		exact_radius(&original.head, &head)? == plan.exact_radius,
		"inverse exact radius differs"
	);
	let (replayed, transform) =
		core::replace_fixed_head(&parent, &head).map_err(anyhow::Error::msg)?;
	ensure!(
		replayed == candidate && transform == plan.byte_transform,
		"candidate contains changes outside the original fixed ZIP transform"
	);
	Ok(parent)
}

#[cfg(test)]
#[path = "weight_artifact_shared_cosine_model_tests.rs"]
pub(super) mod tests;
