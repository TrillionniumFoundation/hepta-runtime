// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Read-only original Renewal source inspection through an existing owned retained session.
use anyhow::{ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::AsyncReadExt;

use super::super::hash;
use crate::mcp::{runtime::effect_owner_fence::AdmissionPermit, weight_config};

#[path = "rea_model_session_renewal_capsule.rs"]
mod capsule;

/// Reuses the exact original source authenticator; this receipt is not a Plan or write grant.
pub(super) fn authenticate_trial_source(
	protocol: &[u8],
	model: &[u8],
	graph: &[u8],
) -> Result<Value> {
	Ok(capsule::authenticate(protocol, model, graph)?.receipt())
}

const MAX_CAPSULE_BYTES: u64 = 1024 * 1024;
const MEMBERS: [&str; 3] = [
	"original_protocol_json",
	"checkpoint_gz",
	"selected_graph_gz",
];

#[derive(Clone, Copy, Debug, Deserialize, Serialize, schemars::JsonSchema)]
pub enum FixedProfile {
	#[serde(rename = "renewal_fixed_gen_source_v1")]
	RenewalFixedGenSourceV1,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Operation {
	/// Authenticate and inspect one fixed original source. No graph, optimizer or model write.
	#[serde(rename = "renewal_source_inspect")]
	Inspect {},
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	pub session_id: String,
	pub capsule_sha256: String,
	pub profile: FixedProfile,
	pub operation: Operation,
}

#[derive(Clone, Debug)]
struct Extent {
	offset: usize,
	length: usize,
}

fn member_extent(name: &str, row: &Value, total: usize) -> Result<Extent> {
	let offset = usize::try_from(row["file_offset"].as_u64().context("source offset")?)?;
	let length = usize::try_from(row["byte_length"].as_u64().context("source length")?)?;
	let accepted = match name {
		"original_protocol_json" => length == capsule::ORIGINAL_PROTOCOL_BYTES,
		"checkpoint_gz" => (170_000..=180_000).contains(&length),
		"selected_graph_gz" => (1..=128 * 1024).contains(&length),
		_ => false,
	};
	ensure!(
		accepted
			&& row["name"] == name
			&& row["dtype"] == "U8"
			&& row["shape"] == json!([length.to_string()])
			&& row["storage_length_verified"] == true
			&& offset.checked_add(length).is_some_and(|end| end <= total),
		"fixed Renewal source dtype, shape or extent differs"
	);
	Ok(Extent { offset, length })
}

fn check_extents(bytes: &[u8], extents: &[Extent]) -> Result<()> {
	ensure!(
		bytes.len() >= 8 && extents.len() == 3,
		"fixed Renewal capsule directory"
	);
	let header = usize::try_from(u64::from_le_bytes(bytes[..8].try_into()?))?;
	ensure!(
		(1..=16 * 1024).contains(&header),
		"fixed Renewal capsule header cap"
	);
	let start = 8usize.checked_add(header).context("header overflow")?;
	let directory = crate::mcp::rea_evidence::parse_unique_json(
		bytes.get(8..start).context("source header bounds")?,
	)?;
	let entries = directory
		.as_object()
		.context("fixed source header object")?;
	ensure!(
		entries.len() == 3 && MEMBERS.iter().all(|name| entries.contains_key(*name)),
		"fixed Renewal capsule accepts exactly three original U8 members and no metadata"
	);
	let mut ordered = extents.to_vec();
	ordered.sort_by_key(|extent| extent.offset);
	let mut cursor = start;
	for extent in ordered {
		ensure!(
			extent.offset == cursor,
			"Renewal capsule overlap, gap or header alias"
		);
		cursor = cursor
			.checked_add(extent.length)
			.context("source extent overflow")?;
	}
	ensure!(
		cursor == bytes.len(),
		"Renewal capsule unindexed or missing bytes"
	);
	Ok(())
}

pub(in crate::mcp) struct Source {
	authenticated: capsule::Authenticated,
	protocol_json: Vec<u8>,
	graph_gzip: Vec<u8>,
	owner_sha256: String,
	policy_sha256: String,
}

impl Source {
	#[cfg(test)]
	pub(in crate::mcp) fn fixture(authority: &Value) -> Self {
		Self {
			authenticated: capsule::Authenticated::fixture(),
			protocol_json: Vec::new(),
			graph_gzip: Vec::new(),
			owner_sha256: authority["owner_sha256"].as_str().unwrap().into(),
			policy_sha256: authority["policy_sha256"].as_str().unwrap().into(),
		}
	}
	/// Original members from the same authenticated retained snapshot; no caller constructor.
	pub(in crate::mcp) fn original_inputs(&self) -> (&[u8], &[u8], &[u8]) {
		(&self.protocol_json, self.original_gzip(), &self.graph_gzip)
	}
	pub(in crate::mcp) fn original_gzip(&self) -> &[u8] {
		self.authenticated.original_gzip()
	}
	pub(in crate::mcp) fn checkpoint_json(&self) -> &str {
		self.authenticated.checkpoint_json()
	}
	pub(in crate::mcp) fn public_json(&self) -> &str {
		self.authenticated.public_json()
	}
	pub(in crate::mcp) fn receipt(&self) -> Value {
		self.authenticated.receipt()
	}
	pub(in crate::mcp) fn owner_matches(&self, authority: &Value) -> bool {
		authority["owner_sha256"] == self.owner_sha256
			&& authority["policy_sha256"] == self.policy_sha256
	}
}

/// Typed handoff from the same source-only admission; callers cannot construct Source.
pub(in crate::mcp) async fn admit_for_plan(
	input: &super::renewal_trial::Input,
	owner: &str,
) -> Result<Source> {
	admit(
		&Params {
			session_id: input.session_id.clone(),
			capsule_sha256: input.capsule_sha256.clone(),
			profile: FixedProfile::RenewalFixedGenSourceV1,
			operation: Operation::Inspect {},
		},
		owner,
	)
	.await
}

async fn admit(params: &Params, owner: &str) -> Result<Source> {
	ensure!(
		weight_config::valid_sha256(&params.capsule_sha256),
		"complete source capsule SHA required"
	);
	let scope = super::super::Scope::current(owner)?;
	let (directory, saved) = super::super::load(&scope, &params.session_id).await?;
	ensure!(
		saved.source_sha256 == params.capsule_sha256
			&& (8..=MAX_CAPSULE_BYTES).contains(&saved.byte_length)
			&& saved.tensor_count == 3
			&& saved.metadata_count == 0
			&& saved.summary["format"] == "safetensors",
		"fixed Renewal original-source capsule binding differs"
	);
	let mut extents = Vec::new();
	for name in MEMBERS {
		let row = super::super::index::tensor(&directory, &saved, name).await?;
		extents.push(member_extent(name, &row, saved.byte_length as usize)?);
	}
	let mut snapshot = super::super::snapshot_file(&directory, &saved).await?;
	#[cfg(unix)]
	let before = snapshot.metadata().await?;
	let mut bytes = vec![0; saved.byte_length as usize];
	snapshot.read_exact(&mut bytes).await?;
	#[cfg(unix)]
	crate::mcp::rea_files::ensure_unchanged(&before, &snapshot.metadata().await?)?;
	ensure!(
		hash(&bytes) == saved.source_sha256,
		"retained Renewal capsule SHA differs"
	);
	check_extents(&bytes, &extents)?;
	let part = |index: usize| -> Result<&[u8]> {
		let extent = &extents[index];
		bytes
			.get(extent.offset..extent.offset + extent.length)
			.context("source member bounds")
	};
	let authenticated = capsule::authenticate(part(0)?, part(1)?, part(2)?)?;
	let source = Source {
		authenticated,
		protocol_json: part(0)?.to_vec(),
		graph_gzip: part(2)?.to_vec(),
		owner_sha256: saved.owner_sha256,
		policy_sha256: saved.policy_sha256,
	};
	revalidate(params, owner, &source).await?;
	Ok(source)
}

async fn revalidate(params: &Params, owner: &str, source: &Source) -> Result<()> {
	let current = super::super::Scope::current(owner)?;
	let (_, saved) = super::super::load(&current, &params.session_id).await?;
	ensure!(
		saved.owner_sha256 == source.owner_sha256
			&& saved.policy_sha256 == source.policy_sha256
			&& saved.source_sha256 == params.capsule_sha256,
		"Renewal source owner, policy or immutable snapshot changed"
	);
	Ok(())
}

fn circuit() -> Value {
	json!({
		"profile":"known Renewal85-to48-to4 with original source law",
		"source_state_fields":["tick","budget","pending","broken","last_symbol",
			"last_reliability","history","elapsed","charges","terminal","submitted"],
		"nodes":[
			{"id":"state","role":"full represented causal state, including charge bits"},
			{"id":"law","role":"authenticated original CTMC tables, observation law and public schedule"},
			{"id":"X85","parts":{"public_features":43,"belief_mass":33,"predictive_bank":9}},
			{"id":"H49","operation":"tanh(W1 X85+b1), append exact1"},
			{"id":"Q147","operation":"three shared linear49-coordinate continuation rows"},
			{"id":"B49","operation":"one protected learned Belief row"},
			{"id":"terminal_scores","operation":"b=sigmoid(clip(BH,-700,700)); terminal scores0, 1-2b, 2b-1"},
			{"id":"legal_policy","operation":"lowest-index argmax over six legal action scores"},
			{"id":"value","operation":"transition/payoff law evaluated under that policy"}
		],
		"edges":[["state","X85"],["law","X85"],["X85","H49"],["H49","Q147"],
			["H49","B49"],["B49","terminal_scores"],["Q147","legal_policy"],
			["terminal_scores","legal_policy"],["state","legal_policy"],
			["legal_policy","value"],["law","value"]],
		"fixed_b_envelope":"terminals are restricted to the learned-B winner; continuation values use the actual law",
		"analytic_endpoint_belief_is_fixed_learned_B":false,
		"legacy_caller_trace_is_complete_source_graph":false,
		"source_generated_complete_graph_replayed":false,
		"arbitrary_network_decompiled":false,
		"first_passage_reset_or_financial_call_put_semantics_inferred":false,
		"market_ndu_quality_certified":false
	})
}

async fn inspect(params: &Params, owner: &str, credential_bound: bool) -> Result<Value> {
	let source = admit(params, owner).await?;
	let mut report = json!({
		"schema":"hepta.rea.renewal-original-source-inspection.v1",
		"profile":params.profile,"session_id":params.session_id,
		"source_binding":{
			"capsule_sha256":params.capsule_sha256,"owner_sha256":source.owner_sha256,
			"policy_sha256":source.policy_sha256,"credential_bound":credential_bound,
			"retained_server_owned_snapshot":true,"original_source_path_reopened":false
		},
		"authenticated_original":source.authenticated.receipt(),
		"circuit":circuit(),
		"implementation":{
			"admission_source_sha256":hash(include_bytes!("rea_model_session_renewal_source.rs")),
			"authenticator_source_sha256":hash(include_bytes!("rea_model_session_renewal_capsule.rs")),
			"hash_scope":"two fixed-profile source files; not complete Runtime ELF/dependency closure",
			"deadline_semantics":"cooperative async deadline plus fixed synchronous input/decode bounds"
		},
		"source_owner_policy_revalidated":true,
		"actual_original_positive_source_qualification_required":true,
		"complete_graph_or_plan_execution_available_from_this_operation":false,
		"hidden_forwards":0,"head_forwards":0,"dp_calls":0,"optimizer_calls":0,
		"child_spawned":false,"attempt_budget_claimed":false,
		"model_mutated":false,"weight_write_authority":false,
		"quality_gate_verified":false,"production_promotion":false,
		"generic_edit_cap_unchanged":1024,"generic_request_cap_unchanged":1024*1024
	});
	revalidate(params, owner, &source).await?;
	report["inspection_sha256"] = json!(hash(&serde_json::to_vec(&report)?));
	Ok(report)
}

pub(super) async fn run(
	params: Params,
	owner: &str,
	credential_bound: bool,
	admission: AdmissionPermit,
) -> Result<String> {
	serde_json::to_writer(&mut super::BoundedRequest(0), &params)?;
	let _admission = admission;
	let Operation::Inspect {} = &params.operation;
	let report = tokio::time::timeout(
		Duration::from_secs(60),
		inspect(&params, owner, credential_bound),
	)
	.await
	.context(
		"Renewal original-source inspection deadline; no model execution or effect requested",
	)??;
	let text = serde_json::to_string(&report)?;
	let wire = rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(&text)]);
	ensure!(
		serde_json::to_vec(&wire)?.len() <= 60 * 1024,
		"Renewal inspection wire cap"
	);
	Ok(text)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "rea_model_session_renewal_source_tests.rs"]
mod tests;

