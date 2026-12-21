// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! MCP schemas and fixed-operator routing to the qualified gzip/F64 owner.
//! The original primitive profile is a historical qualification snapshot.
//! No gzip parsing, parameter arithmetic, native calls or transactions are
//! reimplemented here. This proposed extension has a NEW owner identity;
//! historical artifacts require their original owner version for restoration.

use anyhow::{bail, Context, Result};
use rmcp::schemars::{self, JsonSchema};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Component, PathBuf};
use std::sync::Arc;

use super::weight_artifact::f64_gzip;

pub const TOOLS: &[&str] = &[
	"weight_gzip_f64_patch",
	"weight_gzip_f64_subject",
	"weight_gzip_f64_validate",
	"weight_gzip_f64_restore",
	"weight_gzip_f64_value_transaction",
];

/// Fixed operator configuration, never an MCP tool argument.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Installation {
	pub schema: String,
	pub profile_path: PathBuf,
	pub profile_sha256: String,
	pub kernel_path: PathBuf,
	/// Explicitly distinguish the original profile's false route flag from
	/// this later, independently qualified research MCP adapter.
	pub original_profile_is_qualification_snapshot: bool,
}

impl Installation {
	pub(crate) fn validate(&self) -> Result<()> {
		if self.schema != "hepta.weight.gzip-f64-mcp-installation.research.v1"
			|| !self.original_profile_is_qualification_snapshot
			|| !super::weight_config::valid_sha256(&self.profile_sha256)
			|| !cfg!(all(target_os = "linux", target_arch = "x86_64"))
		{
			bail!("gzip F64 MCP requires an explicit historical-profile research installation on Linux x86-64");
		}
		for path in [&self.profile_path, &self.kernel_path] {
			let text = path
				.to_str()
				.context("gzip F64 installation path must be UTF-8")?;
			if !path.is_absolute()
				|| text.len() > 4096
				|| text.contains(['\0', '\n', '\r'])
				|| path.components().any(|p| matches!(p, Component::ParentDir))
			{
				bail!("gzip F64 operator installation requires bounded absolute paths without parent traversal");
			}
		}
		Ok(())
	}

	async fn load(&self) -> Result<Arc<f64_gzip::InstalledKernel>> {
		self.validate()?;
		let fixed = self.clone();
		tokio::task::spawn_blocking(move || {
			f64_gzip::InstalledKernel::load(
				&fixed.profile_path,
				&fixed.profile_sha256,
				&fixed.kernel_path,
			)
			.map(Arc::new)
		})
		.await
		.context("fixed gzip F64 installation read failed")?
	}
}

/// Config is installed once by the runtime. The immutable original ELF bytes
/// are loaded once; callers cannot replace the installation or choose a path.
static INSTALLED: tokio::sync::OnceCell<Arc<f64_gzip::InstalledKernel>> =
	tokio::sync::OnceCell::const_new();

pub(crate) fn enabled() -> bool {
	super::runtime::config::maybe_runtime_config().is_some_and(|c| c.weight_gzip_f64_hia.is_some())
}

async fn installed() -> Result<Arc<f64_gzip::InstalledKernel>> {
	let config = super::runtime::runtime_config()?;
	let installation = config
		.weight_gzip_f64_hia
		.as_ref()
		.context("gzip F64 MCP research tools are disabled by operator configuration")?;
	INSTALLED
		.get_or_try_init(|| installation.load())
		.await
		.map(Arc::clone)
}

fn sha_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
	serde_json::from_value(
		json!({"type":"string","pattern":"^[0-9a-f]{64}$","minLength":64,"maxLength":64}),
	)
	.expect("constant SHA schema")
}
fn artifact_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
	serde_json::from_value(
		json!({"type":"string","pattern":"^wg64_[0-9a-f]{64}$","minLength":69,"maxLength":69}),
	)
	.expect("constant artifact schema")
}
fn path_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
	serde_json::from_value(json!({"type":"string","pattern":"^/","minLength":1,"maxLength":4096}))
		.expect("constant path schema")
}
fn hex_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
	serde_json::from_value(
		json!({"type":"string","pattern":"^(0|[1-9a-f][0-9a-f]*)$","minLength":1,"maxLength":2048}),
	)
	.expect("constant budget schema")
}
fn positive_hex_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
	serde_json::from_value(
		json!({"type":"string","pattern":"^[1-9a-f][0-9a-f]*$","minLength":1,"maxLength":2048}),
	)
	.expect("constant positive budget schema")
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SquaredBudget {
	#[schemars(schema_with = "hex_schema")]
	pub numerator_hex: String,
	#[schemars(schema_with = "positive_hex_schema")]
	pub denominator_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchParams {
	#[schemars(schema_with = "sha_schema")]
	pub request_id: String,
	#[schemars(schema_with = "path_schema")]
	pub source_path: String,
	#[schemars(schema_with = "path_schema")]
	pub target_path: String,
	#[schemars(schema_with = "sha_schema")]
	pub expected_source_sha256: String,
	#[schemars(schema_with = "sha_schema")]
	pub expected_target_sha256: String,
	#[schemars(schema_with = "sha_schema")]
	pub expected_source_head_sha256: String,
	#[schemars(schema_with = "sha_schema")]
	pub expected_target_head_sha256: String,
	#[schemars(schema_with = "sha_schema")]
	pub problem_sha256: String,
	#[schemars(schema_with = "sha_schema")]
	pub protocol_sha256: String,
	pub squared_q_step: SquaredBudget,
}

impl From<PatchParams> for f64_gzip::PatchRequest {
	fn from(p: PatchParams) -> Self {
		Self {
			request_id: p.request_id,
			source_path: p.source_path,
			target_path: p.target_path,
			expected_source_sha256: p.expected_source_sha256,
			expected_target_sha256: p.expected_target_sha256,
			expected_source_head_sha256: p.expected_source_head_sha256,
			expected_target_head_sha256: p.expected_target_head_sha256,
			problem_sha256: p.problem_sha256,
			protocol_sha256: p.protocol_sha256,
			squared_q_step: f64_gzip::SquaredBudget {
				numerator_hex: p.squared_q_step.numerator_hex,
				denominator_hex: p.squared_q_step.denominator_hex,
			},
		}
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SubjectParams {
	#[schemars(schema_with = "artifact_schema")]
	pub artifact_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RestoreParams {
	#[schemars(schema_with = "sha_schema")]
	pub request_id: String,
	#[schemars(schema_with = "artifact_schema")]
	pub artifact_id: String,
}

impl From<RestoreParams> for f64_gzip::RestoreRequest {
	fn from(p: RestoreParams) -> Self {
		Self {
			request_id: p.request_id,
			artifact_id: p.artifact_id,
		}
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Gate {
	/// Fixed real24 saved strict loss evidence; no caller-supplied pass boolean.
	SavedRawMassRootLoss {
		#[schemars(schema_with = "path_schema")]
		contract_path: String,
		#[schemars(schema_with = "sha_schema")]
		contract_sha256: String,
	},
	/// Source-only v2 owner extension; not historical artifact compatibility.
	SavedOriginalQ147Gate {
		#[schemars(schema_with = "path_schema")]
		contract_path: String,
		#[schemars(schema_with = "sha_schema")]
		contract_sha256: String,
	},
	HeadIdentity {
		#[schemars(schema_with = "sha_schema")]
		expected_head_sha256: String,
	},
	SavedPolicyIdentity {
		#[schemars(schema_with = "path_schema")]
		receipt_path: String,
		#[schemars(schema_with = "sha_schema")]
		receipt_sha256: String,
		#[schemars(schema_with = "path_schema")]
		owner_receipt_path: String,
		#[schemars(schema_with = "sha_schema")]
		owner_receipt_sha256: String,
		#[schemars(schema_with = "path_schema")]
		execution_receipt_path: String,
		#[schemars(schema_with = "sha_schema")]
		execution_receipt_sha256: String,
		#[schemars(schema_with = "sha_schema")]
		protocol_sha256: String,
		#[schemars(schema_with = "sha_schema")]
		expected_actions_sha256: String,
		#[schemars(schema_with = "sha_schema")]
		hidden_sha256: String,
		#[schemars(schema_with = "sha_schema")]
		masks_sha256: String,
	},
}

impl From<Gate> for f64_gzip::AcceptanceGate {
	fn from(g: Gate) -> Self {
		match g {
			Gate::SavedRawMassRootLoss { contract_path, contract_sha256 } =>
				Self::SavedRawMassRootLoss { contract_path, contract_sha256 },
			Gate::SavedOriginalQ147Gate { contract_path, contract_sha256 } =>
				Self::SavedOriginalQ147Gate { contract_path, contract_sha256 },
			Gate::HeadIdentity {
				expected_head_sha256,
			} => Self::HeadIdentity {
				expected_head_sha256,
			},
			Gate::SavedPolicyIdentity {
				receipt_path,
				receipt_sha256,
				owner_receipt_path,
				owner_receipt_sha256,
				execution_receipt_path,
				execution_receipt_sha256,
				protocol_sha256,
				expected_actions_sha256,
				hidden_sha256,
				masks_sha256,
			} => Self::SavedPolicyIdentity {
				receipt_path,
				receipt_sha256,
				owner_receipt_path,
				owner_receipt_sha256,
				execution_receipt_path,
				execution_receipt_sha256,
				protocol_sha256,
				expected_actions_sha256,
				hidden_sha256,
				masks_sha256,
			},
		}
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ValidateParams {
	#[schemars(schema_with = "sha_schema")]
	pub request_id: String,
	#[schemars(schema_with = "artifact_schema")]
	pub artifact_id: String,
	pub gate: Gate,
}

impl From<ValidateParams> for f64_gzip::ValidateRequest {
	fn from(p: ValidateParams) -> Self {
		Self {
			request_id: p.request_id,
			artifact_id: p.artifact_id,
			gate: p.gate.into(),
		}
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ValueTransactionParams {
	#[schemars(schema_with = "sha_schema")]
	pub request_id: String,
	/// Child id is SHA256("gzip-f64-real24-transaction:forward:" + request_id).
	pub patch: PatchParams,
	#[schemars(schema_with = "path_schema")]
	pub value_contract_path: String,
	#[schemars(schema_with = "sha_schema")]
	pub value_contract_sha256: String,
}

impl From<ValueTransactionParams> for f64_gzip::TransactionRequest {
	fn from(p: ValueTransactionParams) -> Self {
		Self {
			request_id: p.request_id,
			patch: p.patch.into(),
			value_contract_path: p.value_contract_path,
			value_contract_sha256: p.value_contract_sha256,
		}
	}
}

fn response(result: Value, kernel: &f64_gzip::InstalledKernel) -> Result<String> {
	let adapter_sha: String = Sha256::digest(
		[
			include_bytes!("weight_gzip_tools.rs").as_slice(),
			include_bytes!("server.rs").as_slice(),
			include_bytes!("runtime/config.rs").as_slice(),
			include_bytes!("mod.rs").as_slice(),
		]
		.concat(),
	)
	.iter()
	.map(|byte| format!("{byte:02x}"))
	.collect();
	Ok(serde_json::to_string(&json!({
		"schema":"hepta.weight.gzip-f64-mcp-response.research.v1",
		"route":{"adapter_source_sha256":adapter_sha,"research_MCP_route_installed":true,
			"original_primitive_profile_owner_MCP_route_installed":false,
			"original_profile_is_qualification_snapshot":true,"fixed_operator_installation":true,
			"kernel":kernel.identity(),"production_eligible":false,"new_model_quality_evaluation":false},
		"result":result
	}))?)
}

pub async fn patch(p: PatchParams) -> Result<String> {
	let kernel = installed().await?;
	let result = f64_gzip::patch_hia_research(p.into(), Arc::clone(&kernel)).await?;
	response(result, &kernel)
}
pub async fn subject(p: SubjectParams) -> Result<String> {
	let kernel = installed().await?;
	let result = f64_gzip::evaluation_subject(&p.artifact_id).await?;
	if result["kernel"] != serde_json::to_value(kernel.identity())? {
		bail!("stored gzip F64 subject does not bind the operator installation");
	}
	response(result, &kernel)
}
pub async fn restore(p: RestoreParams) -> Result<String> {
	let kernel = installed().await?;
	let result = f64_gzip::restore_hia_research(p.into(), Arc::clone(&kernel)).await?;
	response(result, &kernel)
}
pub async fn validate(p: ValidateParams) -> Result<String> {
	let kernel = installed().await?;
	let result = f64_gzip::validate_hia_research(p.into(), Arc::clone(&kernel)).await?;
	response(result, &kernel)
}

pub async fn value_transaction(p: ValueTransactionParams) -> Result<String> {
	let kernel = installed().await?;
	let result = f64_gzip::value_transaction_hia_research(p.into(), Arc::clone(&kernel)).await?;
	response(result, &kernel)
}

#[cfg(test)]
#[path = "weight_gzip_tools_tests.rs"]
mod tests;
