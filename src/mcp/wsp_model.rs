// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Authenticated, disabled-unless-provisioned research ModelStore entry.
//! Rust owns policy, durable transactions and native observation. HIA executes
//! the pinned byte-edit and domain-state kernels; this is not an all-HIA host.
use anyhow::{bail, Result};
use rmcp::model::JsonObject;
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Handle {
	pub model_id: String,
	pub generation: String,
	pub revocation: String,
	pub record_sha256: String,
	pub artifact_sha256: String,
	pub profile_sha256: String,
	pub feature_pipeline_sha256: String,
	pub numerical_profile_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
	Inspect {
		profile: String,
	},
	Apply {
		profile: String,
		request_id: String,
		expected: Handle,
	},
	Reconcile {
		profile: String,
		request_id: String,
	},
	Rollback {
		profile: String,
		request_id: String,
		expected: Handle,
	},
}

/// MCP requires an explicit object root. Every internally tagged variant is
/// already an object; adding only this root type preserves the derived oneOf,
/// required fields, unknown-field rejection and versioned Handle definition.
pub(super) fn input_schema() -> Arc<JsonObject> {
	static INPUT: OnceLock<Arc<JsonObject>> = OnceLock::new();
	Arc::clone(INPUT.get_or_init(|| {
		let derived = serde_json::to_value(schemars::schema_for!(Request))
			.expect("static WSP request schema serializes");
		let mut object = derived
			.as_object()
			.expect("static WSP schema is an object")
			.clone();
		object.insert("type".into(), serde_json::json!("object"));
		Arc::new(object)
	}))
}

impl Request {
	pub(crate) fn profile(&self) -> &str {
		match self {
			Self::Inspect { profile }
			| Self::Apply { profile, .. }
			| Self::Reconcile { profile, .. }
			| Self::Rollback { profile, .. } => profile,
		}
	}
}

pub async fn execute(
	request: Request,
	scope: super::runtime::caller_scope::OwnerScope,
) -> Result<String> {
	if !scope.authenticated() {
		bail!("WSP_MODEL requires verified credential continuity");
	}
	#[cfg(target_os = "linux")]
	{
		let config = super::runtime::config::runtime_config()?;
		let result =
			super::wsp_domain_owner::f64_native_chain::product::execute(request, scope, config)
				.await?;
		let output = serde_json::to_string(&result)?;
		if output.len() > 24576 {
			bail!("WSP_MODEL bounded response exceeded");
		}
		Ok(output)
	}
	#[cfg(not(target_os = "linux"))]
	{
		let _ = (request, scope);
		bail!("WSP_MODEL requires the Linux private owner and native process backend")
	}
}
