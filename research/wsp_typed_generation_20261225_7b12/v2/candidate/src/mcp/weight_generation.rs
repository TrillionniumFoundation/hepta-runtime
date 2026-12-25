// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Typed generation commands over the existing weight session and durable client.
//!
//! This entry grants no worker, quality or code authority. A trusted embedding
//! must bind the admitted complete-snapshot owner in the original worker first.

use anyhow::{bail, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::weight::{self, WeightCallParams, WeightOperation};
use super::weight_config::valid_sha256;

const MAX_STATE_WORD: u64 = (1_u64 << 60) - 1;

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GenerationDomain {
	PocketSixF32V1,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExpectedGeneration {
	/// Original retained control digest: head, counters, pending and version record.
	pub head_sha256: String,
	/// Canonical decimal u60; a string prevents JSON/JavaScript precision loss.
	pub control_word: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GenerationCommand {
	Inspect,
	Observe {
		transaction_id: String,
	},
	Prepare {
		transaction_id: String,
		expected: ExpectedGeneration,
	},
	Load {
		transaction_id: String,
		expected: ExpectedGeneration,
	},
	Validate {
		transaction_id: String,
		expected: ExpectedGeneration,
	},
	Publish {
		transaction_id: String,
		expected: ExpectedGeneration,
	},
	Fence {
		expected: ExpectedGeneration,
		/// Descriptive caller reason only; never a scientific quality verdict.
		reason: String,
	},
	RecoverParent {
		transaction_id: String,
		expected: ExpectedGeneration,
	},
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GenerationParams {
	pub domain: GenerationDomain,
	/// Binding issued by the trusted original worker, not a caller-chosen owner.
	pub binding_sha256: String,
	pub command: GenerationCommand,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub timeout_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WeightGenerationParams {
	pub session_id: String,
	/// Stable original client request. An uncertain request must not be replaced.
	pub request_id: String,
	pub generation: GenerationParams,
}

fn transaction_id(value: &str) -> Result<()> {
	if value.is_empty()
		|| value.len() > 96
		|| !value
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
	{
		bail!("invalid generation transaction identity");
	}
	Ok(())
}

fn expected(value: &ExpectedGeneration) -> Result<()> {
	let word: u64 = value.control_word.parse()?;
	if !valid_sha256(&value.head_sha256)
		|| word > MAX_STATE_WORD
		|| value.control_word != word.to_string()
		|| (word & 15) > 5
	{
		bail!("expected generation must contain a canonical bounded control word and full head digest");
	}
	Ok(())
}

impl GenerationParams {
	pub fn validate(&self) -> Result<()> {
		if !valid_sha256(&self.binding_sha256)
			|| self.timeout_ms.is_some_and(|t| !(1000..=600_000).contains(&t))
		{
			bail!("invalid original generation binding or timeout");
		}
		match &self.command {
			GenerationCommand::Inspect => Ok(()),
			GenerationCommand::Observe { transaction_id: id } => transaction_id(id),
			GenerationCommand::Prepare { transaction_id: id, expected: e }
			| GenerationCommand::Load { transaction_id: id, expected: e }
			| GenerationCommand::Validate { transaction_id: id, expected: e }
			| GenerationCommand::Publish { transaction_id: id, expected: e }
			| GenerationCommand::RecoverParent { transaction_id: id, expected: e } => {
				transaction_id(id)?;
				expected(e)
			}
			GenerationCommand::Fence { expected: e, reason } => {
				expected(e)?;
				if reason.is_empty() || reason.len() > 256 || reason.chars().any(char::is_control) {
					bail!("fence reason must be 1..256 UTF-8 bytes without control characters");
				}
				Ok(())
			}
		}
	}
}

/// The generic weight_call path applies this same closed validation before send.
pub(super) fn validate_params(params: &Value) -> Result<()> {
	let parsed: GenerationParams = serde_json::from_value(params.clone())?;
	parsed.validate()
}

fn into_weight_call(input: WeightGenerationParams) -> Result<WeightCallParams> {
	input.generation.validate()?;
	Ok(WeightCallParams {
		session_id: input.session_id,
		request_id: input.request_id,
		op: WeightOperation::Generation,
		params: serde_json::to_value(input.generation)?,
	})
}

pub async fn call(input: WeightGenerationParams) -> Result<String> {
	// Original profile, current profile hash, pending request and durable job
	// checks all remain in weight::call. No second process owner is introduced.
	weight::call(into_weight_call(input)?).await
}

#[cfg(test)]
#[path = "weight_generation_tests.rs"]
mod weight_generation_tests;
