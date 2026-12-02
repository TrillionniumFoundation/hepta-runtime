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
//! New conditional native profile: one GEN0 fixed-B147 candidate and initial certificate and mandatory byte compensation.
use super::renewal_trial::{Authority, Input};
use crate::mcp::{runtime::effect_owner_fence::AdmissionPermit, weight_artifact::cohort};
use anyhow::{ensure, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
pub enum Profile {
	#[serde(rename = "renewal_gen0_fixed_b147_native_trial_v1")]
	RenewalGen0FixedB147NativeTrialV1,
	/// Opt-in qualified fused tanh and exp235 trace; generated H/raw4/full NumPy parity remain unqualified.
	#[serde(rename = "renewal_gen0_fixed_b147_fused_tanh_exp235_trial_v2")]
	RenewalGen0FixedB147FusedTanhExp235TrialV2,
}

impl Profile {
	fn numeric(self) -> crate::mcp::weight_renewal_fixed_b_compile::NumericProfile {
		use crate::mcp::weight_renewal_fixed_b_compile::NumericProfile;
		match self {
			Self::RenewalGen0FixedB147NativeTrialV1 => NumericProfile::LegacyV1,
			Self::RenewalGen0FixedB147FusedTanhExp235TrialV2 => NumericProfile::FusedTanhExp235V2,
		}
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Operation {
	/// Authenticate source and return the semantic attempt ID without executing a model.
	#[serde(rename = "renewal_fixed_b_prepare")]
	Prepare { source: Input },
	/// One durable charge covers source graph, conditional attainment, bytes and mandatory inverse.
	#[serde(rename = "renewal_fixed_b_roundtrip")]
	Roundtrip {
		source: Input,
		expected_attempt_id: String,
	},
	/// Reconcile only the original charged attempt; never rebuild or reselect its candidate.
	#[serde(rename = "renewal_fixed_b_recover")]
	Recover { attempt_id: String },
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	pub profile: Profile,
	pub operation: Operation,
}

pub(super) async fn run(
	params: Params,
	owner: &str,
	credential_bound: bool,
	admission: AdmissionPermit,
) -> Result<String> {
	serde_json::to_writer(&mut super::BoundedRequest(0), &params)?;
	let authority = Authority::current(owner, credential_bound)?;
	let result = cohort::renewal_fixed_b::run(
		params.profile.numeric(),
		params.operation,
		authority,
		admission,
	)
	.await?;
	let text = serde_json::to_string(&result)?;
	let wire = rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(&text)]);
	ensure!(
		serde_json::to_vec(&wire)?.len() <= 60 * 1024,
		"native fixed-B response cap"
	);
	Ok(text)
}

#[cfg(test)]
#[path = "rea_model_session_renewal_fixed_b_tests.rs"]
mod tests;
