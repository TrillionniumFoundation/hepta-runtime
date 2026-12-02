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
//! Typed fixed-B attainment evidence joins the unchanged whole-original compensation core.
use super::{digest, model, Authority};
use crate::mcp::{weight_renewal_fixed_b_compile as compiler, weight_renewal_q147 as bytes};
use anyhow::{ensure, Result};
use serde_json::{json, Value};

pub(super) const SOURCE_SCHEMA: &str = "hepta.renewal.gen0-native-fixed-b-source.v1";

pub(super) fn validate_binding(intent: &model::TrialIntent) -> Result<()> {
	let source = &intent.original_source;
	let binding = &source["native_fixed_b"];
	let proof = &binding["attainment"];
	let transform = &intent.byte_transform;
	let profile = compiler::profile_for_method(&binding["method"])?;
	compiler::validate_retained_numeric(&binding["numeric_profile"], profile)?;
	ensure!(
		source["schema"] == SOURCE_SCHEMA
			&& binding["method"] == compiler::method(profile)
			&& binding["value_units"] == compiler::VALUE_UNITS
			&& binding["cohort_worlds"] == 1
			&& binding["gen_list_index"] == 0
			&& binding["relative_q147_radius"] == "1/2"
			&& binding["native_owned_execution"] == true
			&& binding["opaque_stored_feasible_and_attainment_consumed"] == true
			&& binding["owner_sha256"] == intent.authority["owner_sha256"]
			&& binding["policy_sha256"] == intent.authority["policy_sha256"]
			&& binding["candidate_gzip_sha256"] == transform["candidate_gzip_sha256"]
			&& binding["candidate_head196_f64_le_sha256"]
				== transform["candidate_head196_f64_le_sha256"]
			&& proof["profile"] == "hepta.renewal.stored-canonical-initial-attainment.v1"
			&& proof["attains_bound_fixed_b_initial_upper"] == true
			&& proof["exact_values_for_represented_native_graph"] == true
			&& proof["initial_node"] == 0
			&& proof["candidate_head196_f64_le_sha256"]
				== transform["candidate_head196_f64_le_sha256"]
			&& proof["parent_head196_f64_le_sha256"] == transform["parent_head196_f64_le_sha256"]
			&& proof["checkpoint_json_sha256"] == binding["original_checkpoint_json_sha256"]
			&& proof["public_law_sha256"] == binding["public_json_sha256"],
		"fixed-B typed source/candidate/initial-attainment commitment differs"
	);
	for field in [
		"certificate_sha256",
		"native_execution_record_sha256",
		"original_checkpoint_json_sha256",
		"public_json_sha256",
		"bridge_algorithm_source_sha256",
	] {
		ensure!(
			binding[field]
				.as_str()
				.is_some_and(crate::mcp::weight_config::valid_sha256),
			"complete fixed-B commitment"
		);
	}
	for field in [
		"caller_certificate_accepted",
		"native_verified_plan_consumed",
		"original_numpy_parity_verified",
		"independent_quality_verified",
		"global_q147_minimum_edit_proved",
		"global_ndu_optimum_proved",
		"production_adoption",
	] {
		ensure!(
			binding[field] == false,
			"fixed-B evidence cannot promote unrelated authority or optimality"
		);
	}
	for field in [
		"all_states_optimality_proved",
		"global_q147_minimum_edit_proved",
		"global_ndu_optimum_proved",
		"original_numpy_parity_authenticated",
		"actual_quality_or_fresh_data_measured",
		"model_write_authority_granted",
		"production_adoption_eligible",
	] {
		ensure!(proof[field] == false, "initial certificate scope differs");
	}
	Ok(())
}

pub(super) fn prepare(
	candidate: compiler::OwnedCertifiedFixedBCandidate,
	authority: &Authority,
) -> Result<model::Prepared> {
	let start = std::time::Instant::now();
	ensure!(
		candidate.source().owner_matches(authority.binding()),
		"fixed-B source owner differs"
	);
	let bridge = candidate.bytes();
	bridge.verify_materialization(bridge.candidate(), bridge.evidence())?;
	ensure!(
		bridge.parent() == candidate.source().original_gzip()
			&& bridge.head196_f64_le().len() == 196 * 8
			&& digest(candidate.evidence_bytes()) == bridge.evidence_sha256(),
		"complete internally certified bytes"
	);
	// Do not trust metadata as a write grant. Re-execute only the existing exact
	// byte/radius transform from the private typed final head, with no model calls.
	let prepared = bytes::prepare_research(
		bytes::authenticate_original(bridge.parent())?,
		&bridge.head196_f64_le()[..147 * 8],
	)?;
	ensure!(
		prepared.candidate() == bridge.candidate() && prepared.binding() == bridge.byte_relation(),
		"registered compensation core and internal bridge differ"
	);
	let certificate = bridge.evidence();
	let mut source = json!({"schema":SOURCE_SCHEMA,
	"original":candidate.source().receipt()["original"],
	"checkpoint_gzip_sha256":prepared.binding()["parent_gzip_sha256"],
	"candidate_q147_f64_le_sha256":prepared.binding()["candidate_q147_f64_le_sha256"],
	"native_fixed_b":{
		"method":compiler::method(bridge.profile()),"value_units":compiler::VALUE_UNITS,
		"cohort_worlds":1,"gen_list_index":0,"relative_q147_radius":"1/2",
		"owner_sha256":authority.binding()["owner_sha256"],
		"policy_sha256":authority.binding()["policy_sha256"],
		"native_owned_execution":true,"opaque_stored_feasible_and_attainment_consumed":true,
		"certificate_sha256":bridge.evidence_sha256(),
		"native_execution_record_sha256":digest(&serde_json::to_vec(candidate.report())?),
		"original_checkpoint_json_sha256":digest(candidate.source().checkpoint_json().as_bytes()),
		"public_json_sha256":digest(candidate.source().public_json().as_bytes()),
		"bridge_algorithm_source_sha256":certificate["bridge_algorithm_source_sha256"],
		"candidate_head196_f64_le_sha256":prepared.binding()["candidate_head196_f64_le_sha256"],
		"candidate_gzip_sha256":prepared.binding()["candidate_gzip_sha256"],
		"attainment":certificate["attainment"],
		"caller_certificate_accepted":false,"native_verified_plan_consumed":false,
		"original_numpy_parity_verified":false,"independent_quality_verified":false,
		"global_q147_minimum_edit_proved":false,"global_ndu_optimum_proved":false,
		"production_adoption":false
	}});
	if bridge.profile() == compiler::NumericProfile::FusedTanhExp235V2 {
		source["native_fixed_b"]["numeric_profile"] = certificate["numeric_profile"].clone();
	}
	let intent = model::TrialIntent {
		schema: "hepta.renewal.q147.research-trial-intent.v1".into(),
		authority: authority.binding().clone(),
		original_source: source,
		byte_transform: prepared.binding().clone(),
	};
	intent.validate(authority)?;
	ensure!(
		bytes::verify_inverse(
			prepared.parent(),
			prepared.candidate(),
			&intent.byte_transform
		)? == prepared.parent(),
		"fixed-B preflight original inverse differs"
	);
	Ok(model::Prepared {
		intent,
		parent: prepared.parent().to_vec(),
		candidate: prepared.candidate().to_vec(),
		seconds: start.elapsed().as_secs_f64(),
	})
}

/// This validation is retained metadata checking, never regeneration of a lost proof.
pub(super) fn binding(intent: &model::TrialIntent) -> &Value {
	&intent.original_source["native_fixed_b"]
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_artifact_renewal_fixed_b_model_tests.rs"]
mod tests;
