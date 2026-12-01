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
//! The registered fixed profile cannot accept caller scientific evidence or authority.
use super::*;
use serde_json::json;

#[test]
fn fixed_b_registration_wire_rejects_caller_proposal_proof_and_old_profile() {
	let base = json!({"profile":"renewal_gen0_fixed_b147_native_trial_v1",
        "operation":{"kind":"renewal_fixed_b_roundtrip",
            "source":{"session_id":"rms1_example","capsule_sha256":"a".repeat(64)},
            "expected_attempt_id":"b".repeat(64)}});
	assert!(matches!(
		serde_json::from_value::<super::super::SessionWeightRequest>(base.clone()).unwrap(),
		super::super::SessionWeightRequest::RenewalNativeFixedB(_)
	));
	for field in [
		"candidate",
		"action",
		"objective",
		"weights",
		"hidden",
		"scores",
		"upper",
		"proof",
		"matrix",
		"rhs",
		"owner",
		"state",
		"path",
		"executable",
		"native_verified_plan",
	] {
		let mut changed = base.clone();
		changed["operation"][field] = json!(true);
		assert!(
			serde_json::from_value::<Params>(changed).is_err(),
			"{field}"
		);
	}
	let mut wrong = base.clone();
	wrong["profile"] = json!("renewal_gen0_read_bias_native_trial_v1");
	assert!(serde_json::from_value::<Params>(wrong).is_err());
	let mut wrong = base;
	wrong["operation"]["source"]["owner"] = json!("forged");
	assert!(serde_json::from_value::<Params>(wrong).is_err());
}

#[test]
fn exp235_optin_wire_and_semantic_budget_are_separate_and_no_auto_retry() {
	use crate::mcp::rea_model::session::weight::renewal_source::Source;
	use crate::mcp::weight_renewal_fixed_b_compile as compiler;
	use std::time::Instant;
	let value = json!({"profile":"renewal_gen0_fixed_b147_fused_tanh_exp235_trial_v2",
		"operation":{"kind":"renewal_fixed_b_roundtrip",
			"source":{"session_id":"rms1_example","capsule_sha256":"a".repeat(64)},
			"expected_attempt_id":"b".repeat(64)}});
	let parsed: Params = serde_json::from_value(value.clone()).unwrap();
	assert_eq!(
		parsed.profile.numeric(),
		compiler::NumericProfile::FusedTanhExp235V2
	);
	assert!(matches!(
		serde_json::from_value::<super::super::SessionWeightRequest>(value.clone()).unwrap(),
		super::super::SessionWeightRequest::RenewalNativeFixedB(_)
	));
	let source =
		Source::fixture(&json!({"owner_sha256":"a".repeat(64),"policy_sha256":"b".repeat(64)}));
	let old = compiler::semantic(&source).unwrap();
	assert_eq!(
		old,
		compiler::semantic_with_profile(&source, compiler::NumericProfile::LegacyV1).unwrap()
	);
	let new = compiler::semantic_with_profile(&source, compiler::NumericProfile::FusedTanhExp235V2)
		.unwrap();
	assert_ne!(
		serde_json::to_vec(&old).unwrap(),
		serde_json::to_vec(&new).unwrap()
	);
	assert_eq!(old["method"], compiler::METHOD);
	assert_eq!(
		new["method"],
		compiler::method(compiler::NumericProfile::FusedTanhExp235V2)
	);
	assert_eq!(new["automatic_retry"], false);
	assert!(new.get("numeric_math_source_sha256").is_none());
	let expired = compiler::compile_with_profile(
		source,
		Instant::now(),
		compiler::NumericProfile::FusedTanhExp235V2,
	);
	assert!(expired.candidate.is_none());
	assert_eq!(expired.report["work"]["attempted"], false);
	assert_eq!(expired.report["work"]["counts"], json!({}));
	assert_eq!(expired.report["method"], new["method"]);
	for field in ["candidate", "hidden", "scores", "matrix", "proof", "owner"] {
		let mut altered = value.clone();
		altered["operation"][field] = json!(true);
		assert!(serde_json::from_value::<Params>(altered).is_err());
	}
	let mut omitted = value;
	omitted.as_object_mut().unwrap().remove("profile");
	assert!(serde_json::from_value::<Params>(omitted).is_err());
}
