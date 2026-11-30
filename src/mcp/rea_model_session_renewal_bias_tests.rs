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
//! Wire refusal controls; caller proofs, objectives and candidates cannot create a native capability.
use super::*;
use serde_json::json;

#[test]
fn native_bias_wire_has_one_fixed_coordinate_and_no_caller_plan_or_weight_fields() {
	let base = json!({
		"profile":"renewal_gen0_read_bias_native_trial_v1",
		"operation":{"kind":"renewal_bias_roundtrip",
			"source":{"session_id":"rms1_example","capsule_sha256":"a".repeat(64)},
			"expected_attempt_id":"b".repeat(64)}
	});
	assert!(serde_json::from_value::<Params>(base.clone()).is_ok());
	for field in [
		"candidate",
		"action",
		"objective",
		"weights",
		"hidden",
		"scores",
		"upper",
		"proof",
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
	let mut wrong = base;
	wrong["profile"] = json!("renewal_q147_unverified_research_trial_v1");
	assert!(serde_json::from_value::<Params>(wrong).is_err());
}
