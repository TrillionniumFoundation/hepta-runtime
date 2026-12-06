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
//! Literal policy-selection, exact-word framing and admission controls.

use super::*;
use crate::mcp::weight_semantic::core::Trace;

#[test]
fn policy_uses_legal_scores_and_first_tie_in_fixed_action_order() {
	let scores = [0., 0.25, 0.25, 100., -0.5, 0.5];
	assert_eq!(
		actual_action(&scores, &[true, true, true, false, true, false]).unwrap(),
		1
	);
	assert_eq!(
		actual_action(&scores, &[false, false, true, false, false, false]).unwrap(),
		2
	);
}

#[test]
fn signed_zero_tie_retains_first_legal_and_words_are_not_collapsed() {
	let scores = [-0.0, 0.0, -1., -1., -1., -1.];
	assert_eq!(actual_action(&scores, &[true; 6]).unwrap(), 0);
	assert_eq!(
		word_hex(&[(-0.0_f64).to_bits(), 0.0_f64.to_bits(), 1.0_f64.to_bits()]),
		"00000000000000800000000000000000000000000000f03f"
	);
}

#[test]
fn nonfinite_scores_and_empty_legal_mask_are_rejected() {
	assert!(actual_action(&[0.; 6], &[false; 6]).is_err());
	let mut scores = [0.; 6];
	scores[3] = f64::NAN;
	assert!(actual_action(&scores, &[true, true, true, false, true, true]).is_err());
	scores[3] = f64::INFINITY;
	assert!(actual_action(&scores, &[true; 6]).is_err());
}

fn request() -> ReplayParams {
	ReplayParams {
		profile: PROFILE.into(),
		checkpoint_json: "{}".into(),
		expected_checkpoint_sha256: sha(b"{}"),
		public_json: "{}".into(),
		expected_public_sha256: sha(b"{}"),
		traces: vec![Trace {
			source_row: 0,
			steps: vec![],
		}],
	}
}

#[test]
fn expired_deadline_is_not_renewed_before_admission() {
	assert!(
		inspect_until(&request(), Instant::now() - Duration::from_secs(1))
			.unwrap_err()
			.to_string()
			.contains("deadline expired before admission")
	);
}

#[test]
fn caller_cannot_supply_features_masks_or_teacher_rows() {
	let mut value = serde_json::to_value(request()).unwrap();
	for name in [
		"hidden",
		"legal",
		"teacher_q",
		"actual_policy_action",
		"external_cost",
	] {
		value
			.as_object_mut()
			.unwrap()
			.insert(name.into(), serde_json::json!([0]));
		assert!(serde_json::from_value::<ReplayParams>(value.clone()).is_err());
		value.as_object_mut().unwrap().remove(name);
	}
}

#[test]
fn duplicate_trace_ids_reject_before_checkpoint_construction() {
	let mut params = request();
	params.traces.push(params.traces[0].clone());
	assert!(
		inspect_until(&params, Instant::now() + Duration::from_secs(1))
			.unwrap_err()
			.to_string()
			.contains("duplicate policy inspection source row")
	);
}

#[test]
fn wrong_input_digest_rejects_before_checkpoint_construction() {
	let mut params = request();
	params.expected_checkpoint_sha256 = "0".repeat(64);
	assert!(
		inspect_until(&params, Instant::now() + Duration::from_secs(1))
			.unwrap_err()
			.to_string()
			.contains("input digest mismatch")
	);
}

#[test]
fn excessive_trace_steps_reject_before_model_parsing_or_serialization() {
	let mut params = request();
	params.traces[0].steps = vec![
		crate::mcp::weight_semantic::core::Step {
			action: 1,
			completion: None
		};
		7
	];
	assert!(
		inspect_until(&params, Instant::now() + Duration::from_secs(1))
			.unwrap_err()
			.to_string()
			.contains("trace exceeds six action boundaries")
	);
}

#[test]
fn checkpoint_schema_failure_does_not_echo_private_field_or_value() {
	let mut params = request();
	params.checkpoint_json = r#"{"private_field":"private_value"}"#.into();
	params.expected_checkpoint_sha256 = sha(params.checkpoint_json.as_bytes());
	assert_eq!(
		inspect_until(&params, Instant::now() + Duration::from_secs(1))
			.unwrap_err()
			.to_string(),
		"policy inspection checkpoint schema"
	);
}
