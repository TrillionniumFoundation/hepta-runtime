// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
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

//! Pure controller consistency tests with explicit non-model fixture bytes.
//! These do not execute the native kernel or establish scientific correctness.
use super::*;

fn fixture_intent() -> Intent {
	Intent {
		schema: INTENT_SCHEMA.into(),
		receipt_id: format!("{ID_PREFIX}{}", core_json::sha(b"full-family-test")),
		owner_sha256: core_json::sha(b"test owner"),
		policy_sha256: core_json::sha(b"test policy"),
		request_id: "full-family-test".into(),
		source_path: "/explicit-test-fixture-not-read".into(),
		request: pin(b"explicit controller test request"),
		implementation: implementation(),
		planner_only: false,
	}
}

fn accepted_fixture() -> Value {
	let bytes = b"controller full-family fixture; not a real checkpoint";
	let sha = core_json::sha(bytes);
	json!({
		"schema":"hepta.weight.native-transaction.v1",
		"family":"hepta_neuron_f64_charge_column_and_head",
		"source_modified":false,"production_eligible":false,
		"accepted":true,"outcome":"accepted_on_supplied_evidence",
		"anchor_budget_pass":true,"head_budget_pass":true,"structure_budget_pass":true,
		"noneditable_complete_model_semantics_preserved":true,
		"candidate_sha256":sha,"final_sha256":sha,
		"final_checkpoint_hex":core_json::hex(bytes),
		"gate":{
			"accepted":true,
			"full_network_forward_verified_here":true,
			"hidden_forward_verified_here":true,
			"candidate_actions_from_native_candidate_model":true,
			"hidden_origin_external":false,
			"feature_origin_verified_here":false
		}
	})
}

fn reply(intent: &Intent, report: Value) -> Value {
	let mut result = json!({
		"schema":"hepta.weight.native-program-reply.v1","ok":true,
		"correlation_id":intent.receipt_id,
		"request_sha256":intent.request.sha256,
		"core_source_binding_sha256":weight_program_worker::core_binding_sha(),
		"named_source_bindings":weight_program_worker::source_bindings(),
		"reported_limits":{
			"address_space_bytes":768*1024*1024_u64,"cpu_seconds":25,
			"file_size_bytes":MAX_REPORT,"open_files":64,"core_file_bytes":0
		},
		"post_read_guard_applied":true,"authorization_verified_here":false,
		"durable_receipt":false,"publication_performed":false,
		"production_eligible":false,"operation_report":report
	});
	result["complete_reply_payload_sha256"] =
		json!(core_json::sha(&serde_json::to_vec(&result).unwrap()));
	result
}

#[test]
fn full_family_requires_both_budgets_complete_protection_and_native_hidden() {
	let intent = fixture_intent();
	let accepted = accepted_fixture();
	let (status, _, bytes) = checked_reply(&reply(&intent, accepted.clone()), &intent).unwrap();
	assert_eq!(status, "ACCEPTED_ON_SUPPLIED_EVIDENCE");
	assert_eq!(
		bytes.unwrap(),
		b"controller full-family fixture; not a real checkpoint"
	);
	for path in [
		"/head_budget_pass",
		"/structure_budget_pass",
		"/noneditable_complete_model_semantics_preserved",
		"/gate/full_network_forward_verified_here",
		"/gate/hidden_forward_verified_here",
		"/gate/candidate_actions_from_native_candidate_model",
		"/gate/hidden_origin_external",
		"/gate/feature_origin_verified_here",
	] {
		let mut broken = accepted.clone();
		*broken.pointer_mut(path).unwrap() = Value::Null;
		assert!(
			checked_reply(&reply(&intent, broken), &intent).is_err(),
			"{path}"
		);
	}
}

#[test]
fn full_family_reject_restores_whole_artifact_without_claiming_forward() {
	let intent = fixture_intent();
	let bytes = b"complete parent fixture including protected metadata";
	let sha = core_json::sha(bytes);
	let rejected = json!({
		"schema":"hepta.weight.native-transaction.v1",
		"family":"hepta_neuron_f64_charge_column_and_head",
		"source_modified":false,"production_eligible":false,
		"accepted":false,"outcome":"rejected_and_restored",
		"session_parent_sha256":sha,"final_sha256":sha,
		"final_checkpoint_hex":core_json::hex(bytes),
		"rollback_words_verified":true,
		"rollback_complete_source_bytes_verified":true,
		"gate":Value::Null
	});
	let (status, _, output) = checked_reply(&reply(&intent, rejected.clone()), &intent).unwrap();
	assert_eq!(status, "REJECTED_AND_RESTORED");
	assert_eq!(output.unwrap(), bytes);
	let mut detached = rejected;
	detached["session_parent_sha256"] = json!(core_json::sha(b"other"));
	assert!(checked_reply(&reply(&intent, detached), &intent).is_err());
}

#[test]
fn existing_f32_acceptance_does_not_acquire_new_family_preconditions() {
	let intent = fixture_intent();
	let mut report = accepted_fixture();
	report["family"] = json!("safetensors_f32");
	report.as_object_mut().unwrap().remove("head_budget_pass");
	report
		.as_object_mut()
		.unwrap()
		.remove("structure_budget_pass");
	report
		.as_object_mut()
		.unwrap()
		.remove("noneditable_complete_model_semantics_preserved");
	report["gate"] = json!({"accepted":true});
	assert!(checked_reply(&reply(&intent, report), &intent).is_ok());
}
