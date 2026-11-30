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

//! Pure controller reply controls with manufactured byte buffers. These do not
//! run a model, authenticate an evaluator, or replace the separate HTTP qualification.
use super::*;
fn intent() -> Intent {
	Intent {
		schema: INTENT_SCHEMA.into(),
		receipt_id: format!("{ID_PREFIX}{}", core_json::sha(b"scalenet-controller-test")),
		owner_sha256: core_json::sha(b"owner"),
		policy_sha256: core_json::sha(b"policy"),
		request_id: "scalenet-controller-test".into(),
		source_path: "/manufactured-not-read".into(),
		request: pin(b"manufactured"),
		implementation: implementation(),
		planner_only: false,
	}
}
fn report() -> Value {
	let bytes = vec![0u8; 4_190_448];
	let sha = core_json::sha(&bytes);
	let gate = json!({
		"accepted":true,"kind":"external_bound_dev_metrics","actual_parent_binding_verified":true,
		"actual_candidate_binding_verified":true,"actual_layout_binding_verified":true,
		"strict_r10_gain":true,"mrr_nondecrease":true,"evaluation_recomputed_here":false,
		"evaluation_producer_authenticated_here":false,"evaluation_truth_verified_here":false,
		"rocm_forward_equivalence_verified_here":false,"full_network_forward_verified_here":false
	});
	let mut value = json!({
		"schema":"hepta.weight.native-transaction.v1","family":"scalenet_canonical_f32_center_heads3264",
		"source_modified":false,"production_eligible":false,"accepted":true,"outcome":"accepted_on_supplied_evidence",
		"anchor_budget_pass":null,"noneditable_complete_canonical_bytes_preserved":true,
		"actual_stored_editable_words_verified":true,"complete_state_bytes":4190448,"complete_tensor_count":30,
		"complete_model_numeric_leaves":1047612,"protected_model_numeric_leaves":1044348,"editable_words":3264
	});
	let evidence = json!({
		"external_evaluation_truth_requires_trusted_source_owner":true,"evaluation_recomputed_here":false,
		"evaluation_producer_authenticated_here":false,"evaluation_truth_verified_here":false,
		"rocm_forward_equivalence_verified_here":false,"original_pt_decode_verified_here":false,
		"original_pt_pickle_metadata_preservation_claimed":false,
		"neural_forwards":0,"gradient_steps":0,"optimizer_steps":0,
		"layout_sha256":core_json::sha(b"manufactured layout"),
		"fixed_noneditable_model_semantics_sha256":core_json::sha(b"manufactured protected state"),
		"session_parent_sha256":sha,"candidate_sha256":sha,"final_sha256":sha,
		"final_checkpoint_hex":core_json::hex(&bytes),"gate":gate
	});
	value
		.as_object_mut()
		.unwrap()
		.extend(evidence.as_object().unwrap().clone());
	value
}
fn reply(intent: &Intent, report: Value) -> Value {
	let mut value = json!({"schema":"hepta.weight.native-program-reply.v1","ok":true,
        "correlation_id":intent.receipt_id,"request_sha256":intent.request.sha256,
        "core_source_binding_sha256":weight_program_worker::core_binding_sha(),
        "named_source_bindings":weight_program_worker::source_bindings(),
        "reported_limits":{"address_space_bytes":768*1024*1024_u64,"cpu_seconds":25,
            "file_size_bytes":MAX_REPORT,"open_files":64,"core_file_bytes":0},
        "post_read_guard_applied":true,"authorization_verified_here":false,"durable_receipt":false,
        "publication_performed":false,"production_eligible":false,"operation_report":report});
	value["complete_reply_payload_sha256"] =
		json!(core_json::sha(&serde_json::to_vec(&value).unwrap()));
	value
}
#[test]
fn external_canonical_acceptance_requires_protection_and_honest_evidence_scope() {
	let intent = intent();
	let good = report();
	let (status, summary, bytes) = checked_reply(&reply(&intent, good.clone()), &intent).unwrap();
	assert_eq!(status, "ACCEPTED_ON_SUPPLIED_EVIDENCE");
	assert_eq!(bytes.unwrap().len(), 4190448);
	assert_eq!(summary["evaluation_recomputed_here"], false);
	for pointer in [
		"/noneditable_complete_canonical_bytes_preserved",
		"/gate/evaluation_producer_authenticated_here",
		"/gate/full_network_forward_verified_here",
		"/original_pt_decode_verified_here",
	] {
		let mut bad = good.clone();
		*bad.pointer_mut(pointer).unwrap() = Value::Null;
		assert!(
			checked_reply(&reply(&intent, bad), &intent).is_err(),
			"{pointer}"
		);
	}
}
#[test]
fn canonical_refusal_requires_entire_parent_and_exact_family_extent() {
	let intent = intent();
	let mut rejected = report();
	rejected["accepted"] = json!(false);
	rejected["outcome"] = json!("rejected_and_restored");
	rejected["rollback_words_verified"] = json!(true);
	rejected["rollback_complete_source_bytes_verified"] = json!(true);
	rejected["gate"] = Value::Null;
	let (status, _, bytes) = checked_reply(&reply(&intent, rejected.clone()), &intent).unwrap();
	assert_eq!(status, "REJECTED_AND_RESTORED");
	assert_eq!(bytes.unwrap().len(), 4190448);
	rejected["complete_model_numeric_leaves"] = json!(1047611);
	assert!(checked_reply(&reply(&intent, rejected), &intent).is_err());
}
#[test]
fn new_external_family_does_not_waive_legacy_anchor_budget() {
	let intent = intent();
	let bytes = b"explicit non-model legacy controller fixture";
	let sha = core_json::sha(bytes);
	let value = json!({"schema":"hepta.weight.native-transaction.v1","family":"safetensors_f32",
        "source_modified":false,"production_eligible":false,"accepted":true,"outcome":"accepted_on_supplied_evidence",
        "anchor_budget_pass":false,"candidate_sha256":sha,"final_sha256":sha,
        "final_checkpoint_hex":core_json::hex(bytes),"gate":{"accepted":true}});
	assert!(checked_reply(&reply(&intent, value), &intent).is_err());
}
