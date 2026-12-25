// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed wire-domain, authority and original request identity regressions.

use super::*;
use serde_json::json;

fn params() -> Value {
	json!({"domain":"pocket_six_f32_v1","binding_sha256":"a".repeat(64),
		"command":{"kind":"prepare","transaction_id":"candidate-1",
		"expected":{"head_sha256":"b".repeat(64),"control_word":"0"}}})
}

#[test]
fn generation_forwards_original_session_and_request_without_authority_fields() {
	let generation: GenerationParams = serde_json::from_value(params()).unwrap();
	let call = into_weight_call(WeightGenerationParams {
		session_id: "ws_0123456789abcdef01234567".into(),
		request_id: "generation-1".into(),
		generation,
	}).unwrap();
	assert_eq!(call.session_id, "ws_0123456789abcdef01234567");
	assert_eq!(call.request_id, "generation-1");
	assert_eq!(serde_json::to_value(call.op).unwrap(), "generation");
	assert_eq!(call.params, params());
}

#[test]
fn caller_cannot_supply_quality_native_facts_paths_or_unknown_fields() {
	for name in ["accepted", "authority", "worker", "path", "native_facts", "owner"] {
		let mut value = params();
		value[name] = json!(true);
		assert!(validate_params(&value).is_err(), "{name}");
		let mut nested = params();
		nested["command"][name] = json!(true);
		assert!(validate_params(&nested).is_err(), "nested {name}");
	}
}

#[test]
fn generation_word_is_exact_and_has_no_noncanonical_or_illegal_phase_encoding() {
	for word in ["01", "-1", "1.0", "1152921504606846976", "6", "18446744073709551616"] {
		let mut value = params();
		value["command"]["expected"]["control_word"] = json!(word);
		assert!(validate_params(&value).is_err(), "{word}");
	}
	let mut value = params();
	value["command"]["expected"]["control_word"] = json!(0);
	assert!(validate_params(&value).is_err());
}

#[test]
fn unknown_domain_and_unbounded_timeout_or_transaction_refuse_before_owner_call() {
	for (field, replacement) in [("domain", json!("arbitrary")),
		("binding_sha256", json!("A".repeat(64))), ("timeout_ms", json!(600_001))] {
		let mut value = params();value[field] = replacement;
		assert!(validate_params(&value).is_err());
	}
	let mut value = params();value["command"]["transaction_id"] = json!("../authority");
	assert!(validate_params(&value).is_err());
}
