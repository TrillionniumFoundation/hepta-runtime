// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Request parsing must fail closed before reaching any artifact owner.
use super::*;

#[test]
fn duplicated_or_ambiguous_requests_are_rejected_before_owner_access() {
	let pin = "0".repeat(64);
	let valid = format!(
		r#"{{"expected_implementation_sha256":"{pin}","operation":{{"kind":"inspect","path":"/private/model.safetensors","expected_sha256":"{pin}"}}}}"#
	);
	assert!(serde_json::from_str::<Request>(&valid).is_ok());
	let duplicate = valid.replacen("\"path\":", "\"path\":\"/first\",\"path\":", 1);
	assert!(serde_json::from_str::<Request>(&duplicate).is_err());
	let unknown = valid.replacen("\"path\":", "\"unknown\":1,\"path\":", 1);
	assert!(serde_json::from_str::<Request>(&unknown).is_err());
	let wrong_kind = valid.replace("\"inspect\"", "\"unbounded_patch_loop\"");
	assert!(serde_json::from_str::<Request>(&wrong_kind).is_err());
}

#[test]
fn a_roundtrip_contains_only_one_typed_tensor_patch() {
	let request = json!({
		"expected_implementation_sha256":"0".repeat(64),
		"operation":{"kind":"roundtrip","params":{
			"path":"/private/model.safetensors",
			"expected_sha256":"0".repeat(64),
			"tensor_name":"model.act_head.2.B",
			"edits":[{"index":0,"expected_hex":"0000803f","replacement_hex":"0100803f"}]
		}}
	});
	assert!(serde_json::from_value::<Request>(request.clone()).is_ok());
	let mut unknown = request;
	unknown["operation"]["params"]["second_tensor"] = json!("model.scorer.3.B");
	assert!(serde_json::from_value::<Request>(unknown).is_err());
}
