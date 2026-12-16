// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Verify the actual server router registration and its typed public contract.
#[test]
fn wsp_model_registered_with_versioned_research_contract() {
	let router = super::OctofsServer::tool_router();
	let tool = router
		.get("wsp_model")
		.expect("registered WSP ModelStore tool");
	assert!(super::RUNTIME_TOOL_NAMES.contains(&"wsp_model"));
	assert_eq!(
		tool.annotations.as_ref().and_then(|a| a.read_only_hint),
		Some(false)
	);
	assert_eq!(
		tool.input_schema.get("type"),
		Some(&serde_json::json!("object"))
	);
	let mut expected =
		serde_json::to_value(rmcp::schemars::schema_for!(crate::mcp::wsp_model::Request))
			.expect("unchanged derived tagged request schema");
	assert_eq!(
		expected["oneOf"]
			.as_array()
			.expect("four tagged operations")
			.len(),
		4
	);
	expected
		.as_object_mut()
		.expect("derived schema object")
		.insert("type".into(), serde_json::json!("object"));
	assert_eq!(
		tool.input_schema.as_ref(),
		expected.as_object().expect("only root type added")
	);
	let schema = serde_json::to_string(&tool.input_schema).expect("public input schema");
	for field in [
		"operation",
		"profile",
		"expected",
		"generation",
		"record_sha256",
		"revocation",
	] {
		assert!(schema.contains(field), "missing {field}");
	}
	assert!(!schema.contains("native_result"));
	assert!(!schema.contains("executable"));
}
