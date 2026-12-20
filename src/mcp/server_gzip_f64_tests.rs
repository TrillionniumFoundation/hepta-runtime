// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use serde_json::json;

#[test]
fn gzip_f64_mcp_registered_routes_are_runtime_only_and_preserve_effect_semantics() {
	let selected: Vec<_> = OctofsServer::tool_router()
		.list_all()
		.into_iter()
		.filter(|t| super::super::weight_gzip_tools::TOOLS.contains(&t.name.as_ref()))
		.map(|t| serde_json::to_value(t).unwrap())
		.collect();
	assert_eq!(selected.len(), 4);
	for t in selected {
		let name = t["name"].as_str().unwrap();
		assert!(RUNTIME_TOOL_NAMES.contains(&name));
		assert_eq!(t["inputSchema"]["additionalProperties"], false);
		assert_eq!(
			t["annotations"]["readOnlyHint"],
			name == "weight_gzip_f64_subject"
		);
		assert_eq!(t["annotations"]["idempotentHint"], true);
		assert_eq!(t["annotations"]["openWorldHint"], false);
		let p = t["inputSchema"]["properties"].as_object().unwrap();
		for forbidden in [
			"kernel_path",
			"compiler",
			"profile_path",
			"profile_sha256",
			"backend",
			"state_dir",
		] {
			assert!(!p.contains_key(forbidden), "{name}: {forbidden}");
		}
	}
}

#[tokio::test]
async fn gzip_f64_mcp_disabled_handlers_never_enter_the_original_owner() {
	assert!(!super::super::weight_gzip_tools::enabled());
	let root = tempfile::tempdir().unwrap();
	let server = OctofsServer::with_root(root.path().to_path_buf());
	let patch = json!({"request_id":"1".repeat(64),"source_path":"/research/a.gz","target_path":"/research/b.gz",
		"expected_source_sha256":"2".repeat(64),"expected_target_sha256":"3".repeat(64),
		"expected_source_head_sha256":"4".repeat(64),"expected_target_head_sha256":"5".repeat(64),
		"problem_sha256":"6".repeat(64),"protocol_sha256":"7".repeat(64),
		"squared_q_step":{"numerator_hex":"1","denominator_hex":"1"}});
	let artifact = format!("wg64_{}", "8".repeat(64));
	let results=[
		server.weight_gzip_f64_patch(Parameters(serde_json::from_value(patch).unwrap())).await,
		server.weight_gzip_f64_subject(Parameters(serde_json::from_value(json!({"artifact_id":artifact})).unwrap())).await,
		server.weight_gzip_f64_restore(Parameters(serde_json::from_value(json!({"request_id":"9".repeat(64),"artifact_id":artifact})).unwrap())).await,
		server.weight_gzip_f64_validate(Parameters(serde_json::from_value(json!({"request_id":"a".repeat(64),"artifact_id":artifact,"gate":{"kind":"head_identity","expected_head_sha256":"b".repeat(64)}})).unwrap())).await,
	];
	for r in results {
		assert!(r.unwrap_err().contains("disabled"));
	}
	assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}
