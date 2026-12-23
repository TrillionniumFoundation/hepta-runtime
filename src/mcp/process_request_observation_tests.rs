// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! The new observation route is a separate contract, never a historical repin.

use super::*;
use serde_json::{json, Value};

fn observation_tool() -> rmcp::model::Tool {
	OctofsServer::tool_router()
		.list_all()
		.into_iter()
		.find(|tool| tool.name == "process_observe_request")
		.expect("registered original-request observation route")
}

fn served(tool: rmcp::model::Tool) -> Value {
	let mut schema = tool.input_schema.as_ref().clone();
	for value in schema.values_mut() {
		strip_null_variants(value);
	}
	strip_generator_noise(&mut schema);
	let mut value = serde_json::to_value(tool).unwrap();
	value["inputSchema"] = Value::Object(schema);
	value
}

#[test]
fn observation_route_is_readonly_runtime_only_and_has_no_execution_annotations() {
	let tool = observation_tool();
	assert!(RUNTIME_TOOL_NAMES.contains(&"process_observe_request"));
	let hints = tool.annotations.as_ref().unwrap();
	assert_eq!(hints.read_only_hint, Some(true));
	assert_eq!(hints.destructive_hint, Some(false));
	assert_eq!(hints.idempotent_hint, Some(true));
	assert_eq!(hints.open_world_hint, Some(true));
}

#[test]
fn observation_reuses_the_complete_original_process_start_input_schema() {
	let observer = observation_tool();
	let start = OctofsServer::tool_router()
		.list_all()
		.into_iter()
		.find(|tool| tool.name == "process_start")
		.unwrap();
	assert_eq!(observer.input_schema, start.input_schema);
	let wire = served(observer);
	let required = wire["inputSchema"]["required"].as_array().unwrap();
	for name in ["host", "executable", "idempotency_key"] {
		assert!(required.contains(&json!(name)));
	}
	let properties = wire["inputSchema"]["properties"].as_object().unwrap();
	for name in [
		"host",
		"executable",
		"args",
		"cwd",
		"env",
		"stdin",
		"timeout_seconds",
		"idempotency_key",
		"nice",
		"cpu_quota_percent",
		"memory_max_bytes",
	] {
		assert!(
			properties.contains_key(name),
			"missing original binding field {name}"
		);
	}
	assert_eq!(properties.len(), 11);
	assert_eq!(wire["inputSchema"]["additionalProperties"], false);
}

#[test]
fn the_single_route_contract_matches_current_generated_mcp_metadata() {
	let contract: Value = serde_json::from_slice(include_bytes!(
		"../../deploy/contracts/hepta-process-request-observation-v1.json"
	))
	.unwrap();
	assert_eq!(contract["schema"], "hepta-native-tool-contract-v1");
	assert_eq!(contract["tool_count"], 1);
	let tools = contract["tools"].as_array().unwrap();
	assert_eq!(tools.len(), 1);
	let expected = &tools[0];
	let generated = served(observation_tool());
	for key in [
		"name",
		"title",
		"description",
		"inputSchema",
		"outputSchema",
	] {
		assert_eq!(generated[key], expected[key], "{key}");
	}
	for key in [
		"readOnlyHint",
		"destructiveHint",
		"idempotentHint",
		"openWorldHint",
	] {
		assert_eq!(
			generated["annotations"][key], expected["annotations"][key],
			"{key}"
		);
	}
}

#[test]
fn key_only_or_unknown_fields_cannot_deserialize_into_an_observation_request() {
	assert!(
		serde_json::from_value::<runtime::jobs::ProcessStartParams>(json!({
			"host": "fixture", "idempotency_key": "key-only"
		}))
		.is_err()
	);
	assert!(
		serde_json::from_value::<runtime::jobs::ProcessStartParams>(json!({
			"host": "fixture", "executable": "/bin/true", "idempotency_key": "original",
			"repair": true
		}))
		.is_err()
	);
	assert!(
		serde_json::from_value::<runtime::jobs::ProcessStartParams>(json!({
			"host": "fixture", "executable": "/bin/true", "idempotency_key": "original",
			"observation_timeout_seconds": 600
		}))
		.is_err()
	);
}
