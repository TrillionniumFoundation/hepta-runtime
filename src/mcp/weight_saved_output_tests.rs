// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Discovery is bounded metadata; these tests do not execute a native image.

use super::*;

#[test]
fn source_identity_and_no_execution_boundary_are_explicit() {
	let response: Value =
		serde_json::from_str(&describe(DescribeParams::default()).unwrap()).unwrap();
	assert_eq!(response["status"], "DESCRIBED_NOT_EXECUTED");
	assert_eq!(response["native_invocations"], 0);
	assert_eq!(response["full_quality_established"], false);
	assert_eq!(response["automatic_adoption"], false);
	assert_eq!(response["production_eligible"], false);
	assert_eq!(
		response["current_provider_buffer_execution_available"],
		false
	);
	assert_eq!(response["current_host_qualification_established"], false);
	assert_eq!(response["kernel_source_utf8"], Value::Null);
	assert_eq!(response["contract"]["profile"], PROFILE);
	assert_eq!(response["contract"]["kernel"]["sha256"], KERNEL_SHA256);
	assert_eq!(response["contract"]["kernel"]["bytes"], 35464);
	assert_eq!(hex_digest(KERNEL_BYTES), KERNEL_SHA256);
}

#[test]
fn complete_source_is_optional_and_fits_the_response_budget() {
	let text = describe(DescribeParams {
		include_kernel_source: true,
	})
	.unwrap();
	assert!(text.len() < MAX_DESCRIPTION_BYTES);
	let response: Value = serde_json::from_str(&text).unwrap();
	assert_eq!(
		response["kernel_source_utf8"].as_str().unwrap().as_bytes(),
		KERNEL_BYTES
	);
	assert_eq!(
		response["contract"]["buffers"]["source_payload_bytes"],
		28800
	);
	assert_eq!(
		response["contract"]["buffers"]["output_payload_bytes"],
		30220
	);
	assert_eq!(
		response["contract"]["buffers"]["output_allocation_bytes"],
		30348
	);
	assert_eq!(
		response["contract"]["buffers"]["workspace_payload_bytes"],
		9988
	);
}

#[test]
fn descriptions_cannot_request_execution_or_override_identity() {
	for value in [
		json!({"execute": true}),
		json!({"image_sha256": "0".repeat(64)}),
		json!({"profile": "another-profile"}),
		json!({"include_kernel_source": "true"}),
	] {
		assert!(serde_json::from_value::<DescribeParams>(value).is_err());
	}
}
