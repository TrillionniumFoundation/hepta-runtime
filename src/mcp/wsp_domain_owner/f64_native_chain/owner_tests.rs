// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! No-submit controls, including durable pre-launch ambiguity.
use super::*;
fn call() -> (Call, Spec) {
	let namespace = "wsp-f64-native-chain-test";
	let spec = Spec {
		schema: "wsp-f64-single-native-call.v1".into(),
		ordinal: "1".into(),
		kind: "patch".into(),
		claim_directory: "/private/task/claim_01".into(),
		python_image_sha256: "869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
			.into(),
		worker_sha256: "1".repeat(64),
		image_path: "/private/image.so".into(),
		image_pin: Pin {
			bytes: 27632,
			sha256: packet::PATCH_SHA.into(),
		},
		input0_hex: "00".repeat(1568),
		input1_hex: "01".repeat(24),
		output_bytes: "1568".into(),
		context_path: None,
	};
	let request:ProcessStartParams=serde_json::from_value(serde_json::json!({
		"host":"rog","executable":"/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12",
		"args":["-I","-B","-u","/private/task/worker.py","/private/task/call_01.json","2".repeat(64)],
		"cwd":"/private/task","env":{"OPENBLAS_NUM_THREADS":"1","OMP_NUM_THREADS":"1","MKL_NUM_THREADS":"1"},
		"stdin":null,"timeout_seconds":12,"idempotency_key":format!("{namespace}-1"),
		"nice":null,"cpu_quota_percent":100,"memory_max_bytes":268435456})).unwrap();
	(
		Call {
			request,
			spec: File {
				path: "/different/controller/call_01.json".into(),
				pin: Pin {
					bytes: 1,
					sha256: "2".repeat(64),
				},
			},
			context: None,
		},
		spec,
	)
}
#[test]
fn explicit_remote_mapping_is_bounded() {
	let (c, s) = call();
	validate_request(&c, &s, 0, "wsp-f64-native-chain-test").unwrap();
	assert_eq!(
		jobs::request_digest(&c.request).unwrap(),
		"e280635f65dc5b5a74cd655d60c221e64ba45856a027873c98d5bfeb66d9e21d"
	);
}
#[test]
fn changed_key_or_timeout_cannot_be_used() {
	let (mut c, s) = call();
	c.request.timeout_seconds = Some(120);
	assert!(validate_request(&c, &s, 0, "wsp-f64-native-chain-test").is_err());
	c.request.timeout_seconds = Some(12);
	c.request.idempotency_key = Some("replacement".into());
	assert!(validate_request(&c, &s, 0, "wsp-f64-native-chain-test").is_err());
}
#[tokio::test]
async fn preexisting_intent_never_calls_native_start() {
	let (c, _) = call();
	let t = tempfile::tempdir().unwrap();
	let root = t.path().join("claim");
	let _lock = journal::lock(&root).await.unwrap();
	let raw = serde_json::to_vec(&c.request).unwrap();
	journal::retain(&root, "REQUEST.original.json", &raw, 65536)
		.await
		.unwrap();
	// No Runtime config exists in this test. Any accidental start would create
	// START_RESPONSE or fail; the only legal path is the early observe-only return.
	start_or_original(&c, &root).await.unwrap();
	assert!(!journal::exists(&root.join("START_RESPONSE.original"))
		.await
		.unwrap());
	assert_eq!(
		journal::read(&root.join("REQUEST.original.json"), 65536)
			.await
			.unwrap(),
		raw
	);
}
#[tokio::test]
async fn different_original_intent_is_not_resubmitted() {
	let (c, _) = call();
	let t = tempfile::tempdir().unwrap();
	let root = t.path().join("claim");
	let _lock = journal::lock(&root).await.unwrap();
	journal::retain(&root, "REQUEST.original.json", b"{}", 65536)
		.await
		.unwrap();
	assert!(start_or_original(&c, &root).await.is_err());
	assert!(!journal::exists(&root.join("START_RESPONSE.original"))
		.await
		.unwrap());
}
