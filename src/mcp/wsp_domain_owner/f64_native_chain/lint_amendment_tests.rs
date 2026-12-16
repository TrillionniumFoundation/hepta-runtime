// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! New lint-amendment controls only: no Runtime job, native image or model call.
use super::*;

#[test]
fn amended_gate_context_requires_fixed_protocol_before_any_native_call() {
	let request: ProcessStartParams = serde_json::from_value(serde_json::json!({
		"host": "rog",
		"executable": "/not-executed",
		"args": [],
		"env": {},
		"idempotency_key": "lint-amendment-no-launch"
	}))
	.unwrap();
	let call = Call {
		request,
		spec: File {
			path: "/not-read".into(),
			pin: Pin {
				bytes: 1,
				sha256: "1".repeat(64),
			},
		},
		context: None,
	};
	let spec = Spec {
		schema: "unused-pure-helper".into(),
		ordinal: "2".into(),
		kind: "gate".into(),
		claim_directory: "/not-created".into(),
		python_image_sha256: "1".repeat(64),
		worker_sha256: "2".repeat(64),
		image_path: "/not-loaded".into(),
		image_pin: Pin {
			bytes: 1,
			sha256: super::super::rollback::GATE_SHA.into(),
		},
		input0_hex: "00".repeat(1024),
		input1_hex: "00".repeat(2048),
		output_bytes: "1024".into(),
		context_path: None,
	};
	let mut context = serde_json::json!({
		"source_protocol_sha256": super::super::rollback::PROTOCOL,
		"controller_authority_sha256": "3".repeat(64),
		"ndu_authority_sha256": "4".repeat(64)
	});
	let raw = serde_json::to_vec(&context).unwrap();
	assert_eq!(
		expected(&call, &spec, &raw).unwrap().protocol_sha256,
		super::super::rollback::PROTOCOL
	);
	context["source_protocol_sha256"] = serde_json::json!("5".repeat(64));
	assert!(expected(&call, &spec, &serde_json::to_vec(&context).unwrap()).is_err());
}

#[tokio::test]
async fn amended_lock_preserves_preexisting_bytes() {
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path().join("claim");
	let guard = journal::lock(&root).await.unwrap();
	drop(guard);
	let lock_path = root.join("OWNER.lock");
	tokio::fs::write(&lock_path, b"retained-lock-marker")
		.await
		.unwrap();
	let guard = journal::lock(&root).await.unwrap();
	assert_eq!(
		tokio::fs::read(&lock_path).await.unwrap(),
		b"retained-lock-marker"
	);
	drop(guard);
}
