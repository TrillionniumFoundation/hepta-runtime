// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real socket framing refuses mismatched, incomplete and oversized replies.
use super::*;

fn frame(bytes: &[u8]) -> Vec<u8> {
	let mut result = (bytes.len() as u32).to_be_bytes().to_vec();
	result.extend_from_slice(bytes);
	result
}

async fn receive(bytes: Vec<u8>) -> Result<Vec<u8>> {
	let (mut parent, mut child) = UnixStream::pair().unwrap();
	let sender = tokio::spawn(async move {
		let _ = child.write_all(&bytes).await;
		let _ = child.shutdown().await;
	});
	let result = tokio::time::timeout(
		std::time::Duration::from_secs(2),
		receive_reply(&mut parent, &"a".repeat(64), b"original-input", 12),
	)
	.await
	.unwrap();
	drop(parent);
	sender.await.unwrap();
	result
}

fn header() -> Reply {
	Reply {
		version: 1,
		nonce: "a".repeat(64),
		request_sha256: hash(b"original-input"),
		pid: 12,
		payload_bytes: 7,
		payload_sha256: hash(b"payload"),
		error: None,
	}
}

#[tokio::test]
async fn exact_complete_reply_returns_original_payload_only() {
	let mut bytes = frame(&serde_json::to_vec(&header()).unwrap());
	bytes.extend(frame(b"payload"));
	assert_eq!(receive(bytes).await.unwrap(), b"payload");
}

#[tokio::test]
async fn binding_schema_digest_and_eof_failures_never_return_partial_payloads() {
	for case in [
		"nonce",
		"pid",
		"request",
		"version",
		"digest",
		"length",
		"extra_header",
		"extra_payload",
		"truncated",
		"cap",
	] {
		let mut reply = header();
		match case {
			"nonce" => reply.nonce = "b".repeat(64),
			"pid" => reply.pid = 13,
			"request" => reply.request_sha256 = hash(b"another-input"),
			"version" => reply.version = 2,
			"digest" => reply.payload_sha256 = "0".repeat(64),
			"length" => reply.payload_bytes = 6,
			"cap" => reply.payload_bytes = PAYLOAD_LIMIT + 1,
			_ => {}
		}
		let mut value = serde_json::to_value(reply).unwrap();
		if case == "extra_header" {
			value["unexpected"] = serde_json::json!(true);
		}
		let mut bytes = frame(&serde_json::to_vec(&value).unwrap());
		bytes.extend(frame(b"payload"));
		if case == "extra_payload" {
			bytes.push(0);
		}
		if case == "truncated" {
			bytes.pop();
		}
		assert!(receive(bytes).await.is_err(), "accepted {case}");
	}
}

#[tokio::test]
async fn oversized_declared_frame_and_missing_frame_are_refused_before_allocation() {
	assert!(receive(((HEADER_LIMIT + 1) as u32).to_be_bytes().to_vec())
		.await
		.is_err());
	assert!(receive(vec![0, 0, 0]).await.is_err());
}
