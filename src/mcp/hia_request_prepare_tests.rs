// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Preserve native filter input bytes, read position and immutable seals.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

#[tokio::test]
async fn native_filter_input_is_rewound_and_immutable_after_blocking_preparation() {
	let frame = b"native\0filter\xffframe\n";
	let input = tokio::task::spawn_blocking(move || {
		hia_helper_process::sealed(c"hia-worker-identity-frame", frame, false)
	})
	.await
	.unwrap()
	.unwrap();
	let mut input = tokio::fs::File::from_std(input);
	let mut retained = Vec::new();
	input.read_to_end(&mut retained).await.unwrap();
	assert_eq!(&retained[..], &frame[..]);
	let write = input.write_all(b"changed").await;
	let flush = input.flush().await;
	assert!(write.is_err() || flush.is_err());
}

#[test]
fn admission_message_transport_preserves_raw_utf8_for_native_scalar_selection() {
	let message = format!("x{}", "🚀".repeat(2048));
	let tool = "hia_resource_read_suffix";
	let frame = admission_failure_frame(tool, true, false, false, &[b'a'; 64], &message);
	assert_eq!(&frame[..8], b"HIAAFR01");
	assert_eq!(&frame[32..40], &(tool.len() as u64).to_le_bytes());
	assert_eq!(&frame[40..48], &17_u64.to_le_bytes());
	assert_eq!(&frame[48..56], &8192_u64.to_le_bytes());
	assert_eq!(&frame[120..137], &tool.as_bytes()[..17]);
	assert_eq!(&frame[137..], &message.as_bytes()[..8192]);
	assert!(std::str::from_utf8(&frame[137..]).is_err());
}

#[test]
fn admission_digest_receipts_reject_changed_extents_and_noncanonical_state() {
	let mut reply = Vec::from(&b"HIAAHO01"[..]);
	reply.extend_from_slice(&3_u64.to_le_bytes());
	reply.extend_from_slice(&7_u64.to_le_bytes());
	reply.extend_from_slice(&[0; 64]);
	reply.extend_from_slice(&[b'a'; 64]);
	assert_eq!(admission_hash_result(&reply, 3, 7).unwrap(), [0; 64]);
	assert!(admission_hash_result(&reply, 3, 8).is_err());
	assert!(admission_hash_result(&reply, 1, 7).is_err());
	assert!(admission_hash_result(&reply[..151], 3, 7).is_err());
	for (offset, value) in [(0, b'X'), (28, 1), (87, 1), (88, b'A'), (151, b'g')] {
		let mut malformed = reply.clone();
		malformed[offset] = value;
		assert!(admission_hash_result(&malformed, 3, 7).is_err());
	}
	reply[8..16].copy_from_slice(&1_u64.to_le_bytes());
	assert!(admission_hash_result(&reply, 1, 7).is_err());
	reply[88..].fill(0);
	assert_eq!(admission_hash_result(&reply, 1, 7).unwrap(), [0; 64]);
}
