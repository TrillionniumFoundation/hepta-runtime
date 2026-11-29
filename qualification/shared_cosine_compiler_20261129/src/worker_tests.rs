// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Public frame controls; synthetic parents must never reach model computation.
use super::*;

#[test]
fn fixed_frame_binds_members_attempt_and_refuses_trailing_or_shifted_bytes() {
	let parent = vec![0; PARENT_BYTES];
	let attempt = "a".repeat(64);
	let bytes = encode_request(&parent, b"unit", &attempt).unwrap();
	let decoded = request(&bytes).unwrap();
	assert_eq!(decoded.attempt, attempt);
	assert_eq!(decoded.parent, parent);
	assert_eq!(decoded.basis, b"unit");
	let mut extra = bytes.clone();
	extra.push(0);
	assert!(request(&extra).is_err());
	let mut shifted = bytes.clone();
	shifted[8..16].copy_from_slice(&((PARENT_BYTES - 1) as u64).to_le_bytes());
	assert!(request(&shifted).is_err());
	let mut bad_attempt = bytes;
	bad_attempt[24] = b'A';
	assert!(request(&bad_attempt).is_err());
}

#[test]
fn public_unpinned_parent_is_rejected_before_compilation() {
	let parent = vec![0; PARENT_BYTES];
	let bytes = encode_request(&parent, b"unit", &"b".repeat(64)).unwrap();
	let error = compile_frame(&bytes).unwrap_err();
	assert!(
		error.contains("original") || error.contains("fixed"),
		"{error}"
	);
}

#[test]
fn absent_oversized_or_unbound_frame_members_are_refused() {
	let parent = vec![0; PARENT_BYTES];
	assert!(request(b"").is_err());
	assert!(encode_request(&[0; 16], b"unit", &"a".repeat(64)).is_err());
	assert!(encode_request(&parent, b"", &"a".repeat(64)).is_err());
	assert!(encode_request(&parent, b"unit", "short").is_err());
	let mut bytes = encode_request(&parent, b"unit", &"a".repeat(64)).unwrap();
	bytes[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
	assert!(request(&bytes).is_err());
}
