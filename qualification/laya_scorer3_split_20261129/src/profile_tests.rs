// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure source-bound schema controls without actual private packet fixtures.

use super::*;

#[test]
fn exact_packet_length_and_magic_are_required() {
	assert!(decode(&[]).is_err());
	assert!(decode(&vec![0; PACKET_BYTES - 1]).is_err());
	assert!(decode(&vec![0; PACKET_BYTES + 1]).is_err());
	assert!(decode(&vec![0; PACKET_BYTES]).is_err());
}

#[test]
fn original_section_hash_is_required() {
	assert!(pinned(b"not an original private source", PARENT_SHA).is_err());
	assert!(pinned(b"not an original feature chunk", CHUNK_SHA[0]).is_err());
}

#[test]
fn finite_f32_and_alignment_are_required() {
	assert!(f32s(&[0, 0, 0]).is_err());
	assert!(f32s(&f32::NAN.to_le_bytes()).is_err());
	assert_eq!(
		f32s(&(-0.0_f32).to_le_bytes()).unwrap()[0].to_bits(),
		0x80000000
	);
}

fn synthetic_edit() -> (Vec<u8>, Vec<u8>) {
	let mut parent = vec![0_u8; ADAPTER_BYTES];
	parent[B_OFFSET..].copy_from_slice(&0x3a815df7_u32.to_le_bytes());
	let mut candidate = parent.clone();
	for index in 0..671 {
		let start = A_OFFSET + index * 4;
		candidate[start..start + 4].copy_from_slice(&1.0_f32.to_le_bytes());
	}
	(parent, candidate)
}

#[test]
fn only_original_a_region_and_exact_word_count_are_permitted() {
	let (parent, candidate) = synthetic_edit();
	assert!(validate_edit(&parent, &candidate).is_ok());
	let mut changed = candidate.clone();
	changed[0] ^= 1;
	assert!(validate_edit(&parent, &changed).is_err());
	let mut changed = candidate.clone();
	changed[B_OFFSET] ^= 1;
	assert!(validate_edit(&parent, &changed).is_err());
	let mut changed = candidate;
	changed[A_OFFSET..A_OFFSET + 4].copy_from_slice(&0.0_f32.to_le_bytes());
	assert!(validate_edit(&parent, &changed).is_err());
}

#[test]
fn chunk_pin_census_and_payload_extents_are_closed() {
	assert_eq!(CHUNK_ROWS * CHUNKS, ROWS);
	assert_eq!(CHUNK_HEADER_BYTES + 1_377_632, CHUNK_BYTES);
	assert_eq!(B_OFFSET + 4, ADAPTER_BYTES);
	assert_eq!(
		CHUNK_SHA
			.iter()
			.collect::<std::collections::BTreeSet<_>>()
			.len(),
		CHUNKS
	);
	assert!(CONTEXT
		.iter()
		.chain(&CHUNK_SHA)
		.all(|v| crate::file_io::valid_sha(v)));
}
