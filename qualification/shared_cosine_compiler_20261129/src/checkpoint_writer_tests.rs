// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;

fn put16(out: &mut [u8], at: usize, value: u16) {
	out[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(out: &mut [u8], at: usize, value: u32) {
	out[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn archive(descriptor: Option<(bool, bool)>) -> (Vec<u8>, usize) {
	let names = [b"fixed/data/0".as_slice(), b"fixed/data.pkl".as_slice()];
	let payloads = [
		b"0123456789ABCDEF".as_slice(),
		b"immutable pickle metadata".as_slice(),
	];
	let mut out = Vec::new();
	let mut locals = Vec::new();
	let mut payload_offset = 0;
	for index in 0..2 {
		let local = out.len();
		locals.push(local);
		out.resize(local + 30, 0);
		put32(&mut out, local, 0x0403_4b50);
		put16(&mut out, local + 4, 20);
		let with_descriptor = index == 0 && descriptor.is_some();
		put16(&mut out, local + 6, if with_descriptor { 8 } else { 0 });
		put16(&mut out, local + 26, names[index].len() as u16);
		if !with_descriptor {
			put32(&mut out, local + 14, crc32(payloads[index]));
			put32(&mut out, local + 18, payloads[index].len() as u32);
			put32(&mut out, local + 22, payloads[index].len() as u32);
		}
		out.extend_from_slice(names[index]);
		if index == 0 {
			payload_offset = out.len();
		}
		out.extend_from_slice(payloads[index]);
		if with_descriptor {
			let (signed, wide) = descriptor.expect("fixture descriptor");
			if signed {
				out.extend_from_slice(&0x0807_4b50_u32.to_le_bytes());
			}
			out.extend_from_slice(&crc32(payloads[index]).to_le_bytes());
			if wide {
				out.extend_from_slice(&(payloads[index].len() as u64).to_le_bytes());
				out.extend_from_slice(&(payloads[index].len() as u64).to_le_bytes());
			} else {
				out.extend_from_slice(&(payloads[index].len() as u32).to_le_bytes());
				out.extend_from_slice(&(payloads[index].len() as u32).to_le_bytes());
			}
		}
	}
	let central = out.len();
	for index in 0..2 {
		let at = out.len();
		out.resize(at + 46, 0);
		put32(&mut out, at, 0x0201_4b50);
		put16(&mut out, at + 4, 20);
		put16(&mut out, at + 6, 20);
		put16(
			&mut out,
			at + 8,
			if index == 0 && descriptor.is_some() {
				8
			} else {
				0
			},
		);
		put32(&mut out, at + 16, crc32(payloads[index]));
		put32(&mut out, at + 20, payloads[index].len() as u32);
		put32(&mut out, at + 24, payloads[index].len() as u32);
		put16(&mut out, at + 28, names[index].len() as u16);
		put32(&mut out, at + 42, locals[index] as u32);
		out.extend_from_slice(names[index]);
	}
	let end = out.len();
	out.resize(end + 22, 0);
	put32(&mut out, end, 0x0605_4b50);
	put16(&mut out, end + 8, 2);
	put16(&mut out, end + 10, 2);
	put32(&mut out, end + 12, (end - central) as u32);
	put32(&mut out, end + 16, central as u32);
	(out, payload_offset)
}
#[test]
fn known_crc_vector_and_empty_payload() {
	assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
	assert_eq!(crc32(b""), 0);
}
#[test]
fn five_descriptor_forms_preserve_every_other_byte_and_restore() {
	for variant in [
		None,
		Some((false, false)),
		Some((true, false)),
		Some((false, true)),
		Some((true, true)),
	] {
		let (original, offset) = archive(variant);
		let (changed, receipt) =
			patch_storage(&original, b"FEDCBA9876543210", offset).expect("valid fixture");
		assert_eq!(changed.len(), original.len());
		assert_eq!(&changed[offset..offset + 16], b"FEDCBA9876543210");
		assert_eq!(receipt["all_other_bytes_identical"], true);
		assert_eq!(receipt["model_metadata_and_pickle_bytes_identical"], true);
		let (restored, _) = patch_storage(&changed, &original[offset..offset + 16], offset)
			.expect("inverse fixture");
		assert_eq!(restored, original);
	}
}
#[test]
fn unchanged_payload_has_identical_container_bytes() {
	let (bytes, offset) = archive(Some((true, true)));
	let (same, receipt) =
		patch_storage(&bytes, &bytes[offset..offset + 16], offset).expect("identity");
	assert_eq!(same, bytes);
	assert_eq!(receipt["changed_byte_count"], 0);
}
#[test]
fn bad_payload_crc_and_descriptor_size_refuse() {
	let (mut bad, offset) = archive(Some((true, true)));
	bad[offset] ^= 1;
	assert!(patch_storage(&bad, b"FEDCBA9876543210", offset).is_err());
	let (mut bad, offset) = archive(Some((true, true)));
	bad[offset + 16 + 8] ^= 1;
	assert!(patch_storage(&bad, b"FEDCBA9876543210", offset).is_err());
}
#[test]
fn missing_member_and_truncated_directory_refuse() {
	let (bytes, offset) = archive(None);
	assert!(patch_storage(&bytes, b"FEDCBA9876543210", offset + 1).is_err());
	assert!(patch_storage(&bytes[..bytes.len() - 1], b"FEDCBA9876543210", offset).is_err());
	assert!(patch_storage(&bytes, b"length differs", offset).is_err());
}
#[test]
fn asymmetric_coordinate_transpose_is_exact() {
	let mut head = Vec::new();
	for row in 0..96 {
		for col in 0..256 {
			head.extend_from_slice(&((row * 1000 + col) as f32).to_le_bytes());
		}
	}
	let stored = transposed_storage(&head).expect("head");
	for row in 0..96 {
		for col in 0..256 {
			let at = (col * 96 + row) * 4;
			assert_eq!(
				f32::from_le_bytes(stored[at..at + 4].try_into().expect("word")),
				(row * 1000 + col) as f32
			);
		}
	}
}
#[test]
fn public_writer_refuses_unregistered_parent_before_interpreting_it() {
	let (bytes, _) = archive(None);
	let head = vec![0; STORAGE_BYTES];
	assert!(apply(&bytes, &head, &sha256(&head)).is_err());
	assert!(restore(&bytes, &bytes, &sha256(&bytes)).is_err());
}
