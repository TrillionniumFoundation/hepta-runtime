// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Synthetic packet/source controls only; no native, model or owner calls.

use super::*;
use serde_json::json;
use std::io::Write;

fn words(values: &[u16]) -> Vec<u8> {
	values.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn tiny(mask: EditMask) -> PreparedRequest {
	PreparedRequest::new(
		Dimensions::new(2, 2).unwrap(),
		mask,
		&words(&[0x3c00, 0, 0x4000, 0xbc00]),
	)
	.unwrap()
}

fn output(request: &PreparedRequest, total: u128, unedited: u128) -> [u8; OUTPUT_BYTES] {
	let mut bytes = [0_u8; OUTPUT_BYTES];
	bytes[..16].copy_from_slice(&total.to_le_bytes());
	bytes[16..32].copy_from_slice(&unedited.to_le_bytes());
	for (offset, value) in [
		(32, request.dimensions().rows()),
		(36, request.dimensions().columns()),
		(40, request.mask().kind()),
		(44, request.mask().prefix()),
	] {
		bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
	}
	bytes
}

fn captured(request: &PreparedRequest, bytes: &[u8]) -> Result<WireReceipt> {
	request.check_complete_captures(
		NativeCallStatus::from_parts(0, 1),
		request.main_bytes(),
		request.tail_bytes(),
		bytes,
	)
}

fn replace_u32(bytes: &mut [u8], offset: usize, value: u32) {
	bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn pack(header: &str, payload: &[u8]) -> Vec<u8> {
	let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
	bytes.extend_from_slice(header.as_bytes());
	bytes.extend_from_slice(payload);
	bytes
}

fn source_header() -> Value {
	json!({
		"matrix":{"dtype":"F16","shape":[2,2],"data_offsets":[0,8]},
		"unrelated":{"dtype":"F32","shape":[1],"data_offsets":[8,12]},
	})
}

fn source_payload() -> Vec<u8> {
	let mut payload = words(&[0x3c00, 0x8000, 0x4000, 0xbc00]);
	payload.extend_from_slice(&0x4040_0000_u32.to_le_bytes());
	payload
}

fn source_fixture() -> Vec<u8> {
	pack(
		&serde_json::to_string(&source_header()).unwrap(),
		&source_payload(),
	)
}

fn full_hash(bytes: &[u8]) -> String {
	super::super::digest_hex(&sha256(bytes))
}

#[test]
fn fbn2_tiny_roundtrip_preserves_all_binary16_words_and_empty_tail() {
	let payload = words(&[0, 0x8000, 1, 0x03ff, 0x0400, 0x3c00, 0x7bff, 0xfbff]);
	let request = PreparedRequest::new(
		Dimensions::new(2, 4).unwrap(),
		EditMask::FirstRows { prefix: 1 },
		&payload,
	)
	.unwrap();
	assert_eq!(request.main_bytes().len(), 40);
	assert_eq!(request.tail_bytes().len(), 16);
	assert_eq!(&request.main_bytes()[..4], b"FBN2");
	assert_eq!(&request.tail_bytes()[..4], b"FTB2");
	assert_eq!(read_u32(request.tail_bytes(), 4).unwrap(), 8);
	assert_eq!(read_u32(request.tail_bytes(), 8).unwrap(), 0);
	assert_eq!(&request.main_bytes()[24..], payload.as_slice());
	let parsed = PreparedRequest::from_packets(request.main_bytes(), request.tail_bytes()).unwrap();
	assert_eq!(parsed.main_bytes(), request.main_bytes());
	assert_eq!(parsed.tail_bytes(), request.tail_bytes());
	assert_eq!(parsed.tensor_sha256(), &sha256(&payload));
	assert!(PreparedRequest::from_packets(request.main_bytes(), &[]).is_err());
}

#[test]
fn fbn2_full_split_has_no_missing_duplicate_or_locally_reindexed_word() {
	let dimensions = Dimensions::new(768, 768).unwrap();
	let mut payload = vec![0_u8; 2 * MAX_WORDS];
	for (index, value) in [
		(0, 0x0001_u16),
		(SPLIT_WORDS - 1, 0x3c00),
		(SPLIT_WORDS, 0x4000),
		(MAX_WORDS - 1, 0x8000),
	] {
		payload[2 * index..2 * index + 2].copy_from_slice(&value.to_le_bytes());
	}
	let request =
		PreparedRequest::new(dimensions, EditMask::FirstColumns { prefix: 7 }, &payload).unwrap();
	assert_eq!(request.main_bytes().len(), MAX_MAIN_BYTES);
	assert_eq!(request.tail_bytes().len(), MAX_TAIL_BYTES);
	assert_eq!(
		read_u32(request.tail_bytes(), 4).unwrap(),
		SPLIT_WORDS as u32
	);
	assert_eq!(
		read_u32(request.tail_bytes(), 8).unwrap(),
		SPLIT_WORDS as u32
	);
	let joined = [
		&request.main_bytes()[MAIN_HEADER_BYTES..],
		&request.tail_bytes()[TAIL_HEADER_BYTES..],
	]
	.concat();
	assert_eq!(joined, payload);
	let parsed = PreparedRequest::from_packets(request.main_bytes(), request.tail_bytes()).unwrap();
	assert_eq!(parsed.mask(), EditMask::FirstColumns { prefix: 7 });
	assert_eq!(parsed.main_bytes(), request.main_bytes());
	assert_eq!(parsed.tail_bytes(), request.tail_bytes());
	let mut bad_tail = request.tail_bytes().to_vec();
	bad_tail[16..18].copy_from_slice(&0x7e00_u16.to_le_bytes());
	assert!(PreparedRequest::from_packets(request.main_bytes(), &bad_tail).is_err());
}

#[test]
fn fbn2_dimensions_masks_and_exact_complete_payload_are_required() {
	for (m, d) in [(0, 1), (1, 0), (769, 1), (1, 769), (u32::MAX, 1)] {
		assert!(Dimensions::new(m, d).is_err());
	}
	let dimensions = Dimensions::new(2, 2).unwrap();
	for mask in [
		EditMask::FirstRows { prefix: 3 },
		EditMask::FirstColumns { prefix: 3 },
	] {
		assert!(PreparedRequest::new(dimensions, mask, &[0; 8]).is_err());
	}
	for length in [0, 1, 7, 9, 16] {
		assert!(PreparedRequest::new(dimensions, EditMask::None, &vec![0; length]).is_err());
	}
	for bits in [0x7c00_u16, 0xfc00, 0x7e00, 0x7c01] {
		assert!(PreparedRequest::new(
			Dimensions::new(1, 1).unwrap(),
			EditMask::None,
			&bits.to_le_bytes(),
		)
		.is_err());
	}
}

#[test]
fn fbn2_headers_coverage_reserved_magic_and_trailing_bytes_refuse() {
	let request = tiny(EditMask::FirstRows { prefix: 1 });
	for (packet, offset, value) in [
		(0, 0, 0),
		(1, 0, 0),
		(0, 20, 1),
		(1, 12, 1),
		(0, 4, 0),
		(0, 8, 769),
		(0, 12, 3),
		(0, 12, 0),
		(0, 16, 3),
		(1, 4, 3),
		(1, 8, 1),
	] {
		let mut main = request.main_bytes().to_vec();
		let mut tail = request.tail_bytes().to_vec();
		replace_u32(
			if packet == 0 { &mut main } else { &mut tail },
			offset,
			value,
		);
		assert!(PreparedRequest::from_packets(&main, &tail).is_err());
	}
	assert!(
		PreparedRequest::from_packets(&request.main_bytes()[..23], request.tail_bytes(),).is_err()
	);
	assert!(
		PreparedRequest::from_packets(request.main_bytes(), &request.tail_bytes()[..15],).is_err()
	);
	let mut main = request.main_bytes().to_vec();
	main.push(0);
	assert!(PreparedRequest::from_packets(&main, request.tail_bytes()).is_err());
	let mut tail = request.tail_bytes().to_vec();
	tail.push(0);
	assert!(PreparedRequest::from_packets(request.main_bytes(), &tail).is_err());
}

#[test]
fn fbn2_full_48_byte_report_has_exact_units_and_no_authority() {
	let request = tiny(EditMask::FirstRows { prefix: 1 });
	// Synthetic matrix [1,0;2,-1]: total 6, unedited last row 5.
	let bytes = output(&request, 6_u128 << 48, 5_u128 << 48);
	let receipt = captured(&request, &bytes).unwrap();
	assert_eq!(receipt.reported_total_units(), 6_u128 << 48);
	assert_eq!(receipt.reported_unedited_units(), 5_u128 << 48);
	assert_eq!(receipt.scale_exponent(), -48);
	assert_eq!(receipt.scope(), ReceiptScope::WireConsistencyOnly);
	assert_eq!(receipt.complete_output_bytes(), &bytes);
	assert_eq!(receipt.main_sha256(), request.main_sha256());
	assert_eq!(receipt.tail_sha256(), request.tail_sha256());
	assert_eq!(receipt.output_sha256(), &sha256(&bytes));
	assert_eq!(SCRATCH_BYTES, 0);
}

#[test]
fn fbn2_refusal_unknown_or_unrecognized_status_discards_even_zero_output() {
	let request = tiny(EditMask::FirstRows { prefix: 1 });
	let bytes = output(&request, 6_u128 << 48, 5_u128 << 48);
	for (abi, core) in [(1, 1), (u32::MAX, 1), (0, 0), (0, 2), (0, 3), (0, u32::MAX)] {
		let status = NativeCallStatus::from_packed_u64((u64::from(abi) << 32) | u64::from(core));
		for captured_output in [&bytes[..], &[0; OUTPUT_BYTES][..]] {
			assert!(request
				.check_complete_captures(
					status,
					request.main_bytes(),
					request.tail_bytes(),
					captured_output,
				)
				.is_err());
		}
	}
}

#[test]
fn fbn2_complete_capture_shape_extent_and_all_high_sum_bits_are_checked() {
	let request = tiny(EditMask::FirstRows { prefix: 1 });
	let bytes = output(&request, 6_u128 << 48, 5_u128 << 48);
	let mut changed_main = request.main_bytes().to_vec();
	changed_main[24] ^= 1;
	let mut changed_tail = request.tail_bytes().to_vec();
	changed_tail[12] ^= 1;
	for (main, tail) in [
		(changed_main.as_slice(), request.tail_bytes()),
		(request.main_bytes(), changed_tail.as_slice()),
	] {
		assert!(request
			.check_complete_captures(NativeCallStatus::from_parts(0, 1), main, tail, &bytes)
			.is_err());
	}
	assert!(captured(&request, &bytes[..47]).is_err());
	let mut trailing = bytes.to_vec();
	trailing.push(0);
	assert!(captured(&request, &trailing).is_err());
	for offset in [32, 36, 40, 44] {
		let mut changed = bytes;
		changed[offset] ^= 1;
		assert!(captured(&request, &changed).is_err());
	}
	for bit in [100, 111, 127] {
		assert!(captured(&request, &output(&request, 1_u128 << bit, 0)).is_err());
		assert!(captured(&request, &output(&request, 1, 1_u128 << bit)).is_err());
	}
	assert!(captured(&request, &output(&request, 1, 2)).is_err());
}

#[test]
fn fbn2_zero_and_complete_masks_enforce_their_exact_algebraic_relations() {
	for mask in [
		EditMask::None,
		EditMask::FirstRows { prefix: 0 },
		EditMask::FirstColumns { prefix: 0 },
	] {
		let request = tiny(mask);
		assert!(captured(&request, &output(&request, 6_u128 << 48, 6_u128 << 48)).is_ok());
		assert!(captured(&request, &output(&request, 6_u128 << 48, 5_u128 << 48)).is_err());
	}
	for mask in [
		EditMask::FirstRows { prefix: 2 },
		EditMask::FirstColumns { prefix: 2 },
	] {
		let request = tiny(mask);
		assert!(captured(&request, &output(&request, 6_u128 << 48, 0)).is_ok());
		assert!(captured(&request, &output(&request, 6_u128 << 48, 1)).is_err());
	}
}

#[test]
fn fbn2_complete_source_commits_unrelated_bytes_and_selects_all_tensor_words() {
	let source = source_fixture();
	let bound = bind_complete_tensor_input(
		&source,
		&full_hash(&source),
		"matrix",
		EditMask::FirstRows { prefix: 1 },
	)
	.unwrap();
	assert_eq!(bound.binding().scope(), BindingScope::InputBytesOnly);
	assert_eq!(bound.binding().shape(), [2, 2]);
	assert_eq!(bound.binding().tensor_bytes(), 8);
	assert_eq!(bound.binding().source_sha256(), full_hash(&source));
	assert_eq!(
		&bound.prepared_request().main_bytes()[24..],
		&source_payload()[..8]
	);
	assert_eq!(bound.prepared_request().tail_bytes().len(), 16);
	let record = serde_json::to_value(bound.binding()).unwrap();
	assert_eq!(record["dtype"], "F16");
	assert!(record.get("owner_admitted").is_none());
	assert!(record.get("cap_passed").is_none());
	assert!(record.get("parent_effective_D").is_none());
	let mut unrelated_drift = source.clone();
	let last = unrelated_drift.len() - 1;
	unrelated_drift[last] ^= 1;
	assert!(bind_complete_tensor_input(
		&unrelated_drift,
		&full_hash(&source),
		"matrix",
		EditMask::None,
	)
	.is_err());
	assert!(
		bind_complete_tensor_input(&source, &"0".repeat(64), "matrix", EditMask::None,).is_err()
	);
	assert!(
		bind_complete_tensor_input(&source, &full_hash(&source), "absent", EditMask::None,)
			.is_err()
	);
}

#[test]
fn fbn2_complete_source_reuses_full_directory_and_strict_f16_shape_checks() {
	let mut wrong_dtype = source_header();
	wrong_dtype["matrix"]["dtype"] = json!("F32");
	wrong_dtype["matrix"]["shape"] = json!([1, 2]);
	let mut wrong_shape = source_header();
	wrong_shape["matrix"]["shape"] = json!([4]);
	let mut overlap = source_header();
	overlap["unrelated"]["data_offsets"] = json!([4, 8]);
	for header in [wrong_dtype, wrong_shape, overlap] {
		let source = pack(&serde_json::to_string(&header).unwrap(), &source_payload());
		assert!(
			bind_complete_tensor_input(&source, &full_hash(&source), "matrix", EditMask::None)
				.is_err()
		);
	}
	let mut trailing = source_fixture();
	trailing.push(0);
	assert!(
		bind_complete_tensor_input(&trailing, &full_hash(&trailing), "matrix", EditMask::None)
			.is_err()
	);
	let mut bad_payload = source_payload();
	bad_payload[..2].copy_from_slice(&0x7c00_u16.to_le_bytes());
	let nonfinite = pack(
		&serde_json::to_string(&source_header()).unwrap(),
		&bad_payload,
	);
	assert!(bind_complete_tensor_input(
		&nonfinite,
		&full_hash(&nonfinite),
		"matrix",
		EditMask::None,
	)
	.is_err());
	let duplicate = pack(
		concat!(
			r#"{"matrix":{"dtype":"F16","shape":[2,2],"data_offsets":[0,8]},"#,
			r#""matrix":{"dtype":"F16","shape":[2,2],"data_offsets":[0,8]},"#,
			r#""unrelated":{"dtype":"F32","shape":[1],"data_offsets":[8,12]}}"#,
		),
		&source_payload(),
	);
	assert!(bind_complete_tensor_input(
		&duplicate,
		&full_hash(&duplicate),
		"matrix",
		EditMask::None
	)
	.is_err());
}

#[test]
fn fbn2_single_descriptor_matches_the_unchanged_file_parser() {
	let source = source_fixture();
	let memory = super::super::parser::inspect_complete_tensor(&source, "matrix").unwrap();
	let mut file = tempfile::tempfile().unwrap();
	file.write_all(&source).unwrap();
	let report = super::super::parser::inspect_file(
		&mut file,
		&super::super::parser::WorkerRequest::Directory,
	)
	.unwrap();
	let rows = report["result"]["tensors"].as_array().unwrap();
	let tensor = rows.iter().find(|row| row["name"] == "matrix").unwrap();
	assert_eq!(&memory.tensor, tensor);
	assert_eq!(memory.source_bytes, source.len() as u64);
	assert_eq!(
		memory.header_bytes,
		report["source"]["header_bytes"].as_u64().unwrap()
	);
	assert_eq!(
		memory.header_sha256,
		report["source"]["header_sha256"].as_str().unwrap()
	);
}

#[test]
fn fbn2_declared_source_matches_the_shipped_generic_core_only() {
	let source = include_bytes!("../../research/hia/f16_base_norm/fbn2.core.hepta");
	assert_eq!(full_hash(source), DECLARED_CORE_SOURCE_SHA256);
	// Source identity alone does not qualify a compiler, image or invocation.
}
