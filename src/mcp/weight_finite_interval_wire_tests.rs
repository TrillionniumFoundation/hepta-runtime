// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Synthetic byte-contract controls; no HIA or floating-point evaluation.

use super::*;

fn inside() -> PreparedRequest {
	PreparedRequest::new(0xbff0_0000_0000_0000, 0, 0x3ff0_0000_0000_0000)
}

fn output(code: u32, count: u32) -> [u8; OUTPUT_BYTES] {
	let mut bytes = [0_u8; OUTPUT_BYTES];
	bytes[..4].copy_from_slice(&code.to_le_bytes());
	bytes[4..].copy_from_slice(&count.to_le_bytes());
	bytes
}

#[test]
fn request_preserves_all_three_raw_words_and_order() {
	let words = [0x8000_0000_0000_0000_u64, 1, 0x7ff8_0000_0000_0001];
	let request = PreparedRequest::new(words[0], words[1], words[2]);
	assert_eq!(&request.input()[..4], b"FIO1");
	assert_eq!(&request.input()[4..8], &3_u32.to_le_bytes());
	for (index, word) in words.iter().enumerate() {
		let offset = 8 + 8 * index;
		assert_eq!(&request.input()[offset..offset + 8], &word.to_le_bytes());
	}
	assert_eq!(request.initial_output(), [0xa5; OUTPUT_BYTES]);
}

#[test]
fn parser_requires_the_entire_packet_and_exact_version_count() {
	let request = inside();
	assert_eq!(
		PreparedRequest::from_wire(request.input()).unwrap().input(),
		request.input()
	);
	for bytes in [&request.input()[..31], &request.input()[..0]] {
		assert!(PreparedRequest::from_wire(bytes).is_err());
	}
	let mut longer = request.input().to_vec();
	longer.push(0);
	assert!(PreparedRequest::from_wire(&longer).is_err());
	for offset in [0, 3, 4, 7] {
		let mut bad = request.input().to_vec();
		bad[offset] ^= 1;
		assert!(PreparedRequest::from_wire(&bad).is_err());
	}
}

#[test]
fn all_three_known_semantic_codes_are_typed_as_observations_only() {
	let fixtures = [
		(
			PreparedRequest::new(0, 0, 0),
			0,
			Classification::FiniteNotMember,
		),
		(inside(), 1, Classification::FiniteStrictMember),
		(
			PreparedRequest::new(0, 0x7ff0_0000_0000_0000, 0x3ff0_0000_0000_0000),
			2,
			Classification::NonfiniteInput,
		),
	];
	for (request, code, classification) in fixtures {
		let receipt = request
			.validate_returned(
				NativeCallStatus::from_parts(0, code),
				request.input(),
				&output(code, 3),
			)
			.unwrap();
		assert_eq!(receipt.classification(), classification);
		let value = serde_json::to_value(receipt).unwrap();
		assert_eq!(value["wire_consistency_only"], true);
		assert_eq!(value["artifact_admission_proven"], false);
		assert_eq!(value["original_owner_bound"], false);
		assert_eq!(value["quality_or_edit_authority_granted"], false);
	}
}

#[test]
fn malformed_unknown_and_abi_refused_results_are_rejected() {
	let request = inside();
	for code in [MALFORMED_CORE_CODE, 4, u32::MAX] {
		assert!(request
			.validate_returned(
				NativeCallStatus::from_parts(0, code),
				request.input(),
				&output(code, 3),
			)
			.is_err());
	}
	for abi in [1_u32, u32::MAX] {
		let packed = (u64::from(abi) << 32) | 1;
		assert!(request
			.validate_returned(
				NativeCallStatus::from_packed_u64(packed),
				request.input(),
				&output(1, 3),
			)
			.is_err());
	}
}

#[test]
fn every_input_byte_is_bound_to_the_prepared_request() {
	let request = inside();
	for index in 0..INPUT_BYTES {
		let mut changed = request.input().to_vec();
		changed[index] ^= 1;
		assert!(request
			.validate_returned(NativeCallStatus::from_parts(0, 1), &changed, &output(1, 3))
			.is_err());
	}
}

#[test]
fn complete_output_width_status_and_count_are_required() {
	let request = inside();
	let status = NativeCallStatus::from_parts(0, 1);
	let good = output(1, 3);
	assert!(request.validate_owned_captures(1, &[]).is_err());
	assert!(request
		.validate_owned_captures(1, &[request.input().to_vec()])
		.is_err());
	assert!(request
		.validate_owned_captures(1, &[request.input().to_vec(), good.to_vec(), Vec::new()])
		.is_err());
	assert_eq!(
		request
			.validate_owned_captures(1, &[request.input().to_vec(), good.to_vec()])
			.unwrap()
			.classification(),
		Classification::FiniteStrictMember
	);
	assert!(request
		.validate_returned(status, request.input(), &good[..7])
		.is_err());
	let mut long = good.to_vec();
	long.push(0);
	assert!(request
		.validate_returned(status, request.input(), &long)
		.is_err());
	for bad in [
		output(0, 3),
		output(1, 0),
		output(1, 4),
		output(1, u32::MAX),
	] {
		assert!(request
			.validate_returned(status, request.input(), &bad)
			.is_err());
	}
	assert!(request
		.validate_returned(status, request.input(), &request.initial_output())
		.is_err());
}

#[test]
fn declared_source_digest_binds_the_complete_wrapper_bytes_only() {
	let source = include_bytes!(
		"../../research/hia/finite_open_interval/finite_open_interval_owned_v1.hepta"
	);
	assert_eq!(
		super::super::digest_hex(&Sha256::digest(source)),
		DECLARED_CORE_SOURCE_SHA256
	);
}

#[test]
fn consistent_bytes_do_not_claim_an_authentic_execution() {
	let request = inside();
	let value = serde_json::to_value(
		request
			.validate_returned(
				NativeCallStatus::from_parts(0, 1),
				request.input(),
				&output(1, 3),
			)
			.unwrap(),
	)
	.unwrap();
	assert_eq!(value["schema"], RECEIPT_SCHEMA);
	assert_eq!(
		value["declared_core_source_sha256"],
		DECLARED_CORE_SOURCE_SHA256
	);
	assert_eq!(value["artifact_admission_proven"], false);
}
