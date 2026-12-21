// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed synthetic wire cases; no kernel, provider, model or checkpoint runs.

use super::*;

fn words(values: &[u32]) -> Vec<u8> {
	values.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn bit_units(bit: usize) -> [u8; NORM_BYTES] {
	let mut value = [0_u8; NORM_BYTES];
	value[bit / 8] = 1 << (bit % 8);
	value
}

fn cap(units: &[u8]) -> AbsoluteSquaredCap {
	AbsoluteSquaredCap::from_unsigned_le(SQUARED_NORM_UNIT_EXPONENT, units).unwrap()
}

fn tiny_request(units: &[u8; NORM_BYTES]) -> PreparedRequest {
	let dims = Dimensions::new(1, 1, 1).unwrap();
	let parent = [0_u8; 4];
	let child = 1_u32.to_le_bytes();
	// (2^-149 * 2^-149 - 0)^2 = 2^-596, hence S = 1.
	PreparedRequest::new(
		EndpointF32Le::new(dims, &parent, &parent).unwrap(),
		EndpointF32Le::new(dims, &child, &child).unwrap(),
		cap(units),
	)
	.unwrap()
}

fn output(request: &PreparedRequest, norm: &[u8; NORM_BYTES]) -> [u8; OUTPUT_BYTES] {
	let mut result = [0_u8; OUTPUT_BYTES];
	result[..NORM_BYTES].copy_from_slice(norm);
	result[144..148].copy_from_slice(&request.raw_changed_factor_words().to_le_bytes());
	let dims = request.dimensions();
	result[148..152].copy_from_slice(&dims.output_rows().to_le_bytes());
	result[152..156].copy_from_slice(&dims.input_columns().to_le_bytes());
	result[156..160].copy_from_slice(&dims.nominal_endpoint_rank().to_le_bytes());
	result
}

#[test]
fn wln1_complete_layout_and_signed_zero_raw_change() {
	let dims = Dimensions::new(1, 2, 1).unwrap();
	let a0 = words(&[0x3f80_0000, 0x8000_0000]);
	let b0 = words(&[0x3f80_0000]);
	let a1 = words(&[0x3f80_0000, 0]);
	let b1 = words(&[0x4000_0000]);
	let norm = bit_units(596);
	let request = PreparedRequest::new(
		EndpointF32Le::new(dims, &a0, &b0).unwrap(),
		EndpointF32Le::new(dims, &a1, &b1).unwrap(),
		cap(&norm),
	)
	.unwrap();
	assert_eq!(request.wire_bytes().len(), 184);
	assert_eq!(
		&request.wire_bytes()[..16],
		&[87, 76, 78, 49, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0]
	);
	assert_eq!(&request.wire_bytes()[16..24], a0.as_slice());
	assert_eq!(&request.wire_bytes()[24..28], b0.as_slice());
	assert_eq!(&request.wire_bytes()[28..36], a1.as_slice());
	assert_eq!(&request.wire_bytes()[36..40], b1.as_slice());
	assert_eq!(&request.wire_bytes()[40..], norm.as_slice());
	assert_eq!(request.raw_changed_factor_words(), 2);
	let parsed = PreparedRequest::from_wire(request.wire_bytes()).unwrap();
	assert_eq!(parsed.wire_bytes(), request.wire_bytes());
	let observed = output(&request, &norm);
	let receipt = request
		.check_complete_captures(
			NativeCallStatus::from_parts(0, 1),
			request.wire_bytes(),
			&observed,
		)
		.unwrap();
	assert_eq!(receipt.scope(), ReceiptScope::WireConsistencyOnly);
	assert_eq!(receipt.raw_changed_factor_words(), 2);
	assert_eq!(receipt.complete_output_bytes(), &observed);
}

#[test]
fn wln1_smallest_subnormal_and_three_cap_edges() {
	let mut norm = [0_u8; NORM_BYTES];
	norm[0] = 1;
	for (cap_value, core, comparison) in [
		(0, 0, ReportedCapComparison::Above),
		(1, 1, ReportedCapComparison::WithinOrEqual),
		(2, 1, ReportedCapComparison::WithinOrEqual),
	] {
		let mut units = [0_u8; NORM_BYTES];
		units[0] = cap_value;
		let request = tiny_request(&units);
		let observed = output(&request, &norm);
		let receipt = request
			.check_complete_captures(
				NativeCallStatus::from_parts(0, core),
				request.wire_bytes(),
				&observed,
			)
			.unwrap();
		assert_eq!(receipt.reported_norm_unsigned_le(), norm.as_slice());
		assert_eq!(receipt.reported_cap_comparison(), comparison);
		assert_eq!(receipt.raw_changed_factor_words(), 2);
	}
}

#[test]
fn wln1_gauge_change_can_have_zero_norm_and_two_raw_changes() {
	let dims = Dimensions::new(1, 1, 1).unwrap();
	let one = 0x3f80_0000_u32.to_le_bytes();
	let two = 0x4000_0000_u32.to_le_bytes();
	let norm = [0_u8; NORM_BYTES];
	// A0=1, B0=2, A1=2, B1=1; the equal products are not equal factors.
	let request = PreparedRequest::new(
		EndpointF32Le::new(dims, &one, &two).unwrap(),
		EndpointF32Le::new(dims, &two, &one).unwrap(),
		cap(&norm),
	)
	.unwrap();
	let receipt = request
		.check_complete_captures(
			NativeCallStatus::from_parts(0, 1),
			request.wire_bytes(),
			&output(&request, &norm),
		)
		.unwrap();
	assert_eq!(receipt.raw_changed_factor_words(), 2);
	assert_eq!(receipt.reported_norm_unsigned_le(), norm.as_slice());
}

#[test]
fn wln1_nominal_rank_one_does_not_assert_delta_rank_one() {
	let dims = Dimensions::new(2, 2, 1).unwrap();
	let e1 = words(&[0x3f80_0000, 0]);
	let e2 = words(&[0, 0x3f80_0000]);
	// B1*A1 - B0*A0 = diag(1,-1): true delta rank 2 and squared norm 2.
	let norm = bit_units(597);
	let request = PreparedRequest::new(
		EndpointF32Le::new(dims, &e2, &e2).unwrap(),
		EndpointF32Le::new(dims, &e1, &e1).unwrap(),
		cap(&norm),
	)
	.unwrap();
	let receipt = request
		.check_complete_captures(
			NativeCallStatus::from_parts(0, 1),
			request.wire_bytes(),
			&output(&request, &norm),
		)
		.unwrap();
	assert_eq!(receipt.dimensions().nominal_endpoint_rank(), 1);
	assert_eq!(receipt.raw_changed_factor_words(), 4);
	assert_eq!(receipt.scope(), ReceiptScope::WireConsistencyOnly);
}

#[test]
fn wln1_maximum_endpoint_extent_is_not_a_cohort_admission() {
	let dims = Dimensions::new(4, 768, 2).unwrap();
	let a0 = vec![0_u8; dims.a_bytes()];
	let b0 = vec![0_u8; dims.b_bytes()];
	let a1 = words(&vec![0x8000_0000; dims.a_bytes() / 4]);
	let b1 = words(&vec![0x8000_0000; dims.b_bytes() / 4]);
	let zero = [0_u8; NORM_BYTES];
	let request = PreparedRequest::new(
		EndpointF32Le::new(dims, &a0, &b0).unwrap(),
		EndpointF32Le::new(dims, &a1, &b1).unwrap(),
		cap(&zero),
	)
	.unwrap();
	assert_eq!(request.wire_bytes().len(), MAX_INPUT_BYTES);
	assert_eq!(request.raw_changed_factor_words(), 1544);
	let receipt = request
		.check_complete_captures(
			NativeCallStatus::from_parts(0, 1),
			request.wire_bytes(),
			&output(&request, &zero),
		)
		.unwrap();
	assert_eq!(receipt.scope(), ReceiptScope::WireConsistencyOnly);
}

#[test]
fn wln1_cap_rejects_other_scale_width_and_missing_bytes() {
	for scale in [-298, -595] {
		assert!(AbsoluteSquaredCap::from_unsigned_le(scale, &[0; NORM_BYTES]).is_err());
	}
	for width in [0, 72, 143, 145] {
		assert!(AbsoluteSquaredCap::from_unsigned_le(-596, &vec![0; width]).is_err());
	}
}

#[test]
fn wln1_shape_domain_and_endpoint_shape_mismatch_refuse() {
	for (m, d, r) in [
		(0, 1, 1),
		(1, 0, 1),
		(1, 1, 0),
		(5, 1, 1),
		(1, 769, 1),
		(1, 1, 3),
		(u32::MAX, 1, 1),
	] {
		assert!(Dimensions::new(m, d, r).is_err());
	}
	let first = Dimensions::new(1, 1, 1).unwrap();
	let second = Dimensions::new(1, 2, 1).unwrap();
	let a0 = [0_u8; 4];
	let a1 = [0_u8; 8];
	assert!(PreparedRequest::new(
		EndpointF32Le::new(first, &a0, &a0).unwrap(),
		EndpointF32Le::new(second, &a1, &a0).unwrap(),
		cap(&[0; NORM_BYTES]),
	)
	.is_err());
}

#[test]
fn wln1_endpoints_require_complete_finite_f32_words() {
	let dims = Dimensions::new(1, 1, 1).unwrap();
	let good = [0_u8; 4];
	for bits in [0x7f80_0000_u32, 0xff80_0000, 0x7fc0_0001, 0x7fa0_0001] {
		let bad = bits.to_le_bytes();
		assert!(EndpointF32Le::new(dims, &bad, &good).is_err());
		assert!(EndpointF32Le::new(dims, &good, &bad).is_err());
	}
	for width in [0, 2, 3, 5, 8] {
		let wrong = vec![0; width];
		assert!(EndpointF32Le::new(dims, &wrong, &good).is_err());
		assert!(EndpointF32Le::new(dims, &good, &wrong).is_err());
	}
}

#[test]
fn wln1_refuses_flat_wfn1_magic_and_80_byte_receipt() {
	let request = tiny_request(&bit_units(0));
	let mut foreign = request.wire_bytes().to_vec();
	foreign[..4].copy_from_slice(b"WFN1");
	assert!(PreparedRequest::from_wire(&foreign).is_err());
	assert!(request
		.check_complete_captures(
			NativeCallStatus::from_parts(0, 1),
			request.wire_bytes(),
			&[0; 80]
		)
		.is_err());
}

#[test]
fn wln1_refuses_truncation_trailing_bytes_and_inconsistent_header() {
	let request = tiny_request(&bit_units(0));
	let wire = request.wire_bytes();
	assert!(PreparedRequest::from_wire(&wire[..wire.len() - 1]).is_err());
	let mut trailing = wire.to_vec();
	trailing.push(0);
	assert!(PreparedRequest::from_wire(&trailing).is_err());
	let mut shape = wire.to_vec();
	shape[8] = 2;
	assert!(PreparedRequest::from_wire(&shape).is_err());
	let mut magic = wire.to_vec();
	magic[0] = 0;
	assert!(PreparedRequest::from_wire(&magic).is_err());
}

#[test]
fn wln1_returned_input_must_match_all_prepared_bytes() {
	let request = tiny_request(&bit_units(0));
	let observed = output(&request, &bit_units(0));
	for offset in [0, 16, request.wire_bytes().len() - 1] {
		let mut changed = request.wire_bytes().to_vec();
		changed[offset] ^= 1;
		assert!(request
			.check_complete_captures(NativeCallStatus::from_parts(0, 1), &changed, &observed)
			.is_err());
	}
}

#[test]
fn wln1_abi_rejection_unknown_and_unrecognized_codes_discard_outputs() {
	let request = tiny_request(&bit_units(0));
	let observed = output(&request, &bit_units(0));
	for (abi, core) in [(1, 1), (2, 0), (0, 2), (0, 3), (0, u32::MAX), (u32::MAX, 1)] {
		let status = NativeCallStatus::from_packed_u64((u64::from(abi) << 32) | u64::from(core));
		assert!(request
			.check_complete_captures(status, request.wire_bytes(), &observed)
			.is_err());
	}
}

#[test]
fn wln1_output_extent_shape_and_raw_count_are_exact() {
	let request = tiny_request(&bit_units(0));
	let observed = output(&request, &bit_units(0));
	assert!(request
		.check_complete_captures(
			NativeCallStatus::from_parts(0, 1),
			request.wire_bytes(),
			&observed[..OUTPUT_BYTES - 1],
		)
		.is_err());
	let mut trailing = observed.to_vec();
	trailing.push(0);
	assert!(request
		.check_complete_captures(
			NativeCallStatus::from_parts(0, 1),
			request.wire_bytes(),
			&trailing,
		)
		.is_err());
	for offset in [144, 148, 152, 156] {
		let mut wrong = observed;
		wrong[offset] += 1;
		assert!(request
			.check_complete_captures(
				NativeCallStatus::from_parts(0, 1),
				request.wire_bytes(),
				&wrong,
			)
			.is_err());
	}
}

#[test]
fn wln1_checks_all_scratch_and_every_high_norm_region() {
	let request = tiny_request(&[0xff; NORM_BYTES]);
	let observed = output(&request, &bit_units(0));
	for (offset, mask) in [
		(160, 1),
		(1312, 1),
		(2751, 1),
		(140, 0x10),
		(141, 1),
		(142, 1),
		(143, 0x80),
	] {
		let mut wrong = observed;
		wrong[offset] |= mask;
		assert!(request
			.check_complete_captures(
				NativeCallStatus::from_parts(0, 1),
				request.wire_bytes(),
				&wrong,
			)
			.is_err());
	}
}

#[test]
fn wln1_core_comparison_must_match_norm_and_original_cap() {
	let norm = bit_units(0);
	for (units, wrong_core) in [(norm, 0), ([0; NORM_BYTES], 1)] {
		let request = tiny_request(&units);
		assert!(request
			.check_complete_captures(
				NativeCallStatus::from_parts(0, wrong_core),
				request.wire_bytes(),
				&output(&request, &norm),
			)
			.is_err());
	}
}

#[test]
fn wln1_entire_cap_and_complete_output_are_preserved() {
	// A legitimate 1152-bit cap is not truncated to the norm's 1124-bit bound.
	let units = bit_units(1149);
	let request = tiny_request(&units);
	let observed = output(&request, &bit_units(0));
	let receipt = request
		.check_complete_captures(
			NativeCallStatus::from_parts(0, 1),
			request.wire_bytes(),
			&observed,
		)
		.unwrap();
	assert_eq!(request.wire_bytes().len(), MIN_INPUT_BYTES);
	assert_eq!(&request.wire_bytes()[32..], units.as_slice());
	assert_eq!(receipt.cap().unsigned_le_bytes(), &units);
	assert_eq!(receipt.complete_output_bytes(), &observed);
	assert_eq!(receipt.request_sha256(), request.wire_sha256());
	assert_eq!(receipt.output_sha256(), &sha256(&observed));
	assert_eq!(
		receipt.reported_cap_comparison(),
		ReportedCapComparison::WithinOrEqual
	);
}
