// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Original trained-codec admission and full-byte inverse controls.

use super::*;

const MODELS: [(&[u8], &str); 2] = [
	(
		include_bytes!("../../tests/fixtures/hcsn_qvi/trained_raw.hcsnq"),
		"143327a76405958b17ccf3ea6f7c3db50b5f4f9efca4c7f339104562a7b39299",
	),
	(
		include_bytes!("../../tests/fixtures/hcsn_qvi/trained_anchored_folded.hcsnq"),
		"0ceae27ca0dab28d059612fc88d395475e543f349c71c4122eafb3f1204e3f26",
	),
];

fn replacement(source: &[u8], prepared: &Prepared) -> Vec<u8> {
	let mut out = source.to_vec();
	for change in &prepared.patch.changes {
		let at = change.file_offset as usize;
		out[at..at + 8].copy_from_slice(&word(&change.replacement_hex).unwrap());
	}
	out
}

#[test]
fn both_original_trained_checkpoints_are_wholly_decoded_and_inverted() {
	for (source, pinned_sha) in MODELS {
		assert_eq!(sha(source), pinned_sha);
		let params = test_parameters(source, std::path::Path::new("/fixture/original.hcsnq"));
		let prepared = prepare(source, &params).unwrap();
		let candidate = replacement(source, &prepared);
		assert_ne!(candidate, source);
		assert_eq!(&candidate[..806], &source[..806]);
		assert_eq!(prepared.patch.changes[0].index, 156);
		assert_eq!(prepared.patch.changes[0].file_offset, 1446);
		assert_eq!(prepared.global_budget["elements_checked"], 166);
		assert_eq!(
			prepared.global_budget["squared_update_unit_exponent"],
			-2148
		);
		verify_retained(
			&candidate,
			&params,
			&prepared.descriptor,
			std::slice::from_ref(&prepared.patch),
			std::slice::from_ref(&prepared.member_budget),
			&prepared.global_budget,
		)
		.unwrap();
		for at in [0, 198, 805, 806, 1525] {
			let mut corrupt = candidate.clone();
			corrupt[at] ^= 1;
			assert!(verify_retained(
				&corrupt,
				&params,
				&prepared.descriptor,
				std::slice::from_ref(&prepared.patch),
				std::slice::from_ref(&prepared.member_budget),
				&prepared.global_budget
			)
			.is_err());
		}
	}
}

#[test]
fn protected_native_indices_and_incorrect_family_are_rejected() {
	let source = MODELS[0].0;
	let params = test_parameters(source, std::path::Path::new("/fixture/original.hcsnq"));
	for index in [0, 75, 166, u64::MAX] {
		let mut bad = params.clone();
		bad.members[0].edits[0].index = index;
		assert!(prepare(source, &bad).is_err());
	}
	let mut duplicate = params.clone();
	let repeated = duplicate.members[0].edits[0].clone();
	duplicate.members[0].edits.push(repeated);
	assert!(prepare(source, &duplicate).is_err());
	let mut another = params.clone();
	another.identity.objective_sha256 = sha(b"ndu-value");
	assert!(prepare(source, &another).is_err());
	let mut wrong = source.to_vec();
	wrong[0] ^= 1;
	let mut changed = params.clone();
	changed.expected_sha256 = sha(&wrong);
	assert!(prepare(&wrong, &changed).is_err());
}

#[test]
fn f64_words_cannot_be_split_or_silently_cast_to_f32() {
	let source = MODELS[0].0;
	let params = test_parameters(source, std::path::Path::new("/fixture/original.hcsnq"));
	for bytes in [
		"00000000",
		"00",
		"000000000000F03F",
		"000000000000f07f",
		"a€aaa€aaaaaa",
	] {
		let mut bad = params.clone();
		bad.members[0].edits[0].replacement_hex = bytes.into();
		assert!(prepare(source, &bad).is_err());
	}
	assert!(weight_tensor::unhex("000000000000f03f").is_err());
}

#[test]
fn zero_radius_preserves_exact_signed_zero_byte_semantics() {
	let mut values = [0.0; 166];
	values[156] = -0.0;
	let source = codec::Model::from_parameters(values).unwrap().encode();
	let mut params = test_parameters(&source, std::path::Path::new("/fixture/original.hcsnq"));
	params.members[0].edits[0].replacement_hex = "0000000000000000".into();
	params.maximum_update_l2_norm = 0.0;
	params.members[0].maximum_update_l2_norm = 0.0;
	let prepared = prepare(&source, &params).unwrap();
	let candidate = replacement(&source, &prepared);
	assert_ne!(candidate, source);
	assert_eq!(prepared.global_budget["squared_update_units_hex"], "0");
	verify_retained(
		&candidate,
		&params,
		&prepared.descriptor,
		std::slice::from_ref(&prepared.patch),
		std::slice::from_ref(&prepared.member_budget),
		&prepared.global_budget,
	)
	.unwrap();
	params.members[0].edits[0].replacement_hex = "0100000000000000".into();
	assert!(prepare(&source, &params).is_err());
}

#[test]
fn actual_original_forward_keeps_the_trunk_after_an_owned_readout_edit() {
	for (source, pinned_sha) in MODELS {
		assert_eq!(sha(source), pinned_sha);
		let params = test_parameters(source, std::path::Path::new("/fixture/original.hcsnq"));
		let prepared = prepare(source, &params).unwrap();
		let candidate = replacement(source, &prepared);
		let before = decode_exact(source).unwrap();
		let after = decode_exact(&candidate).unwrap();
		for input in [vec![[0.0; 5]], vec![[0.125, -0.25, 0.5, -0.125, 0.25]; 3]] {
			let old = before.forward(&input, codec::TraceMode::Omit).unwrap();
			let new = after.forward(&input, codec::TraceMode::Omit).unwrap();
			assert_eq!(
				old.features.map(f64::to_bits),
				new.features.map(f64::to_bits)
			);
			assert_eq!(
				old.state.boundary.map(f64::to_bits),
				new.state.boundary.map(f64::to_bits)
			);
			assert_eq!(
				old.state.active.map(|row| row.map(f64::to_bits)),
				new.state.active.map(|row| row.map(f64::to_bits))
			);
			assert_eq!(
				old.state.age.map(|row| row.map(f64::to_bits)),
				new.state.age.map(|row| row.map(f64::to_bits))
			);
			assert_eq!(
				old.state.escape.map(f64::to_bits),
				new.state.escape.map(f64::to_bits)
			);
			for output in 0..10 {
				let mut expected = after.parameters()[156 + output];
				for feature in 0..8 {
					expected +=
						after.parameters()[76 + 10 * feature + output] * new.features[feature];
				}
				assert_eq!(expected.to_bits(), new.logits[output].to_bits());
			}
		}
	}
}
