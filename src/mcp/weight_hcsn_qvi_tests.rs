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

fn semantic_plan_params(source: &[u8]) -> ReadoutPlanParams {
	ReadoutPlanParams {
		source_hex: crate::mcp::weight_artifact::hex(source),
		expected_sha256: sha(source),
		request_id: "01".repeat(32),
		path: "/not-opened/semantic-source.hcsnq".into(),
		data_manifest_sha256: "04".repeat(32),
		dependency_manifest_sha256: "06".repeat(32),
		maximum_update_l2_norm: 0.0,
		edits: Vec::new(),
	}
}

#[test]
fn semantic_readout_map_covers_both_complete_original_sources() {
	for (source, pinned_sha) in MODELS {
		assert_eq!(sha(source), pinned_sha);
		let inspected = readout_plan(semantic_plan_params(source)).unwrap();
		assert_eq!(inspected["mode"], "inspect_only");
		assert!(inspected["proposed_patch"].is_null());
		assert_eq!(inspected["native_hia_executed"], false);
		assert_eq!(inspected["behavior_evaluated"], false);
		assert_eq!(inspected["source_file_opened"], false);
		let coordinates = inspected["coordinates"].as_array().unwrap();
		assert_eq!(coordinates.len(), 90);
		for (row, expected) in [
			(
				0,
				serde_json::json!({"kind":"mean_boundary","cell":4,"output":0}),
			),
			(
				39,
				serde_json::json!({"kind":"mean_boundary","cell":7,"output":9}),
			),
			(
				40,
				serde_json::json!({"kind":"final_boundary","cell":4,"output":0}),
			),
			(
				79,
				serde_json::json!({"kind":"final_boundary","cell":7,"output":9}),
			),
			(80, serde_json::json!({"kind":"bias","output":0})),
			(89, serde_json::json!({"kind":"bias","output":9})),
		] {
			assert_eq!(coordinates[row]["coordinate"], expected);
		}
		let mut params = semantic_plan_params(source);
		let mut covered = std::collections::BTreeSet::new();
		for row in coordinates {
			let index = row["parameter_index"].as_u64().unwrap() as usize;
			let at = row["file_offset"].as_u64().unwrap() as usize;
			assert!(covered.insert(index));
			assert!((76..166).contains(&index));
			assert_eq!(at, 198 + 8 * index);
			assert_eq!(row["width"], 8);
			assert_eq!(
				row["expected_hex"],
				crate::mcp::weight_artifact::hex(&source[at..at + 8])
			);
			params.edits.push(ReadoutEdit {
				coordinate: serde_json::from_value(row["coordinate"].clone()).unwrap(),
				replacement_hex: row["expected_hex"].as_str().unwrap().into(),
			});
		}
		assert_eq!(covered, (76..166).collect());
		let planned = readout_plan(params).unwrap();
		let patch: PatchParams = serde_json::from_value(planned["proposed_patch"].clone()).unwrap();
		assert_eq!(patch.members[0].edits.len(), 90);
		let admitted = prepare(source, &patch).unwrap();
		assert_eq!(replacement(source, &admitted), source);
		assert_eq!(planned["native_format"]["candidate_sha256"], pinned_sha);
		assert_eq!(planned["global_budget"]["elements_checked"], 166);
		assert_eq!(planned["global_budget"]["squared_update_units_hex"], "0");
	}
}

#[test]
fn named_readout_proposal_retains_signed_zero_and_original_exact_budget() {
	let mut values = [0.0; 166];
	values[156] = -0.0;
	let source = codec::Model::from_parameters(values).unwrap().encode();
	let mut params = semantic_plan_params(&source);
	params.edits.push(ReadoutEdit {
		coordinate: ReadoutCoordinate::Bias { output: 0 },
		replacement_hex: "0000000000000000".into(),
	});
	let report = readout_plan(params.clone()).unwrap();
	let patch: PatchParams = serde_json::from_value(report["proposed_patch"].clone()).unwrap();
	assert_eq!(patch.members[0].edits[0].index, 156);
	assert_eq!(patch.members[0].edits[0].expected_hex, "0000000000000080");
	let admitted = prepare(&source, &patch).unwrap();
	let candidate = replacement(&source, &admitted);
	assert_ne!(candidate, source);
	assert_eq!(&candidate[..806], &source[..806]);
	verify_retained(
		&candidate,
		&patch,
		&admitted.descriptor,
		std::slice::from_ref(&admitted.patch),
		std::slice::from_ref(&admitted.member_budget),
		&admitted.global_budget,
	)
	.unwrap();
	params.edits[0].replacement_hex = "0100000000000000".into();
	assert!(readout_plan(params).is_err());
}

#[test]
fn semantic_readout_plan_refuses_source_or_coordinate_rebinding() {
	let source = MODELS[0].0;
	let original = semantic_plan_params(source);
	let mut bad = original.clone();
	bad.expected_sha256 = "00".repeat(32);
	assert!(readout_plan(bad).is_err());
	let mut changed = source.to_vec();
	changed[0] ^= 1;
	assert!(readout_plan(semantic_plan_params(&changed)).is_err());
	let mut short = original.clone();
	short.source_hex.pop();
	assert!(readout_plan(short).is_err());
	let mut uppercase = original.clone();
	uppercase.source_hex.replace_range(..2, "4A");
	assert!(readout_plan(uppercase).is_err());
	for coordinate in [
		ReadoutCoordinate::MeanBoundary { cell: 3, output: 0 },
		ReadoutCoordinate::FinalBoundary { cell: 8, output: 0 },
		ReadoutCoordinate::MeanBoundary {
			cell: 4,
			output: 10,
		},
		ReadoutCoordinate::Bias { output: 10 },
	] {
		let mut bad = original.clone();
		bad.edits.push(ReadoutEdit {
			coordinate,
			replacement_hex: "0000000000000000".into(),
		});
		assert!(readout_plan(bad).is_err());
	}
	let edit = ReadoutEdit {
		coordinate: ReadoutCoordinate::Bias { output: 0 },
		replacement_hex: "0000000000000000".into(),
	};
	let mut duplicate = original.clone();
	duplicate.edits = vec![edit.clone(), edit.clone()];
	assert!(readout_plan(duplicate).is_err());
	for replacement_hex in [
		"00000000",
		"000000000000F03F",
		"000000000000f07f",
		"000000000000f87f",
	] {
		let mut bad = original.clone();
		bad.edits = vec![ReadoutEdit {
			replacement_hex: replacement_hex.into(),
			..edit.clone()
		}];
		assert!(readout_plan(bad).is_err());
	}
	assert!(serde_json::from_value::<ReadoutCoordinate>(
		serde_json::json!({"kind":"bias","output":0,"parameter_index":68})
	)
	.is_err());
	assert!(serde_json::from_value::<ReadoutCoordinate>(
		serde_json::json!({"kind":"initial_boundary","cell":0})
	)
	.is_err());
}
