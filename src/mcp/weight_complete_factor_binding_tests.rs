// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed synthetic complete-byte bindings; no native/model/norm evaluation.

use super::*;
use crate::mcp::weight_artifact::cohort::{Identity, Member};
use crate::mcp::weight_tensor::ExactElementEdit;
use std::io::Write;

fn pack(header: &str, payload: &[u8]) -> Vec<u8> {
	let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
	bytes.extend_from_slice(header.as_bytes());
	bytes.extend_from_slice(payload);
	bytes
}

fn header() -> Value {
	json!({
		"left":{"dtype":"F32","shape":[1,2],"data_offsets":[0,8]},
		"spare":{"dtype":"F32","shape":[1],"data_offsets":[8,12]},
		"right":{"dtype":"F32","shape":[1,1],"data_offsets":[12,16]},
	})
}

fn payload() -> Vec<u8> {
	[0x3f80_0000_u32, 0x8000_0000, 0x4040_0000, 0x3f80_0000]
		.iter()
		.flat_map(|word| word.to_le_bytes())
		.collect()
}

fn fixture() -> Vec<u8> {
	pack(&serde_json::to_string(&header()).unwrap(), &payload())
}

fn data_start(source: &[u8]) -> usize {
	8 + u64::from_le_bytes(source[..8].try_into().unwrap()) as usize
}

fn edit(index: u64, before: u32, after: u32) -> ExactElementEdit {
	ExactElementEdit {
		index,
		expected_hex: super::super::digest_hex(&before.to_le_bytes()),
		replacement_hex: super::super::digest_hex(&after.to_le_bytes()),
	}
}

fn member(name: &str, edits: Vec<ExactElementEdit>) -> Member {
	Member {
		tensor_name: name.into(),
		edits,
		maximum_update_l2_norm: 4.0,
	}
}

fn request(source: &[u8]) -> PatchParams {
	PatchParams {
		request_id: "a".repeat(64),
		path: "/synthetic/source.safetensors".into(),
		expected_sha256: sha256_hex(source),
		identity: Identity {
			code_sha256: "b".repeat(64),
			tensor_map_sha256: "c".repeat(64),
			data_manifest_sha256: "d".repeat(64),
			objective_sha256: "e".repeat(64),
			dependency_manifest_sha256: "f".repeat(64),
		},
		members: vec![
			member("right", vec![edit(0, 0x3f80_0000, 0x4000_0000)]),
			member("left", vec![edit(0, 0x3f80_0000, 0x4040_0000)]),
		],
		maximum_update_l2_norm: 4.0,
		training: TrainingContract::InferenceOnly,
	}
}

fn pairing() -> PairingDescription {
	PairingDescription {
		a_tensor: "left".into(),
		b_tensor: "right".into(),
		output_rows: 1,
		input_columns: 2,
		nominal_endpoint_rank: 1,
		layout: FactorLayout::RowMajor,
		scaling: ProductScaling::ExactRealUnscaledProduct,
		declared_semantics_sha256: "1".repeat(64),
	}
}

fn cap() -> AbsoluteSquaredCap {
	AbsoluteSquaredCap::from_unsigned_le(-596, &[0xff; 144]).unwrap()
}

fn literal_candidate(source: &[u8]) -> Vec<u8> {
	let start = data_start(source);
	let mut candidate = source.to_vec();
	candidate[start..start + 4].copy_from_slice(&0x4040_0000_u32.to_le_bytes());
	candidate[start + 12..start + 16].copy_from_slice(&0x4000_0000_u32.to_le_bytes());
	candidate
}

#[test]
fn complete_factor_exact_four_endpoints_and_whole_candidate_frame() {
	let source = fixture();
	let bound = bind_complete_factor_input(&source, &request(&source), &pairing(), cap()).unwrap();
	let wire = bound.prepared_request().wire_bytes();
	let data = data_start(&source);
	assert_eq!(&wire[16..24], &source[data..data + 8]);
	assert_eq!(&wire[24..28], &source[data + 12..data + 16]);
	assert_eq!(&wire[28..32], &0x4040_0000_u32.to_le_bytes());
	assert_eq!(&wire[32..36], &0x8000_0000_u32.to_le_bytes());
	assert_eq!(&wire[36..40], &0x4000_0000_u32.to_le_bytes());
	assert_eq!(bound.prepared_request().raw_changed_factor_words(), 2);
	let candidate = literal_candidate(&source);
	assert_eq!(
		bound.receipt().derived_candidate_sha256(),
		sha256_hex(&candidate)
	);
	assert_eq!(bound.receipt().source_sha256(), sha256_hex(&source));
	assert_eq!(bound.receipt().unedited_frame_bytes(), source.len() - 8);
	let matched = bound.compare_complete_candidate(&candidate).unwrap();
	assert_eq!(matched.bytes_compared(), source.len());
	assert_eq!(matched.scope(), BindingScope::InputBytesOnly);
}

#[test]
fn complete_factor_unedited_nonzero_and_signed_zero_words_are_not_padded() {
	let source = fixture();
	let mut req = request(&source);
	req.members.retain(|member| member.tensor_name == "right");
	let bound = bind_complete_factor_input(&source, &req, &pairing(), cap()).unwrap();
	let wire = bound.prepared_request().wire_bytes();
	assert_eq!(&wire[16..24], &wire[28..36]);
	assert_eq!(&wire[16..20], &0x3f80_0000_u32.to_le_bytes());
	assert_eq!(&wire[20..24], &0x8000_0000_u32.to_le_bytes());
	assert_eq!(bound.receipt().declared_edit_words(), 1);
}

#[test]
fn complete_factor_source_hash_and_actual_original_word_must_match() {
	let source = fixture();
	let req = request(&source);
	assert!(bind_complete_factor_input(&[], &req, &pairing(), cap()).is_err());
	let mut wrong_sha = req.clone();
	wrong_sha.expected_sha256 = "0".repeat(64);
	assert!(bind_complete_factor_input(&source, &wrong_sha, &pairing(), cap()).is_err());
	let mut stale = req.clone();
	stale.members[1].edits[0].expected_hex = "00000000".into();
	assert!(bind_complete_factor_input(&source, &stale, &pairing(), cap()).is_err());
	let mut drifted = source.clone();
	let offset = data_start(&source) + 8;
	drifted[offset] ^= 1;
	assert!(bind_complete_factor_input(&drifted, &req, &pairing(), cap()).is_err());
}

#[test]
fn complete_factor_duplicates_conflicts_cross_tensor_and_unmapped_edits_refuse() {
	let source = fixture();
	for conflicting in [false, true] {
		let mut req = request(&source);
		let mut repeated = req.members[1].edits[0].clone();
		if conflicting {
			repeated.replacement_hex = "0000803f".into();
		}
		req.members[1].edits.push(repeated);
		assert!(bind_complete_factor_input(&source, &req, &pairing(), cap()).is_err());
	}
	let mut cross = request(&source);
	cross.members[1].edits[0].index = 3;
	assert!(bind_complete_factor_input(&source, &cross, &pairing(), cap()).is_err());
	let mut repeated_member = request(&source);
	repeated_member
		.members
		.push(repeated_member.members[0].clone());
	assert!(bind_complete_factor_input(&source, &repeated_member, &pairing(), cap()).is_err());
	let mut outside = request(&source);
	outside
		.members
		.push(member("spare", vec![edit(0, 0x4040_0000, 0)]));
	assert!(bind_complete_factor_input(&source, &outside, &pairing(), cap()).is_err());
}

#[test]
fn complete_factor_exact_shape_dtype_and_explicit_named_pair_are_required() {
	let mut wrong_shape = header();
	wrong_shape["left"]["shape"] = json!([2, 1]);
	let mut wrong_dtype = header();
	wrong_dtype["left"]["dtype"] = json!("F64");
	wrong_dtype["left"]["shape"] = json!([1, 1]);
	for document in [wrong_shape, wrong_dtype] {
		let source = pack(&serde_json::to_string(&document).unwrap(), &payload());
		assert!(bind_complete_factor_input(&source, &request(&source), &pairing(), cap()).is_err());
	}
	let source = fixture();
	let mut req = request(&source);
	req.members.retain(|member| member.tensor_name == "right");
	let mut missing = pairing();
	missing.a_tensor = "absent".into();
	assert!(bind_complete_factor_input(&source, &req, &missing, cap()).is_err());
	let mut same = pairing();
	same.a_tensor = same.b_tensor.clone();
	assert!(bind_complete_factor_input(&source, &req, &same, cap()).is_err());
}

#[test]
fn complete_factor_reuses_global_overlap_gap_trailing_and_duplicate_key_rejection() {
	let mut overlap = header();
	overlap["right"]["data_offsets"] = json!([8, 12]);
	let overlapping = pack(&serde_json::to_string(&overlap).unwrap(), &payload());
	let mut gap = header();
	gap["right"]["data_offsets"] = json!([13, 17]);
	let p = payload();
	let mut gap_payload = p[..12].to_vec();
	gap_payload.push(0);
	gap_payload.extend_from_slice(&p[12..]);
	let gapped = pack(&serde_json::to_string(&gap).unwrap(), &gap_payload);
	let mut trailing = fixture();
	trailing.push(0);
	let duplicate_header = concat!(
		r#"{"left":{"dtype":"F32","shape":[1,2],"data_offsets":[0,8]},"#,
		r#""left":{"dtype":"F32","shape":[1,2],"data_offsets":[0,8]},"#,
		r#""spare":{"dtype":"F32","shape":[1],"data_offsets":[8,12]},"#,
		r#""right":{"dtype":"F32","shape":[1,1],"data_offsets":[12,16]}}"#,
	);
	let duplicate = pack(duplicate_header, &payload());
	for source in [overlapping, gapped, trailing, duplicate] {
		assert!(bind_complete_factor_input(&source, &request(&source), &pairing(), cap()).is_err());
	}
}

#[test]
fn complete_factor_finite_full_endpoints_and_exact_four_byte_edit_words() {
	let mut source = fixture();
	let offset = data_start(&source) + 4;
	source[offset..offset + 4].copy_from_slice(&0x7fc0_0001_u32.to_le_bytes());
	assert!(bind_complete_factor_input(&source, &request(&source), &pairing(), cap()).is_err());
	let source = fixture();
	for replacement in [
		"0100c07f",
		"0000803F",
		"0000",
		"0000000000000000",
		"zzzzzzzz",
	] {
		let mut req = request(&source);
		req.members[0].edits[0].replacement_hex = replacement.into();
		assert!(bind_complete_factor_input(&source, &req, &pairing(), cap()).is_err());
	}
}

#[test]
fn complete_factor_original_1024_total_and_32_member_caps_are_not_widened() {
	let h = json!({
		"left":{"dtype":"F32","shape":[2,768],"data_offsets":[0,6144]},
		"right":{"dtype":"F32","shape":[4,2],"data_offsets":[6144,6176]},
	});
	let source = pack(&serde_json::to_string(&h).unwrap(), &vec![0; 6176]);
	let mut pair = pairing();
	pair.output_rows = 4;
	pair.input_columns = 768;
	pair.nominal_endpoint_rank = 2;
	let mut req = request(&source);
	req.members = vec![
		member("left", (0..1019).map(|index| edit(index, 0, 0)).collect()),
		member("right", (0..5).map(|index| edit(index, 0, 0)).collect()),
	];
	let bound = bind_complete_factor_input(&source, &req, &pair, cap()).unwrap();
	assert_eq!(bound.receipt().declared_edit_words(), 1024);
	assert_eq!(bound.prepared_request().raw_changed_factor_words(), 0);
	req.members[0].edits.push(edit(1019, 0, 0));
	assert!(bind_complete_factor_input(&source, &req, &pair, cap()).is_err());
	let small = fixture();
	let mut too_many_members = request(&small);
	too_many_members.members = vec![too_many_members.members[0].clone(); 33];
	assert!(bind_complete_factor_input(&small, &too_many_members, &pairing(), cap()).is_err());
}

#[test]
fn complete_factor_scaling_layout_and_semantic_declaration_are_closed() {
	let original = serde_json::to_value(pairing()).unwrap();
	let mut no_scaling = original.clone();
	no_scaling.as_object_mut().unwrap().remove("scaling");
	let mut other_layout = original.clone();
	other_layout["layout"] = json!("column_major");
	let mut other_scaling = original.clone();
	other_scaling["scaling"] = json!("alpha_over_r");
	let mut extra_authority = original;
	extra_authority["owner_admitted"] = json!(true);
	for value in [no_scaling, other_layout, other_scaling, extra_authority] {
		assert!(serde_json::from_value::<PairingDescription>(value).is_err());
	}
	let source = fixture();
	let mut pair = pairing();
	pair.declared_semantics_sha256.clear();
	assert!(bind_complete_factor_input(&source, &request(&source), &pair, cap()).is_err());
}

#[test]
fn complete_factor_complete_candidate_comparison_rejects_any_unedited_byte_drift() {
	let source = fixture();
	let bound = bind_complete_factor_input(&source, &request(&source), &pairing(), cap()).unwrap();
	let candidate = literal_candidate(&source);
	let start = data_start(&source);
	for offset in [8, start + 4, start + 8, start, start + 12] {
		let mut altered = candidate.clone();
		altered[offset] ^= 1;
		assert!(bound.compare_complete_candidate(&altered).is_err());
	}
	assert!(bound
		.compare_complete_candidate(&candidate[..candidate.len() - 1])
		.is_err());
}

#[test]
fn complete_factor_same_original_parser_file_and_memory_descriptor_path() {
	let source = fixture();
	let memory =
		super::super::parser::inspect_complete_tensor_pair(&source, ["left", "right"]).unwrap();
	let mut file = tempfile::tempfile().unwrap();
	file.write_all(&source).unwrap();
	let original = super::super::parser::inspect_file(
		&mut file,
		&super::super::parser::WorkerRequest::Directory,
	)
	.unwrap();
	let rows = original["result"]["tensors"].as_array().unwrap();
	let left = rows.iter().find(|row| row["name"] == "left").unwrap();
	let right = rows.iter().find(|row| row["name"] == "right").unwrap();
	assert_eq!(&memory.first, left);
	assert_eq!(&memory.second, right);
	assert_eq!(
		memory.header_bytes,
		original["source"]["header_bytes"].as_u64().unwrap()
	);
	assert_eq!(
		memory.header_sha256,
		original["source"]["header_sha256"].as_str().unwrap()
	);
}

#[test]
fn complete_factor_binding_is_not_flat_norm_or_owner_admission() {
	let source = fixture();
	let mut req = request(&source);
	// Nonzero requested changes cannot satisfy a zero flat update radius.
	// Byte binding intentionally makes no claim that the old budget passed.
	req.maximum_update_l2_norm = 0.0;
	for member in &mut req.members {
		member.maximum_update_l2_norm = 0.0;
	}
	let explicit_zero = AbsoluteSquaredCap::from_unsigned_le(-596, &[0; 144]).unwrap();
	let bound = bind_complete_factor_input(&source, &req, &pairing(), explicit_zero).unwrap();
	assert_eq!(bound.receipt().scope(), BindingScope::InputBytesOnly);
	assert_eq!(
		bound.prepared_request().cap().unsigned_le_bytes(),
		&[0; 144]
	);
	let record = serde_json::to_value(bound.receipt()).unwrap();
	assert_eq!(record["scope"], "input_bytes_only");
	assert!(record.get("owner_admitted").is_none());
	assert!(record.get("quality_passed").is_none());
}
