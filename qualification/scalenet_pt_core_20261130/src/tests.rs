// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;

fn u16_put(raw: &mut [u8], at: usize, value: u16) {
	raw[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn u32_put(raw: &mut [u8], at: usize, value: u32) {
	raw[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn make_fixture(descriptor: bool, wide: bool) -> (Vec<u8>, ProfilePin, Vec<u8>) {
	let mut payloads = vec![
		(
			"fixture/data.pkl".to_owned(),
			b"public unit fixture; never unpickled".to_vec(),
		),
		("fixture/byteorder".to_owned(), b"little".to_vec()),
		("fixture/version".to_owned(), b"3\n".to_vec()),
		(
			"fixture/.data/serialization_id".to_owned(),
			b"public-fixture".to_vec(),
		),
		("fixture/.format_version".to_owned(), b"1".to_vec()),
		("fixture/.storage_alignment".to_owned(), b"64".to_vec()),
	];
	let mut tensors = Vec::new();
	let mut proposal = Vec::new();
	for index in 0..30 {
		let selected = index < 4;
		let count = if selected { COUNTS[index] } else { 8 };
		let value = index as f32 + 0.25;
		let raw: Vec<u8> = (0..count).flat_map(|_| value.to_le_bytes()).collect();
		payloads.push((format!("fixture/data/{index}"), raw));
		tensors.push(TensorPin {
			name: if selected {
				SELECTED[index].into()
			} else {
				format!("guard_{index}")
			},
			dtype: "F32".into(),
			shape: if selected {
				vec![if index == 0 { 3 } else { 16 }, 64]
			} else {
				vec![8]
			},
			stride: if selected { vec![64, 1] } else { vec![1] },
			storage_key: index.to_string(),
			storage_offset_words: 0,
			storage_words: count,
		});
		if selected {
			proposal.extend((0..count).flat_map(|_| (value + 0.5).to_le_bytes()));
		}
	}
	let mut bytes = Vec::new();
	let mut central = Vec::new();
	for (name, payload) in &payloads {
		let local = bytes.len();
		let crc = crc32fast::hash(payload);
		let flags = if descriptor { 8 } else { 0 };
		let mut header = vec![0; 30];
		u32_put(&mut header, 0, 0x0403_4b50);
		u16_put(&mut header, 4, 20);
		u16_put(&mut header, 6, flags);
		if !descriptor {
			u32_put(&mut header, 14, crc);
			u32_put(&mut header, 18, payload.len() as u32);
			u32_put(&mut header, 22, payload.len() as u32);
		}
		u16_put(&mut header, 26, name.len() as u16);
		bytes.extend(header);
		bytes.extend(name.as_bytes());
		bytes.extend(payload);
		if descriptor {
			bytes.extend(0x0807_4b50_u32.to_le_bytes());
			bytes.extend(crc.to_le_bytes());
			if wide {
				bytes.extend((payload.len() as u64).to_le_bytes());
				bytes.extend((payload.len() as u64).to_le_bytes());
			} else {
				bytes.extend((payload.len() as u32).to_le_bytes());
				bytes.extend((payload.len() as u32).to_le_bytes());
			}
		}
		let mut cd = vec![0; 46];
		u32_put(&mut cd, 0, 0x0201_4b50);
		u16_put(&mut cd, 4, 20);
		u16_put(&mut cd, 6, 20);
		u16_put(&mut cd, 8, flags);
		u32_put(&mut cd, 16, crc);
		u32_put(&mut cd, 20, payload.len() as u32);
		u32_put(&mut cd, 24, payload.len() as u32);
		u16_put(&mut cd, 28, name.len() as u16);
		u32_put(&mut cd, 42, local as u32);
		central.extend(cd);
		central.extend(name.as_bytes());
	}
	let start = bytes.len();
	bytes.extend(&central);
	let mut end = vec![0; 22];
	u32_put(&mut end, 0, 0x0605_4b50);
	u16_put(&mut end, 8, 36);
	u16_put(&mut end, 10, 36);
	u32_put(&mut end, 12, central.len() as u32);
	u32_put(&mut end, 16, start as u32);
	bytes.extend(end);
	let members = zip::parse(&bytes)
		.unwrap()
		.into_iter()
		.map(|m| MemberPin {
			name: m.name,
			bytes: m.payload.len(),
			sha256: sha(&bytes[m.payload.clone()]),
			local_header_offset: m.local,
			payload_offset: m.payload.start,
			flags: m.flags,
			crc32: m.crc,
		})
		.collect();
	let pin = ProfilePin {
		name: "PUBLIC_MANUFACTURED_ONLY".into(),
		checkpoint_bytes: bytes.len(),
		checkpoint_sha256: sha(&bytes),
		pickle_sha256: sha(&payloads[0].1),
		layout: Some(LayoutPin {
			archive_prefix: "fixture".into(),
			members,
			tensors,
		}),
	};
	(bytes, pin, proposal)
}

#[test]
fn exact_four_storage_edit_and_whole_original_copy() {
	for (descriptor, wide) in [(false, false), (true, false), (true, true)] {
		let (parent, pin, proposal) = make_fixture(descriptor, wide);
		let source = admit_public_fixture(&parent, &serde_json::to_vec(&pin).unwrap()).unwrap();
		let prepared = prepare_public_fixture(&source, &proposal).unwrap();
		assert_eq!(prepared.original_bytes(), parent);
		assert_ne!(prepared.candidate_bytes(), parent);
		assert_eq!(zip::parse(prepared.candidate_bytes()).unwrap().len(), 36);
		assert_eq!(prepared.receipt()["all_other_bytes_identical"], true);
		assert_eq!(
			prepared.receipt()["original_source_hash_and_fixed_layout_authenticated"],
			false
		);
		assert_eq!(prepared.receipt()["mutation_authority_granted"], false);
	}
}
#[test]
fn keep_is_complete_file_byte_identical() {
	let (parent, pin, _) = make_fixture(true, false);
	let source = admit_public_fixture(&parent, &serde_json::to_vec(&pin).unwrap()).unwrap();
	let proposal: Vec<u8> = source
		.0
		.selected
		.iter()
		.flat_map(|m| parent[m.payload.clone()].iter().copied())
		.collect();
	let prepared = prepare_public_fixture(&source, &proposal).unwrap();
	assert_eq!(prepared.candidate_bytes(), parent);
	assert_eq!(prepared.receipt()["exact_no_op"], true);
}
#[test]
fn nonfinite_and_wrong_extent_proposals_refused() {
	let (parent, pin, mut proposal) = make_fixture(true, false);
	let source = admit_public_fixture(&parent, &serde_json::to_vec(&pin).unwrap()).unwrap();
	assert!(prepare_public_fixture(&source, &proposal[..proposal.len() - 4]).is_err());
	proposal[..4].copy_from_slice(&f32::INFINITY.to_le_bytes());
	assert!(prepare_public_fixture(&source, &proposal).is_err());
	proposal[..4].copy_from_slice(&f32::NAN.to_le_bytes());
	assert!(prepare_public_fixture(&source, &proposal).is_err());
}
#[test]
fn whole_file_and_storage_pins_both_required() {
	let (mut parent, pin, _) = make_fixture(false, false);
	parent[50] ^= 1;
	assert!(admit_public_fixture(&parent, &serde_json::to_vec(&pin).unwrap()).is_err());
	let (parent, mut pin, _) = make_fixture(false, false);
	pin.layout.as_mut().unwrap().members[5].sha256 = "0".repeat(64);
	assert!(admit_public_fixture(&parent, &serde_json::to_vec(&pin).unwrap()).is_err());
}
#[test]
fn selected_alias_and_noncontiguous_mapping_refused() {
	let (parent, mut pin, _) = make_fixture(false, false);
	pin.layout.as_mut().unwrap().tensors[29].storage_key = "0".into();
	assert!(admit_public_fixture(&parent, &serde_json::to_vec(&pin).unwrap()).is_err());
	let (parent, mut pin, _) = make_fixture(false, false);
	pin.layout.as_mut().unwrap().tensors[0].stride = vec![1, 3];
	assert!(admit_public_fixture(&parent, &serde_json::to_vec(&pin).unwrap()).is_err());
}
#[test]
fn directory_overlap_and_encryption_refused() {
	let (mut parent, _, _) = make_fixture(false, false);
	let members = zip::parse(&parent).unwrap();
	let offset = members[1].central + 42;
	u32_put(&mut parent, offset, members[0].local as u32);
	assert!(zip::parse(&parent).is_err());
	let (mut parent, _, _) = make_fixture(false, false);
	let members = zip::parse(&parent).unwrap();
	u16_put(&mut parent, members[0].central + 8, 1);
	assert!(zip::parse(&parent).is_err());
}
#[test]
fn descriptor_crc_and_complete_member_crc_refused() {
	let (mut parent, _, _) = make_fixture(true, true);
	let members = zip::parse(&parent).unwrap();
	parent[members[0].payload.end + 4] ^= 1;
	assert!(zip::parse(&parent).is_err());
	let (mut parent, _, _) = make_fixture(true, false);
	let members = zip::parse(&parent).unwrap();
	parent[members[35].payload.start] ^= 1;
	assert!(zip::parse(&parent).is_err());
}
#[test]
fn old_profile_identity_cannot_be_used_without_layout() {
	let pins = original_profiles().unwrap();
	assert_eq!(pins.profiles.len(), 2);
	assert!(pins
		.profiles
		.iter()
		.all(|pin| pin.checkpoint_bytes == 4_200_045));
	let (parent, _, _) = make_fixture(false, false);
	assert!(admit_original(&parent).is_err());
}

#[test]
fn bounded_zip64_footer_must_agree_with_all_classic_fields() {
	let (mut parent, _, _) = make_fixture(true, true);
	let eocd = parent.split_off(parent.len() - 22);
	let central_length = u32::from_le_bytes(eocd[12..16].try_into().unwrap()) as u64;
	let central_start = u32::from_le_bytes(eocd[16..20].try_into().unwrap()) as u64;
	let record_offset = parent.len() as u64;
	let mut record = vec![0_u8; 76];
	u32_put(&mut record, 0, 0x0606_4b50);
	record[4..12].copy_from_slice(&44_u64.to_le_bytes());
	record[24..32].copy_from_slice(&36_u64.to_le_bytes());
	record[32..40].copy_from_slice(&36_u64.to_le_bytes());
	record[40..48].copy_from_slice(&central_length.to_le_bytes());
	record[48..56].copy_from_slice(&central_start.to_le_bytes());
	u32_put(&mut record, 56, 0x0706_4b50);
	record[64..72].copy_from_slice(&record_offset.to_le_bytes());
	u32_put(&mut record, 72, 1);
	parent.extend(record);
	parent.extend(eocd);
	assert!(zip::parse(&parent).is_ok());
	parent[record_offset as usize + 32] ^= 1;
	assert!(zip::parse(&parent).is_err());
}
