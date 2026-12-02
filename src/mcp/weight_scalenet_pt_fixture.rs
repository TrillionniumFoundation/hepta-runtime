// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Public deterministic ZIP bytes for ownership/crash controls. No pickle or model execution.
use serde_json::json;

fn u16_put(raw: &mut [u8], at: usize, value: u16) {
	raw[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn u32_put(raw: &mut [u8], at: usize, value: u32) {
	raw[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

pub(in crate::mcp) fn bytes() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
	let names = ["center", "head.0.weight", "head.1.weight", "head.2.weight"];
	let counts = [192, 1024, 1024, 1024];
	let mut payloads = vec![
		(
			"fixture/data.pkl".to_owned(),
			b"manufactured resource fixture; never unpickled".to_vec(),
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
		let count = if selected { counts[index] } else { 8 };
		let value = index as f32 + 0.25;
		payloads.push((
			format!("fixture/data/{index}"),
			(0..count).flat_map(|_| value.to_le_bytes()).collect(),
		));
		tensors.push(json!({
			"name":if selected {names[index].to_owned()} else {format!("guard_{index}")},
			"dtype":"F32","shape":if selected {vec![if index==0 {3}else{16},64]}else{vec![8]},
			"stride":if selected {vec![64,1]}else{vec![1]},"storage_key":index.to_string(),
			"storage_offset_words":0,"storage_words":count
		}));
		if selected {
			proposal.extend((0..count).flat_map(|_| (value + 0.5).to_le_bytes()));
		}
	}
	let mut bytes = Vec::new();
	let mut central = Vec::new();
	let mut members = Vec::new();
	for (name, payload) in &payloads {
		let local = bytes.len();
		let crc = crc32fast::hash(payload);
		let mut header = vec![0; 30];
		u32_put(&mut header, 0, 0x0403_4b50);
		u16_put(&mut header, 4, 20);
		u32_put(&mut header, 14, crc);
		u32_put(&mut header, 18, payload.len() as u32);
		u32_put(&mut header, 22, payload.len() as u32);
		u16_put(&mut header, 26, name.len() as u16);
		bytes.extend(header);
		bytes.extend(name.as_bytes());
		let offset = bytes.len();
		bytes.extend(payload);
		members.push(
			json!({"name":name,"bytes":payload.len(),"sha256":super::fixed::sha(payload),
			"local_header_offset":local,"payload_offset":offset,"flags":0,"crc32":crc}),
		);
		let mut cd = vec![0; 46];
		u32_put(&mut cd, 0, 0x0201_4b50);
		u16_put(&mut cd, 4, 20);
		u16_put(&mut cd, 6, 20);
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
	let pin = json!({"name":"PUBLIC_MANUFACTURED_ONLY","checkpoint_bytes":bytes.len(),
		"checkpoint_sha256":super::fixed::sha(&bytes),"pickle_sha256":super::fixed::sha(&payloads[0].1),
		"layout":{"archive_prefix":"fixture","members":members,"tensors":tensors}});
	(bytes, serde_json::to_vec(&pin).unwrap(), proposal)
}

pub(in crate::mcp) fn proposal() -> super::ResearchProposal {
	let (parent, descriptor, words) = bytes();
	super::fixture(&parent, &descriptor, &words).unwrap()
}
