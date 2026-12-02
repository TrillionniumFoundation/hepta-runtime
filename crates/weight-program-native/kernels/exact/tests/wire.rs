// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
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

use hepta_exact_core::wire;

fn one_node() -> Vec<u8> {
	let mut out = wire::MAGIC.to_vec();
	out.extend_from_slice(&1u32.to_le_bytes());
	out.extend_from_slice(&0u32.to_le_bytes());
	out.extend_from_slice(&[1, 0, 0, 0]);
	out.extend_from_slice(&0u32.to_le_bytes());
	out.extend_from_slice(&[0, 0b11_0001, 0, 0]);
	for _ in 0..6 {
		out.extend_from_slice(&0u64.to_le_bytes());
	}
	out.extend_from_slice(&[0u8; 12]);
	out.push(0);
	out
}

#[test]
fn complete_wire_round_trip_into_validated_graph() {
	let (graph, actions) = wire::decode(&one_node()).unwrap();
	assert_eq!(graph.node_count(), 1);
	assert_eq!(actions, vec![vec![0]]);
	assert_eq!(
		graph.evaluate(&actions[0]).unwrap()[0]
			.canonical_parts()
			.unwrap(),
		("0".into(), 0)
	);
}

#[test]
fn truncation_trailing_reserved_and_count_bounds_are_rejected() {
	let raw = one_node();
	for cut in [0, 7, 19, 25, raw.len() - 1] {
		assert!(wire::decode(&raw[..cut]).is_err());
	}
	let mut trailing = raw.clone();
	trailing.push(0);
	assert!(wire::decode(&trailing).is_err());
	let mut reserved = raw.clone();
	reserved[17] = 1;
	assert!(wire::decode(&reserved).is_err());
	let mut no_policies = raw.clone();
	no_policies[16] = 0;
	assert!(wire::decode(&no_policies).is_err());
	let mut excessive = raw.clone();
	excessive[8..12].copy_from_slice(&20_001u32.to_le_bytes());
	assert!(wire::decode(&excessive).is_err());
	let mut magic = raw;
	magic[0] = 0;
	assert!(wire::decode(&magic).is_err());
}
