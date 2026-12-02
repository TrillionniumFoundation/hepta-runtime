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

//! Cross-module controls attack checkpoint/anchor/cache/candidate bindings and rollback.
use hepta_weight_program_native::{
	admission::{Family, Model},
	json as encoding, request, transaction,
};
use serde_json::{json, Value};
fn w(x: f64) -> String {
	format!("{:016x}", x.to_bits())
}
fn f32_model(x: f32) -> Vec<u8> {
	let header = br#"{"weight":{"dtype":"F32","shape":[1,1],"data_offsets":[0,4]}}"#;
	let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
	bytes.extend(header);
	bytes.extend(x.to_le_bytes());
	bytes
}
fn checkpoint(bytes: &[u8], family: &str) -> Value {
	json!({"family":family,"sha256":encoding::sha(bytes),"bytes_hex":encoding::hex(bytes)})
}
fn transact(parent: &[u8], anchor: &[u8], delta: f64, target: f32, radius: f64) -> Value {
	json!({"operation":"transact","parent":checkpoint(parent,"safetensors_f32"),"anchor":checkpoint(anchor,"safetensors_f32"),
 "radius_word":w(radius),"program":[{"target":"weight","rect":[0,1,0,1],"operation":{"opcode":"add","alpha_word":w(1.),"delta_words":[w(delta)]}}],
 "gate":{"kind":"f32_linear_mse","tensor":"weight","input_words":[["3f800000"]],"target_words":[[format!("{:08x}",target.to_bits())]],"bias_words":null,"minimum_gain_word":w(0.),"preserve":[]}})
}
fn run(value: Value) -> Value {
	transaction::run(request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()).unwrap()
}
#[test]
fn f32_same_candidate_accepts_closed_exact_budget() {
	let parent = f32_model(1.);
	let r = run(transact(&parent, &parent, 1., 2., 1.));
	assert_eq!(r["accepted"], true);
	assert_eq!(r["anchor_budget_pass"], true);
	let bytes = encoding::unhex(r["final_checkpoint_hex"].as_str().unwrap(), 1000).unwrap();
	assert_eq!(&bytes[..bytes.len() - 4], &parent[..parent.len() - 4]);
	assert_eq!(&bytes[bytes.len() - 4..], &2f32.to_le_bytes());
}
#[test]
fn f32_quality_rejection_restores_all_source_bytes() {
	let parent = f32_model(1.);
	let r = run(transact(&parent, &parent, 1., 1., 1.));
	assert_eq!(r["accepted"], false);
	assert_eq!(r["rollback_words_verified"], true);
	assert_eq!(r["final_checkpoint_hex"], encoding::hex(&parent));
}
#[test]
fn cumulative_anchor_cannot_be_reset_by_new_session_parent() {
	let anchor = f32_model(0.);
	let parent = f32_model(1.);
	let r = run(transact(&parent, &anchor, 0.5, 1.5, 1.));
	assert_eq!(r["accepted"], false);
	assert_eq!(r["anchor_budget_pass"], false);
	assert_eq!(r["final_checkpoint_hex"], encoding::hex(&parent));
}
#[test]
fn source_admission_rejects_duplicate_keys_overlap_and_unsupported_storage() {
	assert!(encoding::parse(br#"{"x":{"y":1,"y":2}}"#).is_err());
	let header=br#"{"a":{"dtype":"F32","shape":[1,1],"data_offsets":[0,4]},"b":{"dtype":"F32","shape":[1,1],"data_offsets":[0,4]}}"#;
	let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
	bytes.extend(header);
	bytes.extend(1f32.to_le_bytes());
	assert!(Model::admit(
		Family::SafetensorsF32,
		bytes.clone(),
		&encoding::sha(&bytes)
	)
	.is_err());
	let mut bad = transact(&f32_model(1.), &f32_model(1.), 1., 2., 1.);
	bad["program"][0]["operation"]["opcode"] = json!("gemv");
	assert!(request::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
}
fn neuron() -> Vec<u8> {
	let mut w1 = vec![vec![0.; 85]; 48];
	w1[0][0] = -0.;
	w1[0][1] = f64::from_bits(1);
	serde_json::to_vec(&json!({"schema":"joint-policy-v1","family":"renewal","n_grid":31,"public_dimensions":43,"head_dimensions":[85,48,4],"parameter_count":4332,"fit":11,"network":{"w1":w1,"b1":vec![0.;48],"w2":vec![vec![0.;48];4],"b2":vec![0.;4]},"metadata":{"signed":-0.0}})).unwrap()
}
fn graph_packet(unreachable: bool) -> Vec<u8> {
	let n = if unreachable { 3u32 } else { 2u32 };
	let mut b = b"HNDAG001".to_vec();
	b.extend(n.to_le_bytes());
	b.extend(0u32.to_le_bytes());
	b.extend([1, 0, 0, 0]);
	for i in 0..n {
		b.extend(i.to_le_bytes());
	}
	for i in 0..n {
		let tick = if i == 2 { 6 } else { i as u8 };
		let mask = if i == 0 { 0x33 } else { 0x31 };
		b.extend([tick, mask, 0, 0]);
		let terminal = if i == 0 {
			-0.5
		} else if i == 1 {
			1.0
		} else {
			-1.0
		};
		for a in 0..6 {
			b.extend(
				(if a == 5 { terminal } else { 0f64 })
					.to_bits()
					.to_le_bytes(),
			);
		}
		for action in 1..=3 {
			if i == 0 && action == 1 {
				b.extend([1, 0, 0, 0]);
				b.extend(1f64.to_bits().to_le_bytes());
				b.extend(1u32.to_le_bytes());
				b.extend(0f64.to_bits().to_le_bytes());
			} else {
				b.extend([0, 0, 0, 0]);
			}
		}
	}
	b.extend(vec![0; n as usize]);
	b
}
fn ndu_request(include_q: bool, unreachable: bool, global: bool) -> Value {
	let source = neuron();
	let admitted = Model::admit(
		Family::HeptaNeuronF64FrozenHidden,
		source.clone(),
		&encoding::sha(&source),
	)
	.unwrap();
	let n = if unreachable { 3usize } else { 2usize };
	let graph = graph_packet(unreachable);
	let graph_sha = encoding::sha(&graph);
	let mut hidden = Vec::new();
	for _ in 0..n {
		for i in 0..49 {
			hidden.extend((if i == 48 { 1f64 } else { 0f64 }).to_bits().to_le_bytes());
		}
	}
	let hidden_sha = encoding::sha(&hidden);
	let ids: Vec<String> = (0..n)
		.map(|i| encoding::sha(format!("state-{i}").as_bytes()))
		.collect();
	let refs: Vec<_> = ids.iter().map(|s| s.as_bytes()).collect();
	let state_sha = encoding::framed_sha("hepta.weight.state-sequence.v1", &refs);
	let trunk = admitted.trunk_sha().unwrap();
	let count = (n as u64).to_le_bytes();
	let fixed_identity = admitted.fixed_identity().unwrap();
	let cache = encoding::framed_sha(
		"hepta.weight.frozen-hidden-cache.v2",
		&[
			admitted.sha().as_bytes(),
			fixed_identity.as_bytes(),
			trunk.as_bytes(),
			graph_sha.as_bytes(),
			state_sha.as_bytes(),
			hidden_sha.as_bytes(),
			&count,
		],
	);
	let mut program = vec![
		json!({"target":"readout","rect":[3,4,48,49],"operation":{"opcode":"add","alpha_word":w(1.),"delta_words":[w(1.)]}}),
	];
	if include_q {
		program.push(json!({"target":"readout","rect":[0,1,48,49],"operation":{"opcode":"add","alpha_word":w(1.),"delta_words":[w(0.5)]}}));
	}
	json!({"operation":"transact","parent":checkpoint(&source,"hepta_neuron_f64_frozen_hidden"),"anchor":checkpoint(&source,"hepta_neuron_f64_frozen_hidden"),"radius_word":w(2.),"program":program,
 "gate":{"kind":"f64_frozen_hidden_ndu","graph_wire_hex":encoding::hex(&graph),"graph_sha256":graph_sha,"hidden_f64_le_hex":encoding::hex(&hidden),"hidden_sha256":hidden_sha,"state_ids":ids,"state_order_sha256":state_sha,"cache_binding_sha256":cache,"trunk_sha256":trunk,"minimum_gain_word":w(0.),"require_all_states_nondecreasing":global}})
}
#[test]
fn f64_roundtrip_preserves_negative_zero_subnormal_and_all_nonhead_leaves() {
	let b = neuron();
	let m = Model::admit(
		Family::HeptaNeuronF64FrozenHidden,
		b.clone(),
		&encoding::sha(&b),
	)
	.unwrap();
	let n = m.encode_candidate(m.parameters()).unwrap();
	m.same_fixed_family(&n).unwrap();
	assert_eq!(m.parameters(), n.parameters());
	let mut changed: Value = serde_json::from_slice(&b).unwrap();
	changed["network"]["w1"][0][1] = json!(1.);
	let changed = serde_json::to_vec(&changed).unwrap();
	let c = Model::admit(
		Family::HeptaNeuronF64FrozenHidden,
		changed.clone(),
		&encoding::sha(&changed),
	)
	.unwrap();
	assert!(m.same_fixed_family(&c).is_err());
}
#[test]
fn native_head_to_ndu_accepts_positive_and_rolls_back_negative() {
	let r = run(ndu_request(true, false, true));
	assert_eq!(r["accepted"], true);
	assert_eq!(r["gate"]["root_relation"], "positive");
	assert_eq!(r["gate"]["all_states_nondecreasing"], true);
	let input = ndu_request(false, false, true);
	let parent = input["parent"]["bytes_hex"].clone();
	let r = run(input);
	assert_eq!(r["accepted"], false);
	assert_eq!(r["gate"]["root_relation"], "negative");
	assert_eq!(r["final_checkpoint_hex"], parent);
}
#[test]
fn root_pass_does_not_silently_become_global_pass() {
	let r = run(ndu_request(true, true, false));
	assert_eq!(r["accepted"], true);
	assert_eq!(r["gate"]["all_states_nondecreasing"], false);
	assert_eq!(r["gate"]["negative_states"].as_array().unwrap().len(), 1);
	let r = run(ndu_request(true, true, true));
	assert_eq!(r["accepted"], false);
	assert_eq!(r["gate"]["strict_root_gain"], true);
	assert_eq!(r["rollback_words_verified"], true);
}
#[test]
fn cache_order_and_parent_policy_are_hard_bindings() {
	let mut bad = ndu_request(true, false, true);
	bad["gate"]["state_ids"].as_array_mut().unwrap().swap(0, 1);
	let r = run(bad);
	assert_eq!(r["accepted"], false);
	assert!(r["error"].as_str().unwrap().contains("ordered state"));
	let mut bad = ndu_request(true, false, true);
	let wire = encoding::unhex(bad["gate"]["graph_wire_hex"].as_str().unwrap(), 10000).unwrap();
	let mut wrong = wire.clone();
	let last = wrong.len() - 1;
	wrong[last] = 5;
	let old = bad["gate"]["graph_sha256"].as_str().unwrap().to_owned();
	let new = encoding::sha(&wrong);
	bad["gate"]["graph_wire_hex"] = json!(encoding::hex(&wrong));
	bad["gate"]["graph_sha256"] = json!(&new);
	let trunk = bad["gate"]["trunk_sha256"].as_str().unwrap();
	let state = bad["gate"]["state_order_sha256"].as_str().unwrap();
	let hidden = bad["gate"]["hidden_sha256"].as_str().unwrap();
	let original = neuron();
	let admitted = Model::admit(
		Family::HeptaNeuronF64FrozenHidden,
		original.clone(),
		&encoding::sha(&original),
	)
	.unwrap();
	let fixed_identity = admitted.fixed_identity().unwrap();
	let bind = encoding::framed_sha(
		"hepta.weight.frozen-hidden-cache.v2",
		&[
			admitted.sha().as_bytes(),
			fixed_identity.as_bytes(),
			trunk.as_bytes(),
			new.as_bytes(),
			state.as_bytes(),
			hidden.as_bytes(),
			&2u64.to_le_bytes(),
		],
	);
	assert_ne!(old, new);
	bad["gate"]["cache_binding_sha256"] = json!(bind);
	let r = run(bad);
	assert_eq!(r["accepted"], false);
	assert!(r["error"].as_str().unwrap().contains("parent policy"));
}

#[test]
fn cache_is_bound_to_full_parent_not_only_trunk() {
	let mut input = ndu_request(true, false, true);
	let mut model: Value = serde_json::from_slice(&neuron()).unwrap();
	model["fit"] = json!(23);
	let bytes = serde_json::to_vec(&model).unwrap();
	input["parent"] = checkpoint(&bytes, "hepta_neuron_f64_frozen_hidden");
	input["anchor"] = checkpoint(&bytes, "hepta_neuron_f64_frozen_hidden");
	let result = run(input);
	assert_eq!(result["accepted"], false);
	assert!(result["error"].as_str().unwrap().contains("cache identity"));
}
#[test]
fn arbitrary_shape_compatible_json_is_not_a_qualified_neuron_family() {
	let mut value: Value = serde_json::from_slice(&neuron()).unwrap();
	value["family"] = json!("unqualified");
	let bytes = serde_json::to_vec(&value).unwrap();
	assert!(Model::admit(
		Family::HeptaNeuronF64FrozenHidden,
		bytes.clone(),
		&encoding::sha(&bytes)
	)
	.is_err());
}
