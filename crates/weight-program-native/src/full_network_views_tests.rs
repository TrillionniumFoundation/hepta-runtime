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

use super::{
	materialize, numeric_leaf_count, same_protected_family, views, CHARGE_WORDS, HEAD_WORDS,
	NETWORK_WORDS,
};
use serde_json::{json, Value};

fn fixture() -> Value {
	let mut w1 = vec![vec![0.0; 85]; 48];
	for (row, values) in w1.iter_mut().enumerate() {
		values[3] = -((row + 1) as f64) / 64.;
	}
	json!({
		"network": {
			"w1": w1,
			"b1": vec![0.; 48],
			"w2": vec![vec![0.; 48]; 4],
			"b2": vec![0.; 4]
		},
		"physics": {
			"positive_zero": 0.0,
			"negative_zero": -0.0,
			"grid": [-1., 0., 1.]
		},
		"metadata": {
			"revision": u64::MAX,
			"description": "protected, including values outside network"
		}
	})
}

#[test]
fn exactly_two_restricted_views_materialize_and_roundtrip() {
	let parent = fixture();
	let admitted = views(&parent).unwrap();
	assert_eq!(admitted.charge_words.len(), CHARGE_WORDS);
	assert_eq!(admitted.head_words.len(), HEAD_WORDS);
	assert_eq!(numeric_leaf_count(&parent).unwrap(), NETWORK_WORDS + 6);
	let structure = vec![0_f64.to_bits(); CHARGE_WORDS];
	let head: Vec<_> = (0..HEAD_WORDS)
		.map(|i| ((i as f64 - 98.) / 1024.).to_bits())
		.collect();
	let bytes = materialize(&parent, &structure, &head).unwrap();
	let child: Value = serde_json::from_slice(&bytes).unwrap();
	same_protected_family(&parent, &child).unwrap();
	assert_eq!(views(&child).unwrap().charge_words, structure);
	assert_eq!(views(&child).unwrap().head_words, head);
	assert_eq!(numeric_leaf_count(&child).unwrap(), NETWORK_WORDS + 6);
}

#[test]
fn protected_network_physics_metadata_and_types_cannot_change() {
	let parent = fixture();
	for (path, value) in [
		("/network/w1/0/2", json!(0.125)),
		("/network/b1/0", json!(0.125)),
		("/physics/negative_zero", json!(0.0)),
		("/physics/grid/0", json!(0.0)),
		("/metadata/revision", json!(u64::MAX - 1)),
		("/metadata/description", json!("changed")),
		("/physics/positive_zero", json!("0.0")),
	] {
		let mut other = parent.clone();
		*other.pointer_mut(path).unwrap() = value;
		assert!(same_protected_family(&parent, &other).is_err(), "{path}");
	}
	let mut other = parent.clone();
	other
		.as_object_mut()
		.unwrap()
		.insert("unexpected".into(), Value::Null);
	assert!(same_protected_family(&parent, &other).is_err());
}

#[test]
fn stored_sign_zero_is_explicit_and_roundtrip_preserved() {
	let parent = fixture();
	let negative_structure = vec![(-0_f64).to_bits(); CHARGE_WORDS];
	let head = views(&parent).unwrap().head_words;
	let bytes = materialize(&parent, &negative_structure, &head).unwrap();
	let child: Value = serde_json::from_slice(&bytes).unwrap();
	assert_eq!(views(&child).unwrap().charge_words, negative_structure);
	assert_eq!(
		child["physics"]["negative_zero"]
			.as_f64()
			.unwrap()
			.to_bits(),
		(-0_f64).to_bits()
	);
	assert_eq!(
		child["physics"]["positive_zero"]
			.as_f64()
			.unwrap()
			.to_bits(),
		0_f64.to_bits()
	);
}

#[test]
fn out_of_domain_or_incomplete_view_never_materializes() {
	let parent = fixture();
	let original = views(&parent).unwrap();
	let mut bad = original.charge_words.clone();
	for bits in [
		f64::NAN.to_bits(),
		f64::INFINITY.to_bits(),
		8193_f64.to_bits(),
	] {
		bad[0] = bits;
		assert!(materialize(&parent, &bad, &original.head_words).is_err());
	}
	assert!(materialize(&parent, &original.charge_words[..47], &original.head_words).is_err());
	assert!(materialize(&parent, &original.charge_words, &original.head_words[..195]).is_err());
	assert_eq!(
		views(&parent).unwrap().charge_words,
		original.charge_words,
		"immutable parent value is unchanged by failed candidate materialization"
	);
}
