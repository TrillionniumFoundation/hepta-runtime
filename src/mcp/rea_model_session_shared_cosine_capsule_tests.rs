// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Selection-consistency unit cases; these do not authenticate a compiler or original model.

use super::*;

fn claims() -> (Value, String, String) {
	let original = &ORIGINALS[0];
	let parent = "a".repeat(64);
	let candidate = "b".repeat(64);
	let source = json!({
		"seed":original.seed,"checkpoint_sha256":original.checkpoint,
		"basis_sha256":original.basis,"arrays":{"W0":parent}
	});
	let value = json!({
		"schema":"hepta.native-objective-compiler.bundle.v1",
		"completed":true,"held_loaded":false,"promotion":false,
		"intent":{"source":source},
		"artifacts":{"selected.f32":candidate},
		"compilation":{
			"schema":"hepta.native-objective-compiler.research.v1",
			"seed":original.seed,"source":source,"function":function(),
			"method":"one-analytic-gradient-rank16-exact-JVP-objective-matched-ball",
			"gradient_free":false,"promotion":false,"candidate_sha256":candidate,
			"selection":{"index":1,"candidates":[
				{"index":0,"candidate_sha256":parent},
				{"index":1,"candidate_sha256":candidate},
				{"index":2,"candidate_sha256":"c".repeat(64)},
				{"index":3,"candidate_sha256":"d".repeat(64)}
			]}
		}
	});
	(value, parent, candidate)
}

#[test]
fn selection_binding_keeps_its_unverified_scope_and_rejects_changed_bytes_or_graph() {
	let (value, parent, candidate) = claims();
	let encoded = serde_json::to_vec(&value).unwrap();
	let result = selected_binding(&encoded, &ORIGINALS[0], &parent, &candidate).unwrap();
	assert_eq!(result["selection_semantics_verified"], false);
	assert_eq!(result["compiler_execution_authenticated"], false);
	assert_eq!(result["quality_gate_verified"], false);
	assert!(selected_binding(&encoded, &ORIGINALS[0], &parent, &"c".repeat(64)).is_err());
	for (pointer, replacement) in [
		("/compilation/function/beta", json!(24.0)),
		("/compilation/function/near_zero_norm", json!("clamp")),
		("/compilation/source/basis_sha256", json!("e".repeat(64))),
		("/compilation/selection/index", json!(4)),
		("/artifacts/selected.f32", json!("e".repeat(64))),
		(
			"/compilation/selection/candidates/1/candidate_sha256",
			json!("e".repeat(64)),
		),
		("/promotion", json!(true)),
	] {
		let mut wrong = value.clone();
		*wrong.pointer_mut(pointer).unwrap() = replacement;
		assert!(
			selected_binding(
				&serde_json::to_vec(&wrong).unwrap(),
				&ORIGINALS[0],
				&parent,
				&candidate
			)
			.is_err(),
			"{pointer}"
		);
	}
	assert!(selected_binding(
		br#"{"schema":1,"schema":2}"#,
		&ORIGINALS[0],
		&parent,
		&candidate
	)
	.is_err());
}

#[test]
fn public_synthetic_source_never_enters_the_real_parent_allowlist() {
	let error = verify(Parts {
		parent_pt: &vec![0; 3_286_207],
		basis_npz: b"unit",
		candidate: &vec![0; WEIGHT_BYTES],
		selection_json: b"{}",
	})
	.unwrap_err()
	.to_string();
	assert!(error.contains("three fixed original checkpoints"));
}
