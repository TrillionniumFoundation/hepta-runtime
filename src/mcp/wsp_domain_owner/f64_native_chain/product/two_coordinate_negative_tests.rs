// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Pure transaction-state controls with synthetic models. These construct an
//! already-prepared value to test CAS publication rules; they do not claim
//! original-science or HIA qualification and never launch a process.
use super::*;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

fn snapshot(w: f64, b: f64) -> artifact::Snapshot {
	let mut v = json!({"schema":"joint-policy-v1","family":"renewal","head_dimensions":[85,48,4],
        "public_dimensions":43,"network":{"w1":vec![vec![0.0;85];48],"b1":vec![0.0;48],
        "w2":vec![vec![0.0;48];4],"b2":[0.0,0.0,b,0.0]}});
	v["network"]["w2"][2][15] = json!(w);
	let canonical = serde_json::to_vec(&v).unwrap();
	let mut payload = Vec::new();
	for i in 0..4 {
		for j in 0..48 {
			payload.extend(v["network"]["w2"][i][j].as_f64().unwrap().to_le_bytes());
		}
		payload.extend(v["network"]["b2"][i].as_f64().unwrap().to_le_bytes());
	}
	let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
	gz.write_all(&canonical).unwrap();
	let raw = gz.finish().unwrap();
	let pins = artifact::Triplet {
		artifact: artifact::Pin::of(&raw),
		canonical: artifact::Pin::of(&canonical),
		payload: artifact::Pin::of(&payload),
	};
	artifact::Snapshot::from_bytes(raw, canonical, &pins).unwrap()
}
fn file(name: &str, pin: artifact::Pin) -> File {
	File {
		path: PathBuf::from(format!("/unused/{name}")),
		pin,
	}
}
fn loaded() -> Loaded {
	let pair =
		artifact::Pair::new_two_coordinate(snapshot(0.0, 0.0), snapshot(0.25, 0.125)).unwrap();
	let pin = artifact::Pin::of(b"synthetic");
	let profile = Profile {
		schema: "wsp-f64-two-coordinate-negative-model-profile.v1".into(),
		id: "synthetic_negative".into(),
		model_id: "synthetic_model".into(),
		principal_sha256: "11".repeat(32),
		policy_sha256: "22".repeat(32),
		feature_pipeline_sha256: "33".repeat(32),
		numerical_profile_sha256: "44".repeat(32),
		asset_root: PathBuf::from("/unused/assets"),
		plan: file("plan", pin.clone()),
		native_host: "unused".into(),
		native_executable: "/unused/python".into(),
		python_image_sha256: "55".repeat(32),
		product_source_manifest_sha256: "66".repeat(32),
		production_adoption: false,
	};
	let model = |name: &str, s: &artifact::Snapshot| -> Model {
		Model {
			artifact: file(&format!("{name}.gz"), s.pins.artifact.clone()),
			canonical: file(&format!("{name}.json"), s.pins.canonical.clone()),
			pins: s.pins.clone(),
		}
	};
	let plan = Plan {
		schema: "wsp-f64-two-coordinate-negative-chain-plan.v1".into(),
		namespace: "wsp-f64-native-chain-product-synthetic_negative".into(),
		directory: PathBuf::from("/unused/plan"),
		worker: file("worker", pin.clone()),
		worker_sha256: WORKER_SHA.into(),
		operator_owner_closure_sha256: profile.product_source_manifest_sha256.clone(),
		retained_quality_scope: "TWO_COORDINATE_Q60_LOCAL_EXEC_POLICY_CACHE_NEGATIVE_FULL64".into(),
		parent: model("parent", &pair.parent),
		candidate: model("candidate", &pair.candidate),
		support: vec![113, 146],
		authority_files: vec![],
		rollback_controller: None,
		calls: vec![],
		two_coordinate: Some(file("config", pin.clone())),
	};
	let local = two_coordinate_native::Prepared {
		protocol_sha256: "77".repeat(32),
		image: pin.clone(),
		input0: vec![],
		input1: vec![],
		output: vec![],
		qualification: pin.clone(),
		original_terminal: pin.clone(),
		original_job_id: "synthetic-unused".into(),
		original_request_digest: "88".repeat(32),
		point: pin.clone(),
	};
	let quality = negative_full64::Quality {
		schema: "synthetic-not-qualified".into(),
		authority: pin.clone(),
		result: pin.clone(),
		complete: pin.clone(),
		manifest: pin.clone(),
		original_exec_start: pin.clone(),
		original_exec_terminal: pin.clone(),
		original_root_dispatch: pin.clone(),
		original_session_id: 1,
		original_session_id_present_in_terminal: false,
		original_terminal_session_association: "synthetic".into(),
		original_origin_authenticated_by_runtime: false,
		original_a5: BTreeMap::new(),
		stronger: BTreeMap::new(),
		accepted: false,
		original_files_verified: 0,
		original_bytes_verified: 0,
		complete_stoploss_distributions: 0,
		complete_stoploss_knots: 0,
		new_actor_or_dp_calls: 0,
		native_full64_arithmetic: false,
		original_counts: json!({}),
		old_X_score_word_gate_claimed: false,
		complete_X_MARGIN_policy_cache_qualified: false,
		production_adoption: false,
	};
	let prepared = Prepared {
		program_reference: local,
		qualified_reference_arm: "direct".into(),
		qualified_reference_candidate: pair.parent.pins.clone(),
		input0: vec![],
		input1: vec![],
		output: vec![],
		quality,
		configuration: pin,
	};
	Loaded {
		profile,
		profile_path: PathBuf::from("/unused/profile"),
		profile_raw: vec![],
		profile_sha: "99".repeat(32),
		root: PathBuf::from("/unused/model"),
		plan,
		plan_raw: vec![],
		pair,
		chain: profile::PreparedChain::NegativeFull64(Box::new(prepared)),
	}
}
#[test]
fn negative_commit_cannot_publish_candidate() {
	let p = loaded();
	let before = store::initial(&p);
	assert!(store::commit(&p, &before, "n1", false, json!({})).is_err());
}
#[test]
fn rejection_restore_keeps_parent_with_one_generation_and_revocation() {
	let p = loaded();
	let before = store::initial(&p);
	let c = store::commit(&p, &before, "n1", true, json!({"synthetic":true})).unwrap();
	assert_eq!(c.before, before);
	assert_eq!(c.after.phase, "restored");
	assert_eq!(c.after.generation, "1");
	assert_eq!(c.after.revocation, "1");
	assert_eq!(c.after.pins, p.pair.parent.pins);
	assert!(c.after.require(&before.handle().unwrap()).is_err());
	store::verify_commit(&p, &c, "apply.commit.json").unwrap();
}
#[test]
fn negative_restoration_is_apply_and_not_an_explicit_rollback() {
	let p = loaded();
	let before = store::initial(&p);
	let c = store::commit(&p, &before, "n1", true, json!({})).unwrap();
	assert_eq!(
		c.reason,
		"verified_negative_full64_fresh_Q60_forward_inverse_whole_parent"
	);
	assert!(store::verify_commit(&p, &c, "rollback.commit.json").is_err());
	assert!(!c.production_adoption);
}
#[test]
fn retained_negative_commit_cannot_change_the_full_parent_or_generation() {
	let p = loaded();
	let before = store::initial(&p);
	let mut c = store::commit(&p, &before, "n1", true, json!({})).unwrap();
	c.after.pins = p.pair.candidate.pins.clone();
	assert!(store::verify_commit(&p, &c, "apply.commit.json").is_err());
	c.after.pins = p.pair.parent.pins.clone();
	c.after.generation = "2".into();
	assert!(store::verify_commit(&p, &c, "apply.commit.json").is_err());
}
