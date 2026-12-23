// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One shared synthetic format corpus. None of these fixtures grants execution.

use super::*;
use serde_json::{json, Value};

const CORPUS: &str = include_str!("../../tests/fixtures/hia_native_read_declared_cases.json");
const CONCRETE_PINS: &str =
	include_str!("../../tests/fixtures/hia_native_read_declared_concrete_pins.json");

fn edited(mut value: Value, edits: &Value) -> Value {
	for change in edits.as_array().unwrap() {
		let path = change["path"].as_array().unwrap();
		if path.is_empty() {
			assert_eq!(change["op"], "replace");
			value = change["value"].clone();
			continue;
		}
		let mut parent = &mut value;
		for key in &path[..path.len() - 1] {
			parent = if let Some(name) = key.as_str() {
				&mut parent[name]
			} else {
				&mut parent[key.as_u64().unwrap() as usize]
			};
		}
		let key = path.last().unwrap();
		if let Some(name) = key.as_str() {
			let object = parent.as_object_mut().unwrap();
			match change["op"].as_str().unwrap() {
				"remove" => {
					assert!(object.remove(name).is_some());
				}
				"add" => {
					assert!(object
						.insert(name.into(), change["value"].clone())
						.is_none());
				}
				"replace" => {
					assert!(object
						.insert(name.into(), change["value"].clone())
						.is_some());
				}
				_ => panic!("unknown shared fixture operation"),
			}
		} else {
			let array = parent.as_array_mut().unwrap();
			let index = key.as_u64().unwrap() as usize;
			match change["op"].as_str().unwrap() {
				"remove" => {
					array.remove(index);
				}
				"replace" => array[index] = change["value"].clone(),
				_ => panic!("unknown shared array fixture operation"),
			}
		}
	}
	value
}

fn materialize(corpus: &Value, case: &Value) -> (Vec<u8>, Vec<u8>, Value) {
	let baseline = &corpus["baseline"];
	let domain = edited(
		serde_json::from_str(baseline["domain_json"].as_str().unwrap()).unwrap(),
		&case["domain_edits"],
	);
	let mut raw = canonical_lf(&domain).unwrap();
	match case["wire_mode"].as_str().unwrap() {
		"canonical" => {}
		"no_lf" => {
			raw.pop();
		}
		"extra_lf" => raw.push(b'\n'),
		"pretty" => {
			raw = serde_json::to_string_pretty(&domain).unwrap().into_bytes();
			raw.push(b'\n');
		}
		"duplicate_top" => {
			let mut prefix = format!("{{\"schema\":{},", domain["schema"]).into_bytes();
			prefix.extend_from_slice(&raw[1..]);
			raw = prefix;
		}
		"duplicate_nested" => {
			let before = "\"core\":{\"commit\":";
			let after = format!("{before}{},\"commit\":", domain["source"]["core"]["commit"]);
			raw = String::from_utf8(raw)
				.unwrap()
				.replacen(before, &after, 1)
				.into_bytes();
		}
		"nonfinite" => {
			raw = String::from_utf8(raw)
				.unwrap()
				.replacen("\"source_files\":1234", "\"source_files\":NaN", 1)
				.into_bytes()
		}
		"invalid_utf8_surrogate" => raw = b"{\"schema\":\"\xed\xa0\x80\"}\n".to_vec(),
		"over_bound" => raw.resize(65537, b' '),
		"empty" => raw.clear(),
		_ => panic!("unknown shared wire control"),
	}
	let digest = hia_contract::sha256(&raw);
	let expected = match case["expected_pin"].as_str().unwrap() {
		"recomputed" => json!(digest),
		"baseline" => baseline["domain_sha256"].clone(),
		"wrong" => json!("f".repeat(64)),
		"zero" => json!("0".repeat(64)),
		"uppercase" => json!("A".repeat(64)),
		"empty" => json!(""),
		"not_string" => json!(true),
		_ => panic!("unknown shared independent pin control"),
	};
	let mut subject: Value =
		serde_json::from_str(baseline["subject_json"].as_str().unwrap()).unwrap();
	subject["evidence_domain"] = json!({"bytes":raw.len(),"sha256":digest,"declaration":domain});
	(
		canonical_lf(&edited(subject, &case["subject_edits"])).unwrap(),
		raw,
		expected,
	)
}

#[test]
fn native_read_declared_shared_335_format_controls_preserve_real_catalog_gate() {
	assert_eq!(
		hia_contract::sha256(CORPUS.as_bytes()),
		"379e43ff4a9545849a41c83e9642bfa23d9d4daff598878231d3c90a39f4d7df"
	);
	let corpus: Value = serde_json::from_str(CORPUS).unwrap();
	let cases = corpus["cases"].as_array().unwrap();
	assert_eq!(cases.len(), 335);
	assert_eq!(
		hia_contract::sha256(CONCRETE_PINS.as_bytes()),
		"0dbd92a7952babc20c5c6ca669a7d9802a9985e639b8a2fbfe8a70a9adb97d93"
	);
	let concrete: Value = serde_json::from_str(CONCRETE_PINS).unwrap();
	assert_eq!(
		concrete["original_zip_sha256"],
		"7e0a384e46c21a5b26f8f0cbd9d345f95df24f39be11da1a22d9b415245e15fe"
	);
	let pins = concrete["case_pins"].as_array().unwrap();
	assert_eq!(pins.len(), cases.len());
	let mut accepted = 0;
	for (case, concrete_pin) in cases.iter().zip(pins) {
		let (raw, domain, expected) = materialize(&corpus, case);
		let transcript = json!([
			case["name"],
			raw.len(),
			hia_contract::sha256(&raw),
			domain.len(),
			hia_contract::sha256(&domain),
			expected,
			case["accept"]
		]);
		assert_eq!(
			hia_contract::sha256(&canonical_lf(&transcript).unwrap()),
			concrete_pin.as_str().unwrap(),
			"shared concrete bytes differ for {}",
			case["name"]
		);
		let subject = std::str::from_utf8(&raw).unwrap();
		let pin = hia_contract::sha256(&raw);
		let format = expected
			.as_str()
			.and_then(|expected| {
				std::str::from_utf8(&domain).ok().map(|domain| {
					NativeReadSubjectV2::parse_declared_format_control(
						subject, &pin, domain, expected,
					)
					.is_ok()
				})
			})
			.unwrap_or(false);
		assert_eq!(
			format,
			case["accept"].as_bool().unwrap(),
			"{}",
			case["name"]
		);
		accepted += usize::from(format);
		assert!(
			NativeReadSubjectV2::parse(subject, &pin).is_err(),
			"legacy admitted {}",
			case["name"]
		);
		if let (Some(expected), Ok(domain)) = (expected.as_str(), std::str::from_utf8(&domain)) {
			assert!(
				NativeReadSubjectV2::parse_in_domain(subject, &pin, domain, expected).is_err(),
				"synthetic current catalog admitted {}",
				case["name"]
			);
		}
	}
	assert_eq!(accepted, 1);
}

#[test]
fn native_read_declared_selection_requires_independent_nonoverlapping_locator() {
	let corpus: Value = serde_json::from_str(CORPUS).unwrap();
	let baseline = &corpus["baseline"];
	let value = json!({
		"profile":"linux-x86_64-native-read-word-declared-operator-snapshot-v2",
		"subject":{"path":"/synthetic/subject.json","sha256":hia_contract::sha256(baseline["subject_json"].as_str().unwrap().as_bytes())},
		"ledger":{"path":"/synthetic/ledger.json","sha256":"9".repeat(64)},
		"evidence_domain":{"path":"/synthetic/domain.json","sha256":baseline["domain_sha256"]}
	});
	let selected: NativeReadSelection = serde_json::from_value(value.clone()).unwrap();
	selected.validate().unwrap();
	for replacement in [
		Value::Null,
		json!({}),
		json!({"path":"/synthetic/domain.json","sha256":true}),
	] {
		let mut changed = value.clone();
		changed["evidence_domain"] = replacement;
		assert!(serde_json::from_value::<NativeReadSelection>(changed).is_err());
	}
	let mut missing = value.clone();
	missing.as_object_mut().unwrap().remove("evidence_domain");
	assert!(serde_json::from_value::<NativeReadSelection>(missing)
		.unwrap()
		.validate()
		.is_err());
	for path in [
		"/synthetic/subject.json",
		"/synthetic/ledger.json/child",
		"/",
		"relative/domain",
	] {
		let mut changed = value.clone();
		changed["evidence_domain"]["path"] = path.into();
		assert!(serde_json::from_value::<NativeReadSelection>(changed)
			.unwrap()
			.validate()
			.is_err());
	}
	let mut old = value;
	old["profile"] = "linux-x86_64-native-read-word-operator-snapshot-v2".into();
	assert!(serde_json::from_value::<NativeReadSelection>(old.clone())
		.unwrap()
		.validate()
		.is_err());
	old.as_object_mut().unwrap().remove("evidence_domain");
	let legacy: NativeReadSelection = serde_json::from_value(old.clone()).unwrap();
	legacy.validate().unwrap();
	assert_eq!(serde_json::to_value(legacy).unwrap(), old);
}

#[test]
fn native_read_declared_domain_cannot_relabel_original_subjects_or_profiles() {
	let (subject, profile) = request_test_fixture();
	let raw = String::from_utf8(canonical_lf(&subject).unwrap()).unwrap();
	assert!(!raw.contains("evidence_domain"));
	assert!(!serde_json::to_string(&profile)
		.unwrap()
		.contains("evidence_domain"));
	NativeReadSubjectV2::parse(&raw, &hia_contract::sha256(raw.as_bytes())).unwrap();
	let corpus: Value = serde_json::from_str(CORPUS).unwrap();
	let baseline = &corpus["baseline"];
	assert!(NativeReadSubjectV2::parse_in_domain(
		&raw,
		&hia_contract::sha256(raw.as_bytes()),
		baseline["domain_json"].as_str().unwrap(),
		baseline["domain_sha256"].as_str().unwrap()
	)
	.is_err());
	let mut renamed = serde_json::to_value(&subject).unwrap();
	renamed["profile"] = "linux-x86_64-native-read-word-declared-operator-snapshot-v2".into();
	renamed["selection_kind"] = "operator-pinned-native-read-declared-v2".into();
	let renamed = String::from_utf8(canonical_lf(&renamed).unwrap()).unwrap();
	assert!(NativeReadSubjectV2::parse_in_domain(
		&renamed,
		&hia_contract::sha256(renamed.as_bytes()),
		baseline["domain_json"].as_str().unwrap(),
		baseline["domain_sha256"].as_str().unwrap()
	)
	.is_err());
}

/// Data-only extension of the original current-catalog fixture. Its synthetic
/// reports and image members remain unexecuted and confer no installation grant.
pub(super) fn request_fixture() -> (NativeReadSubjectV2, NativeReadProfile, String) {
	let (mut subject, mut profile) = request_test_fixture();
	subject.profile = NativeReadProfileKind::WordDeclaredOperatorSnapshotV2;
	subject.selection_kind = "operator-pinned-native-read-declared-v2".into();
	subject.evidence.installation.schema =
		"hepta.hia.declared-word-read-set-install-development.v1".into();
	subject.evidence.capsule.schema = "hepta.hia.declared-native-word-read-capsule.v1".into();
	subject.evidence.ordinary_read.schema =
		"hepta.hia.declared-word-read-worker-development.v1".into();
	let declaration = json!({
		"schema":"hepta.hia.native-read-evidence-domain.v1",
		"profile":"native-read-word-declared-source-domain-v1",
		"source_prefix":"experiments/hia_native_worker_read_declared_v1/",
		"source_files":4396,
		"source":subject.source,
		"evidence":{
			"installation":{"schema":subject.evidence.installation.schema,
				"profile":"declared-native-word-read-set-install-development-v1",
				"producer":subject.evidence.installation.producer},
			"capsule":{"schema":subject.evidence.capsule.schema,
				"profile":"declared-native-word-read-capsule-development-v1",
				"producer":subject.evidence.capsule.producer},
			"ordinary_read":{"schema":subject.evidence.ordinary_read.schema,
				"profile":"declared-native-word-read-worker-development-v1",
				"producer":subject.evidence.ordinary_read.producer}
		}
	});
	let domain = String::from_utf8(canonical_lf(&declaration).unwrap()).unwrap();
	let expected = hia_contract::sha256(domain.as_bytes());
	subject.evidence_domain = Some(
		serde_json::from_value(json!({
			"bytes":domain.len(),"sha256":expected,"declaration":declaration
		}))
		.unwrap(),
	);
	profile.selection.profile = subject.profile;
	profile.selection.evidence_domain = Some(PinnedLocator {
		path: "/synthetic-fixture/selection/domain.json".into(),
		sha256: expected.clone(),
	});
	profile.selection.subject.sha256 = subject.subject_sha256().unwrap();
	profile.validate(&subject).unwrap();
	let raw = String::from_utf8(canonical_lf(&subject).unwrap()).unwrap();
	NativeReadSubjectV2::parse_in_domain(
		&raw,
		&profile.selection.subject.sha256,
		&domain,
		&expected,
	)
	.unwrap();
	(subject, profile, domain)
}

#[test]
fn native_read_declared_current_catalog_entry_binds_independent_operator_selection() {
	let (subject, profile, domain) = request_fixture();
	let entry = subject.entry_contract(&profile).unwrap();
	assert_eq!(
		entry.profile,
		NativeReadProfileKind::WordDeclaredOperatorSnapshotV2
	);
	assert_eq!(entry.argv.len(), 5);
	assert_eq!(entry.limits, ReadLimits::original());
	entry.validate_against(&subject, &profile).unwrap();
	let mut wrong = profile.clone();
	wrong.selection.evidence_domain.as_mut().unwrap().sha256 = "f".repeat(64);
	assert!(subject.entry_contract(&wrong).is_err());
	assert!(profile.validate(&request_test_fixture().0).is_err());
	assert!(NativeReadSubjectV2::parse(
		&String::from_utf8(canonical_lf(&subject).unwrap()).unwrap(),
		&profile.selection.subject.sha256
	)
	.is_err());
	assert!(NativeReadSubjectV2::parse_in_domain(
		&String::from_utf8(canonical_lf(&subject).unwrap()).unwrap(),
		&profile.selection.subject.sha256,
		&domain,
		&"f".repeat(64)
	)
	.is_err());
}
