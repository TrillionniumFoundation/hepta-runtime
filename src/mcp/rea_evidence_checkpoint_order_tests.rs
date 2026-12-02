// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0

//! Round trips start from the real JSON parser, including duplicate/index keys.

use super::*;
#[cfg(target_os = "linux")]
use crate::mcp::rea_evidence_file::parse_checkpoint_json;
use serde_json::json;
#[cfg(target_os = "linux")]
use tokio_util::sync::CancellationToken;

#[test]
#[cfg(target_os = "linux")]
fn physical_numeric_order_and_duplicate_replacement_round_trip() {
	let bytes = br#"{"2":{"discarded":0},"1":1,"z":0,"2":{"b":2,"a":1},"01":3,"4294967295":4}"#;
	let (value, original) = parse_checkpoint_json(bytes, &CancellationToken::new()).unwrap();
	assert_eq!(
		original.keys(&[]).unwrap(),
		["1", "2", "z", "01", "4294967295"]
	);
	assert_eq!(value["2"], json!({"b":2,"a":1}));
	let stored = original
		.checkpoint_order(&value, &mut (1024 * 1024))
		.unwrap();
	let encoded = serde_json::to_vec(&stored).unwrap();
	let restored =
		ObjectOrder::from_checkpoint_order(&value, serde_json::from_slice(&encoded).unwrap())
			.unwrap();
	assert_eq!(restored.keys(&[]), original.keys(&[]));
	assert_eq!(
		restored.keys(&[json!("2")]),
		Some(vec!["b".into(), "a".into()])
	);
}

#[test]
#[cfg(target_os = "linux")]
fn schema_stripped_proto_does_not_invalidate_retained_order() {
	let (mut value, order) = parse_checkpoint_json(
		br#"{"__proto__":{"unused":1},"z":{"b":2,"a":1}}"#,
		&CancellationToken::new(),
	)
	.unwrap();
	value.as_object_mut().unwrap().remove("__proto__");
	let stored = order.checkpoint_order(&value, &mut 4096).unwrap();
	let restored = ObjectOrder::from_checkpoint_order(&value, stored).unwrap();
	assert_eq!(restored.keys(&[]), Some(vec!["z".into()]));
	assert_eq!(
		restored.keys(&[json!("z")]),
		Some(vec!["b".into(), "a".into()])
	);
}

#[test]
#[cfg(target_os = "linux")]
fn every_actual_object_requires_one_complete_unambiguous_sidecar_entry() {
	let (value, order) = parse_checkpoint_json(
		br#"{"1":1,"2":2,"nested":[{"b":2,"a":1}]}"#,
		&CancellationToken::new(),
	)
	.unwrap();
	let stored = order.checkpoint_order(&value, &mut 8192).unwrap();
	let mut missing = stored.clone();
	missing.pop();
	assert!(ObjectOrder::from_checkpoint_order(&value, missing).is_err());
	let mut partial = stored.clone();
	partial[0].keys.pop();
	assert!(ObjectOrder::from_checkpoint_order(&value, partial).is_err());
	let mut duplicate = stored.clone();
	duplicate.push(duplicate[0].clone());
	assert!(ObjectOrder::from_checkpoint_order(&value, duplicate).is_err());
	let mut impossible = stored.clone();
	impossible[0].keys.swap(0, 1);
	assert!(ObjectOrder::from_checkpoint_order(&value, impossible).is_err());
	let mut extra = stored;
	extra.push(StoredObjectOrder {
		path: vec![Part::Key("absent".into())],
		keys: Vec::new(),
	});
	assert!(ObjectOrder::from_checkpoint_order(&value, extra).is_err());
	assert!(serde_json::from_value::<StoredObjectOrder>(
		json!({"path":[],"keys":[],"ignored":true})
	)
	.is_err());
	assert!(order.checkpoint_order(&value, &mut 0).is_err());
}

#[test]
fn numeric_key_classification_is_available_on_every_platform() {
	for (key, expected) in [
		("0", Some(0)),
		("1", Some(1)),
		("4294967294", Some(u32::MAX - 1)),
		("4294967295", None),
		("01", None),
		("-1", None),
		("1.0", None),
		("", None),
	] {
		assert_eq!(array_index(key), expected, "{key}");
	}
}

#[test]
fn checkpoint_rebuild_checks_complete_key_order_on_every_platform() {
	let value = json!({"1":1,"2":2,"01":3,"z":4});
	let restore = |keys: &[&str]| {
		ObjectOrder::from_checkpoint_order(
			&value,
			vec![StoredObjectOrder {
				path: Vec::new(),
				keys: keys.iter().map(|key| (*key).to_owned()).collect(),
			}],
		)
	};
	let order = restore(&["1", "2", "z", "01"]).unwrap();
	assert_eq!(order.keys(&[]).unwrap(), ["1", "2", "z", "01"]);
	assert!(restore(&["2", "1", "z", "01"]).is_err());
	assert!(restore(&["z", "1", "2", "01"]).is_err());
	assert!(restore(&["1", "2", "z", "z"]).is_err());
	assert!(restore(&["1", "2", "z"]).is_err());
}
