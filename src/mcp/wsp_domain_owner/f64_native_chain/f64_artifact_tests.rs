// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Pure F64 container and physical-layout controls; no model evaluation.
use super::*;
use std::io::Write;
fn snapshot(bias: f64, extra: Option<u64>) -> Snapshot {
	let mut v = serde_json::json!({"schema":"joint-policy-v1","family":"renewal",
		"head_dimensions":[85,48,4],"public_dimensions":43,
		"network":{"w1":vec![vec![0.0;85];48],"b1":vec![0.0;48],
		"w2":vec![vec![0.0;48];4],"b2":[0.0,bias,0.0,0.0]}});
	if let Some(n) = extra {
		v["exact_integer"] = serde_json::json!(n)
	}
	let canonical = serde_json::to_vec(&v).unwrap();
	let payload = head(&v).unwrap();
	let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
	z.write_all(&canonical).unwrap();
	let raw = z.finish().unwrap();
	let pins = Triplet {
		artifact: Pin::of(&raw),
		canonical: Pin::of(&canonical),
		payload: Pin::of(&payload),
	};
	Snapshot::from_bytes(raw, canonical, &pins).unwrap()
}
#[test]
fn exact_read_bias97_and_inverse() {
	let p = Pair::new(snapshot(0.0, None), snapshot(0.125, None), &[97]).unwrap();
	assert_eq!(p.changed, vec![97]);
	assert_eq!(p.forward.len(), 24);
	assert_eq!(p.inverse.len(), 24);
	assert_eq!(&p.forward[..8], 97u64.to_le_bytes());
	assert_eq!(&p.forward[8..16], &p.inverse[16..24]);
}
#[test]
fn signed_zero_is_a_real_word_change() {
	let p = Pair::new(snapshot(0.0, None), snapshot(-0.0, None), &[97]).unwrap();
	assert_eq!(p.changed, vec![97]);
	assert_ne!(p.parent.payload, p.candidate.payload);
}
#[test]
fn integer_above_binary64_precision_is_protected() {
	assert!(Pair::new(
		snapshot(0.0, Some(9007199254740992)),
		snapshot(0.125, Some(9007199254740993)),
		&[97]
	)
	.is_err());
}
#[test]
fn protected_belief_or_wrong_support_rejected() {
	assert!(Pair::new(snapshot(0.0, None), snapshot(0.125, None), &[48]).is_err());
	assert!(Pair::new(snapshot(0.0, None), snapshot(0.125, None), &[195]).is_err());
}
#[test]
fn whole_gzip_and_all196_restore_are_required() {
	let pair = Pair::new(snapshot(0.0, None), snapshot(0.125, None), &[97]).unwrap();
	let mut fresh = snapshot(0.0, None);
	pair.restored(&pair.parent.payload, &fresh).unwrap();
	fresh.raw.push(0);
	assert!(pair.restored(&pair.parent.payload, &fresh).is_err());
}
#[test]
fn full_u64_and_lower_hex_are_not_lossy() {
	assert_eq!(decimal("18446744073709551615").unwrap(), u64::MAX);
	assert!(decimal("001").is_err());
	assert!(decimal("-1").is_err());
	assert!(unhex("AA", 1).is_err());
	assert_eq!(unhex("ff", 1).unwrap(), [255]);
}
