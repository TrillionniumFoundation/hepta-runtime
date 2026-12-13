// Copyright 2026 Muvon Un Limited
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

//! Synthetic adversarial coverage. Tests execute the real linked HIA objects.

use super::*;

fn image() -> Vec<u8> {
	let mut src = 464u64.to_le_bytes().to_vec();
	src.extend_from_slice(HEADER);
	src.resize(LENGTH, 0);
	src
}

fn patch(a: &[u8], z: &[u8]) -> Vec<u8> {
	let all = NAMES.map(String::from);
	tape(a, z, &all, 2379).unwrap().0
}

fn hex(x: &[u8]) -> String {
	x.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn whole_body_and_signed_zero_round_trip() {
	let src = image();
	let mut dst = src.clone();
	for (j, b) in dst[OFFSET..].chunks_exact_mut(4).enumerate() {
		b.copy_from_slice(&(-(j as f32)).to_le_bytes());
	}
	let p = patch(&src, &dst);
	assert_eq!(p.len(), 2379 * 12);
	let (_, restored) = transaction(&src, &dst, &p, |image| {
		assert_eq!(image, dst);
		Ok(())
	})
	.unwrap();
	assert_eq!(restored, digest(&src));
}

#[test]
fn rejects_malformed_without_partial_writes() {
	let src = image();
	let mut dst = src.clone();
	dst[OFFSET] = 1;
	dst[LENGTH - 1] = 1;
	let p = patch(&src, &dst);
	let mut tmp = src.clone();
	let mut variants = vec![vec![], p[..23].to_vec()];
	for (i, v) in [
		(12, 0u32),
		(12, 2379),
		(16, 1),
		(20, 0x7f800000),
		(20, 0x7fc00001),
		(20, 0),
	] {
		let mut q = p.clone();
		q[i..i + 4].copy_from_slice(&v.to_le_bytes());
		variants.push(q);
	}
	for q in variants {
		assert_ne!(exchange(&mut tmp[OFFSET..], &q, false), 0);
		assert_eq!(tmp, src);
	}
	assert_ne!(exchange(&mut tmp[OFFSET..], &p, true), 0);
	assert_eq!(tmp, src);
	tmp[OFFSET + 4..OFFSET + 8].copy_from_slice(&f32::NAN.to_le_bytes());
	assert_ne!(exchange(&mut tmp[OFFSET..], &p, false), 0);
	assert_eq!(tmp[OFFSET], 0);
}

#[test]
fn recover_error_and_unwind() {
	let src = image();
	let mut dst = src.clone();
	dst[OFFSET] = 1;
	let p = patch(&src, &dst);
	for panic in [false, true] {
		let msg = transaction(&src, &dst, &p, |_| -> Result<()> {
			if panic {
				panic!("simulated panic");
			}
			anyhow::bail!("simulated evaluator failure")
		})
		.unwrap_err()
		.to_string();
		assert!(msg.contains("inverse verified"));
	}
}

#[test]
fn scope_and_shape() {
	let src = image();
	let mut dst = src.clone();
	dst[OFFSET] = 1;
	assert!(tape(&src, &dst, &[NAMES[4].into()], 2379).is_err());
	assert!(tape(&src, &dst, &[NAMES[0].into()], 0).is_err());
	dst[13] ^= 1;
	assert!(decode(&hex(&dst), &digest(&dst)).is_err());
	assert!(decode(&hex(&src), &digest(&dst)).is_err());
}

fn scenario() -> (Vec<Row>, Vec<Logits>) {
	let mut rows = Vec::new();
	let mut z = Vec::new();
	for i in 0..6 {
		let mut logits = [0.0; 7];
		logits[(i % 2) as usize] = 2.0;
		rows.push(Row {
			key: i,
			day: i / 2,
			y: i % 2,
			z_base: [0.0; 7],
		});
		z.push(logits);
	}
	(rows, z)
}

#[test]
fn positive_and_flat() {
	let (rows, z) = scenario();
	let a = scores::assess(&rows, &z).unwrap();
	assert_eq!(a.flags, 0);
	assert_eq!(a.worst.0, a.worst.1 * 1_000_000);
	let flat = vec![[0.0; 7]; 6];
	assert_eq!(scores::assess(&rows, &flat).unwrap().flags, 63);
}

#[test]
fn one_day_drives_gain() {
	let (rows, mut z) = scenario();
	z[2..].fill([0.0; 7]);
	let a = scores::assess(&rows, &z).unwrap();
	assert_eq!(a.details["windows"][0]["mask"], 0);
	assert_eq!(a.flags, 63);
}

#[test]
fn unknown_minimum_and_marginal_only_improvement() {
	let (mut rows, mut z) = scenario();
	rows[1].y = -1;
	z[1][1] = 99.0;
	let a = scores::assess(&rows, &z).unwrap();
	assert_eq!(a.flags & 7, 0);
	assert_ne!(a.flags & 56, 0);
	let (mut rows, _) = scenario();
	for r in &mut rows {
		r.y = 1;
	}
	let mut v = [0.0; 7];
	v[1] = 1.0;
	assert_eq!(scores::assess(&rows, &[v; 6]).unwrap().flags, 9);
}

#[test]
fn closed_input_and_replay_binding() {
	let src = image();
	let mut dst = src.clone();
	dst[OFFSET] = 1;
	let (rows, z) = scenario();
	let mut arm = Arm {
		candidate: hex(&dst),
		candidate_sha256: digest(&dst),
		replay_sha256: "".into(),
		z_candidate: z,
	};
	assert!(check_panel(&src, &dst, &rows, &arm).is_err());
	arm.z_candidate[0][0] = f64::INFINITY;
	assert!(check_panel(&src, &dst, &rows, &arm).is_err());
	let mut r = json!({"key":1,"day":1,"y":0,"z_base":[0,0,0,0,0,0,0]});
	assert!(serde_json::from_value::<Row>(r.clone()).is_ok());
	r["role"] = json!("unknown");
	assert!(serde_json::from_value::<Row>(r).is_err());
}
