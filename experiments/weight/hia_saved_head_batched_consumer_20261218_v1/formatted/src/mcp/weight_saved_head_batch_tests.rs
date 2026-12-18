// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Host scheduling and packing tests only. No native kernel or model runs.
use super::*;

fn fixture(ids: &[usize]) -> Prepared {
	let mut stable = vec![1; STATES];
	for id in ids {
		stable[*id] = 0;
	}
	let mut rows = vec![0; STATES * 424];
	for (id, row) in rows.chunks_exact_mut(424).enumerate() {
		row[..8].copy_from_slice(&(ONE64 - id as u64).to_le_bytes());
		row[384..392].copy_from_slice(&ONE64.to_le_bytes());
		row[416..424].copy_from_slice(&63u64.to_le_bytes());
	}
	finish(
		Inputs {
			policy: vec![0; STATES],
			batches: Vec::new(),
			receipt: json!({}),
			rows,
			candidate_q147: (0..147).map(|i| i as u32).collect(),
		},
		stable,
	)
	.unwrap()
}

fn response(batch: &HeadBatch, action: u8) -> (Vec<u8>, Vec<u8>) {
	let n = batch.ids.len();
	let mut scores = Vec::with_capacity(48 + 56 * n);
	for w in [u64::from_le_bytes(*b"HFARGM01"), 1, n as u64, 6, 56, 0] {
		scores.extend_from_slice(&w.to_le_bytes());
	}
	for row in batch.wire[1240..].chunks_exact(424) {
		scores.extend_from_slice(&row[416..424]);
		for a in 0..6 {
			let q = match a {
				0 => word(row, 392).unwrap(),
				4 => word(row, 400).unwrap(),
				5 => word(row, 408).unwrap(),
				_ if a == usize::from(action) => ONE64,
				_ => 0,
			};
			scores.extend_from_slice(&q.to_le_bytes());
		}
	}
	(scores, vec![action; n])
}

#[test]
fn batched_head_planning_and_budget_bounds() {
	for (n, batches, calls) in [
		(0, 0, 18),
		(2048, 1, 20),
		(2049, 2, 22),
		(5970, 3, 24),
		(71433, 35, 88),
	] {
		assert_eq!(batch::count(n).unwrap(), batches);
		assert_eq!(batch::required_calls(n).unwrap(), calls);
	}
	assert_eq!((batch::MAX_BATCHES, batch::MAX_CALLS), (35, 88));
	assert!(batch::count(STATES + 1).is_err());
	assert!(batch::count(usize::MAX).is_err());
	assert!(batch::pair_ordinals(35, 88).is_err());
	assert!(batch::pair_ordinals(0, 89).is_err());
	assert!(batch::pair_ordinals(0, 19).is_err());
	assert_eq!(batch::pair_ordinals(34, 88).unwrap(), (86, 87));
}

#[test]
fn batched_head_sparse_order_and_wire_binding() {
	let ids = (0..2049).map(|i| i * 3 + 5).collect::<Vec<_>>();
	let p = fixture(&ids);
	assert_eq!(p.unresolved, 2049);
	assert_eq!(p.batches.len(), 2);
	assert_eq!(
		p.batches
			.iter()
			.map(|b| (b.offset, b.ids.len()))
			.collect::<Vec<_>>(),
		vec![(0, 2048), (2048, 1)]
	);
	assert_eq!(
		p.batches
			.iter()
			.flat_map(|b| b.ids.clone())
			.collect::<Vec<_>>(),
		ids
	);
	for b in &p.batches {
		assert_eq!(b.wire.len(), 1240 + b.ids.len() * 424);
		assert_eq!(word(&b.wire, 16).unwrap(), b.ids.len() as u64);
		for i in 0..147 {
			assert_eq!(word(&b.wire, 64 + i * 8).unwrap(), i as u64);
		}
		for (i, id) in b.ids.iter().enumerate() {
			assert_eq!(word(&b.wire, 1240 + i * 424).unwrap(), ONE64 - *id as u64);
			assert_eq!(word(&b.wire, 1240 + i * 424 + 384).unwrap(), ONE64);
			assert_eq!(word(&b.wire, 1240 + i * 424 + 416).unwrap(), 63);
		}
	}
	assert_eq!(p.receipt["native_calls_required"], 22);
	assert!(serde_json::to_vec(&p.receipt).unwrap().len() <= 512 * 1024);
}

#[test]
fn batched_head_scatter_order_and_atomic_rejection() {
	let mut p = fixture(&(0..2049).collect::<Vec<_>>());
	let unchanged = p.policy.clone();
	let (next_scores, next_actions) = response(&p.batches[1], 2);
	assert!(scatter(&mut p, 1, &next_scores, &next_actions).is_err());
	let (scores, actions) = response(&p.batches[0], 1);
	let mut bad = scores.clone();
	let last = 48 + 56 * 2047;
	bad[last + 8..last + 16].copy_from_slice(&ONE64.to_le_bytes());
	assert!(scatter(&mut p, 0, &bad, &actions).is_err());
	assert_eq!(p.policy, unchanged);
	assert_eq!((p.next_batch, p.completed_rows), (0, 0));
	let mut bad_actions = actions.clone();
	bad_actions[2047] = 2;
	assert!(scatter(&mut p, 0, &scores, &bad_actions).is_err());
	assert_eq!(p.policy, unchanged);
	assert!(scatter(&mut p, 0, &scores[..scores.len() - 1], &actions).is_err());
	assert_eq!(p.policy, unchanged);
	scatter(&mut p, 0, &scores, &actions).unwrap();
	assert!(scatter(&mut p, 0, &scores, &actions).is_err());
	assert_eq!((p.next_batch, p.completed_rows), (1, 2048));
}

#[test]
fn batched_head_partial_pair_budget_retains_incomplete_state() {
	let mut p = fixture(&(0..2049).collect::<Vec<_>>());
	assert!(batch::pair_ordinals(0, 18).is_err());
	assert_eq!(batch::pair_ordinals(0, 20).unwrap(), (18, 19));
	let (scores, actions) = response(&p.batches[0], 1);
	scatter(&mut p, 0, &scores, &actions).unwrap();
	assert!(batch::pair_ordinals(p.next_batch, 20).is_err());
	assert!(batch::pair_ordinals(p.next_batch, 21).is_err());
	assert!(complete(&p).is_err());
	assert_eq!((p.next_batch, p.completed_rows), (1, 2048));
	assert_eq!(p.policy[2048], 0);
	assert_eq!(batch::pair_ordinals(p.next_batch, 22).unwrap(), (20, 21));
}

#[test]
fn batched_head_complete_policy_preserves_sparse_global_order() {
	let mut ids = (0..2048).map(|i| i * 3 + 5).collect::<Vec<_>>();
	ids.push(STATES - 1);
	let mut p = fixture(&ids);
	assert!(complete(&p).is_err());
	for index in 0..p.batches.len() {
		let (scores, actions) = response(&p.batches[index], index as u8 + 1);
		scatter(&mut p, index, &scores, &actions).unwrap();
	}
	complete(&p).unwrap();
	let mut expected = vec![0; STATES];
	for id in &ids[..2048] {
		expected[*id] = 1;
	}
	expected[STATES - 1] = 2;
	assert_eq!(p.policy, expected);
	assert_eq!((p.next_batch, p.completed_rows), (2, 2049));
	let empty = fixture(&[]);
	complete(&empty).unwrap();
	assert!(empty.batches.is_empty());
}
