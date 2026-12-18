// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Consumer-only integration guards; no ELF, Actor, dot or stored dataset execution.
use super::*;

fn row(mask: u64, scores: [u64; 6]) -> Vec<u8> {
	std::iter::once(mask)
		.chain(scores)
		.flat_map(u64::to_le_bytes)
		.collect()
}

#[test]
fn gamma34_batches_pin_complete_weights_and_cross_batch_row_order() {
	let mut parent = [0; 147];
	let mut candidate = [0; 147];
	parent[146] = 0x80000000;
	candidate[0] = 1;
	let raw = row(63, [0; 6]).repeat(MAX_ROWS + 1);
	let result = batches(&parent, &candidate, &raw).unwrap();
	assert_eq!(result.len(), 2);
	assert_eq!((result[0].offset, result[0].rows), (0, MAX_ROWS));
	assert_eq!((result[1].offset, result[1].rows), (MAX_ROWS, 1));
	assert_eq!(
		word(&result[0].wire, 0).unwrap(),
		u64::from_le_bytes(*b"HGAMMA01")
	);
	assert_eq!(word(&result[0].wire, 64 + 146 * 8).unwrap(), 0x80000000);
	assert_eq!(word(&result[0].wire, 64 + 147 * 8).unwrap(), 1);
	assert_eq!(&result[1].wire[2416..], &raw[MAX_ROWS * 56..]);
}

#[test]
fn gamma34_decode_rejects_action_or_boolean_drift_atomically() {
	let batch = batches(&[0; 147], &[0; 147], &row(3, [0; 6]).repeat(2))
		.unwrap()
		.remove(0);
	let mut out = vec![0; 4 + SCRATCH];
	out[..4].copy_from_slice(&[0, 1, 1, 0]);
	let mut stable = Vec::new();
	assert!(accept(&batch, &out, &[0, 0], &mut stable).is_err());
	assert!(stable.is_empty());
	out[2] = 0;
	out[3] = 2;
	assert!(accept(&batch, &out, &[0, 0], &mut stable).is_err());
	assert!(stable.is_empty());
	out[3] = 0;
	accept(&batch, &out, &[0, 0], &mut stable).unwrap();
	assert_eq!(stable, [1, 0]);
}

#[test]
fn gamma34_decode_requires_extent_order_and_zero_scratch() {
	let mut batch = batches(&[0; 147], &[0; 147], &row(1, [0; 6]))
		.unwrap()
		.remove(0);
	let mut out = vec![0; 2 + SCRATCH];
	let mut stable = Vec::new();
	assert!(accept(&batch, &out[..out.len() - 1], &[0], &mut stable).is_err());
	out[2] = 1;
	assert!(accept(&batch, &out, &[0], &mut stable).is_err());
	out[2] = 0;
	batch.offset = 1;
	assert!(accept(&batch, &out, &[0, 0], &mut stable).is_err());
	batch.offset = 0;
	assert!(accept(&batch, &out, &[], &mut stable).is_err());
	assert!(stable.is_empty());
}

#[test]
fn gamma34_wire_rejects_nonfinite_illegal_words_and_masks() {
	let mut weights = [0; 147];
	weights[146] = 0x7f800000;
	assert!(batches(&weights, &[0; 147], &row(1, [0; 6])).is_err());
	let mut scores = [0; 6];
	scores[5] = 0x7ff8000000000001;
	assert!(batches(&[0; 147], &[0; 147], &row(1, scores)).is_err());
	for mask in [0, 64] {
		assert!(batches(&[0; 147], &[0; 147], &row(mask, [0; 6])).is_err());
	}
	assert!(batches(&[0; 146], &[0; 147], &row(1, [0; 6])).is_err());
	assert!(batches(&[0; 147], &[0; 147], &[0; 55]).is_err());
}

#[test]
fn gamma34_scatter_guard_orders_negative_words_and_signed_zero_ties() {
	let mut scores = [0, 1 << 63, 0xbff0000000000000, 0xc000000000000000, 0, 0];
	assert_eq!(first_legal(&scores, 3).unwrap(), 0);
	assert_eq!(first_legal(&scores, 12).unwrap(), 2);
	scores[1] = 1;
	assert_eq!(first_legal(&scores, 3).unwrap(), 1);
	scores[5] = 0x7ff0000000000000;
	assert!(first_legal(&scores, 1).is_err());
	assert!(first_legal(&[0; 6], 0).is_err());
}
