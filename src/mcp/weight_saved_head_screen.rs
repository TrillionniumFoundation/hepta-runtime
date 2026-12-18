// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Marshaling and receipt checks for the already qualified HIA Gamma34 image.
//! No host stability bound, dot product or arbitrary-precision arithmetic runs here.
use anyhow::{bail, Context, Result};

pub(super) const MAX_ROWS: usize = 4096;
pub(super) const MAX_STATES: usize = 71433;
pub(super) const BATCHES: usize = MAX_STATES.div_ceil(MAX_ROWS);
pub(super) const SCRATCH: usize = 4080;
pub(super) const MAX_CALLS: usize = BATCHES + 2;

pub(super) struct Batch {
	pub offset: usize,
	pub rows: usize,
	pub wire: Vec<u8>,
}

fn word(bytes: &[u8], offset: usize) -> Result<u64> {
	Ok(u64::from_le_bytes(
		bytes
			.get(offset..offset + 8)
			.context("complete screen word")?
			.try_into()?,
	))
}

pub(super) fn batches(parent: &[u32], candidate: &[u32], scores: &[u8]) -> Result<Vec<Batch>> {
	if parent.len() != 147
		|| candidate.len() != 147
		|| parent
			.iter()
			.chain(candidate)
			.any(|w| w & 0x7f800000 == 0x7f800000)
		|| scores.is_empty()
		|| scores.len() % 56 != 0
		|| scores.len() / 56 > MAX_STATES
	{
		bail!("Gamma34 requires finite Q147 and a bounded complete score sequence");
	}
	// Every input is validated before any batch is handed to a native call.
	for row in scores.chunks_exact(56) {
		if !(1..=63).contains(&word(row, 0)?) {
			bail!("Gamma34 legal mask is outside 1..63");
		}
		for a in 0..6 {
			if word(row, 8 + a * 8)? & 0x7ff0000000000000 == 0x7ff0000000000000 {
				bail!("Gamma34 rejects every nonfinite score, including illegal actions");
			}
		}
	}
	let mut result = Vec::new();
	for (index, rows) in scores.chunks(MAX_ROWS * 56).enumerate() {
		let n = rows.len() / 56;
		let mut wire = Vec::with_capacity(2416 + 56 * n);
		for value in [
			u64::from_le_bytes(*b"HGAMMA01"),
			1,
			n as u64,
			147,
			6,
			56,
			SCRATCH as u64,
			0,
		] {
			wire.extend_from_slice(&value.to_le_bytes());
		}
		for value in parent.iter().chain(candidate) {
			wire.extend_from_slice(&u64::from(*value).to_le_bytes());
		}
		wire.extend_from_slice(rows);
		result.push(Batch {
			offset: index * MAX_ROWS,
			rows: n,
			wire,
		});
	}
	Ok(result)
}

/// Only complete, ordered, successful native batches contribute to the mask.
pub(super) fn accept(
	batch: &Batch,
	output: &[u8],
	parent_actions: &[u8],
	stable: &mut Vec<u8>,
) -> Result<()> {
	if batch.rows == 0
		|| batch.rows > MAX_ROWS
		|| batch.offset != stable.len()
		|| batch
			.offset
			.checked_add(batch.rows)
			.is_none_or(|end| end > parent_actions.len())
		|| output.len() != 2 * batch.rows + SCRATCH
		|| output[2 * batch.rows..].iter().any(|byte| *byte != 0)
	{
		bail!("Gamma34 output order, extent or zero scratch mismatch");
	}
	for (row, pair) in output[..2 * batch.rows].chunks_exact(2).enumerate() {
		if pair[0] > 5 || pair[0] != parent_actions[batch.offset + row] || pair[1] > 1 {
			bail!("Gamma34 original action or boolean stable flag mismatch");
		}
	}
	stable.extend(output[..2 * batch.rows].chunks_exact(2).map(|pair| pair[1]));
	Ok(())
}

/// Bounded u64 word-order guard on the already native-produced unresolved rows.
/// This checks first-legal argmax only; it does not calculate a stability margin.
pub(super) fn first_legal(scores: &[u64; 6], mask: u8) -> Result<u8> {
	if !(1..=63).contains(&mask)
		|| scores
			.iter()
			.any(|w| w & 0x7ff0000000000000 == 0x7ff0000000000000)
	{
		bail!("finite scores and a nonempty six-action mask required");
	}
	fn ordered(word: u64) -> u64 {
		let word = if word & 0x7fffffffffffffff == 0 {
			0
		} else {
			word
		};
		if word >> 63 == 0 {
			word ^ (1 << 63)
		} else {
			!word
		}
	}
	let mut winner = mask.trailing_zeros() as usize;
	for action in winner + 1..6 {
		if mask & (1 << action) != 0 && ordered(scores[action]) > ordered(scores[winner]) {
			winner = action;
		}
	}
	Ok(winner as u8)
}

#[cfg(test)]
#[path = "weight_saved_head_screen_tests.rs"]
mod tests;
