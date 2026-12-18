// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded scheduling only; the qualified native images and arithmetic are unchanged.
use super::{kernel, screen};
use anyhow::{bail, Result};

pub(super) const MAX_BATCHES: usize = screen::MAX_STATES.div_ceil(kernel::MAX_ROWS);
pub(super) const MAX_CALLS: usize = screen::BATCHES + 2 * MAX_BATCHES;

pub(super) fn count(rows: usize) -> Result<usize> {
	if rows > screen::MAX_STATES {
		bail!("saved-head unresolved count exceeds the complete qualified dataset");
	}
	Ok(rows.div_ceil(kernel::MAX_ROWS))
}

pub(super) fn required_calls(rows: usize) -> Result<usize> {
	Ok(screen::BATCHES + 2 * count(rows)?)
}

/// Reserve a whole head/argmax pair before its head starts. A smaller budget
/// retains completed pairs for the existing inverse path; no partial policy
/// is published and no native call with an unknown result is retried.
pub(super) fn pair_ordinals(index: usize, budget: u8) -> Result<(usize, usize)> {
	if index >= MAX_BATCHES || usize::from(budget) > MAX_CALLS {
		bail!("saved-head batch index or native budget is outside its bounded domain");
	}
	let head = screen::BATCHES + 2 * index;
	if head + 2 > usize::from(budget) {
		bail!("saved-head native budget exhausted before unresolved batch {index}; complete pairs only");
	}
	Ok((head, head + 1))
}
