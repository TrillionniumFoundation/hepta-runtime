// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Typed transport to the three complete inventory-page HIA owners.
//!
//! Snapshot custody, pending work, cancellation and lease publication stay in
//! their original callers. Every native call owns disjoint complete buffers;
//! a native refusal never enters the retained successful Rust implementation.

use super::super::ExecutionMode;
use super::{Cursor, ObservationInterval, ProcessListPageParams, Snapshot};
use anyhow::{Context, Result};
use serde_json::Value;

#[path = "jobs_inventory_native_link.rs"]
mod linked;

const CURSOR_HEADER: usize = 48;
const CURSOR_REPLY: usize = 80;
const PAGE_HEADER: usize = 280;
const ROW_BYTES: usize = 64;
const PAGE_REPLY: usize = 64;
const WIRE_LIMIT: usize = 65_536;
const WORK_BYTES: usize = 65_608;

fn word(bytes: &[u8], at: usize) -> Result<u64> {
	let bytes: [u8; 8] = bytes
		.get(at..at + 8)
		.context("HIA inventory reply word exceeds its complete buffer")?
		.try_into()?;
	Ok(u64::from_le_bytes(bytes))
}

fn put(bytes: &mut [u8], at: usize, value: u64) {
	bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn index(bytes: &[u8], at: usize) -> Result<usize> {
	usize::try_from(word(bytes, at)?).context("HIA inventory reply index exceeds the host range")
}

fn boundary() -> anyhow::Error {
	anyhow::anyhow!("HIA inventory page refused its source, image or private ABI")
}

fn source_text(cursor: &str, offset: u64, size: u64) -> Result<&str> {
	let start = usize::try_from(offset)?
		.checked_sub(CURSOR_HEADER)
		.context(boundary())?;
	let end = start
		.checked_add(usize::try_from(size)?)
		.context(boundary())?;
	cursor.get(start..end).context(boundary())
}

fn decode_cursor<'a>(
	params: &'a ProcessListPageParams,
	returned: u64,
	out: &[u8],
) -> Result<Option<Cursor<'a>>> {
	if returned != CURSOR_REPLY as u64 || out.len() != CURSOR_REPLY || &out[..8] != b"PJPCR001" {
		return Err(boundary());
	}
	let expected_limit = u64::from(params.limit.unwrap_or(128));
	if word(out, 64)? != expected_limit {
		return Err(boundary());
	}
	let status = word(out, 8)?;
	let error = word(out, 72)?;
	if status == 1 {
		if out[16..64].iter().any(|byte| *byte != 0) {
			return Err(boundary());
		}
		return match error {
			1 => Err(anyhow::anyhow!("invalid durable job inventory page")),
			2 => Err(anyhow::anyhow!("invalid inventory cursor")),
			3 => {
				// Preserve the original ParseIntError cause, not only its display
				// context. HIA selected overflow; a successful parse here is a
				// contradictory private reply, never a successful fallback.
				let progress = params
					.cursor
					.as_deref()
					.and_then(|value| value.strip_prefix("pending:"))
					.context(boundary())?;
				let (_, step) = progress.split_once(':').context(boundary())?;
				match step.parse::<u64>() {
					Err(cause) if cause.kind() == &std::num::IntErrorKind::PosOverflow => {
						Err(anyhow::Error::new(cause).context("invalid inventory step"))
					}
					_ => Err(boundary()),
				}
			}
			_ => Err(boundary()),
		};
	}
	if status != 0 || error != 0 || !(1..=128).contains(&expected_limit) {
		return Err(boundary());
	}
	let kind = word(out, 16)?;
	if kind == 0 {
		if params.cursor.is_some() || out[24..64].iter().any(|byte| *byte != 0) {
			return Err(boundary());
		}
		return Ok(None);
	}
	let cursor = params.cursor.as_deref().context(boundary())?;
	if word(out, 32)? != 64 {
		return Err(boundary());
	}
	let token = source_text(cursor, word(out, 24)?, word(out, 32)?)?;
	match kind {
		1 | 2 => {
			let token_offset = if kind == 1 { 48 } else { 59 };
			if word(out, 24)? != token_offset
				|| word(out, 40)? != token_offset + 65
				|| word(out, 56)? != 0
				|| (kind == 2 && !cursor.starts_with("capture-v1:"))
				|| cursor
					.as_bytes()
					.get(token_offset as usize + 64 - CURSOR_HEADER)
					!= Some(&b':')
			{
				return Err(boundary());
			}
			let after = source_text(cursor, word(out, 40)?, word(out, 48)?)?;
			if word(out, 40)?.checked_add(word(out, 48)?)
				!= Some((CURSOR_HEADER + cursor.len()) as u64)
			{
				return Err(boundary());
			}
			Ok(Some(Cursor::Page {
				token,
				after,
				captured: kind == 2,
			}))
		}
		3 => {
			if word(out, 24)? != 56
				|| word(out, 40)? != 0
				|| word(out, 48)? != 0
				|| !cursor.starts_with("pending:")
				|| cursor.as_bytes().get(72) != Some(&b':')
			{
				return Err(boundary());
			}
			Ok(Some(Cursor::Pending(token, word(out, 56)?)))
		}
		_ => Err(boundary()),
	}
}

pub(super) fn checked_cursor(params: &ProcessListPageParams) -> Result<Option<Cursor<'_>>> {
	let cursor = params.cursor.as_deref().unwrap_or_default();
	let size = CURSOR_HEADER
		.checked_add(cursor.len())
		.context(boundary())?;
	let mut input = Vec::new();
	input
		.try_reserve_exact(size)
		.context("HIA inventory complete cursor frame allocation failed")?;
	input.resize(size, 0);
	input[..8].copy_from_slice(b"PJPCQ001");
	put(&mut input, 8, u64::from(params.limit.is_some()));
	put(&mut input, 16, u64::from(params.limit.unwrap_or(0)));
	put(&mut input, 24, u64::from(params.cursor.is_some()));
	put(&mut input, 32, cursor.len() as u64);
	input[CURSOR_HEADER..].copy_from_slice(cursor.as_bytes());
	let mut out = [0xa5; CURSOR_REPLY];
	let returned = linked::invoke(linked::Owner::Cursor, &input, &mut out, &mut [])?;
	decode_cursor(params, returned, &out)
}

fn append(input: &mut Vec<u8>, bytes: &[u8]) -> Result<(u64, u64)> {
	if bytes.is_empty() {
		return Ok((0, 0));
	}
	let start = input.len();
	start.checked_add(bytes.len()).context(boundary())?;
	input
		.try_reserve(bytes.len())
		.context("HIA inventory complete frame allocation failed")?;
	input.extend_from_slice(bytes);
	Ok((start as u64, bytes.len() as u64))
}

fn span(input: &mut Vec<u8>, at: usize, bytes: &[u8]) -> Result<()> {
	let (start, length) = append(input, bytes)?;
	put(input, at, start);
	put(input, at + 8, length);
	Ok(())
}

fn interval(input: &mut [u8], at: usize, values: [u64; 3]) {
	for (index, value) in values.into_iter().enumerate() {
		put(input, at + 8 * index, value);
	}
}

fn frame(
	snapshot: &Snapshot,
	params: &ProcessListPageParams,
	after: Option<&str>,
	validation: Option<ObservationInterval>,
	lease: &Value,
) -> Result<Vec<u8>> {
	let extent = snapshot
		.rows
		.len()
		.checked_mul(ROW_BYTES)
		.and_then(|bytes| PAGE_HEADER.checked_add(bytes))
		.context(boundary())?;
	let mut input = Vec::new();
	input
		.try_reserve_exact(extent)
		.context("HIA inventory complete row frame allocation failed")?;
	input.resize(extent, 0);
	input[..8].copy_from_slice(b"PJPRQ001");
	put(&mut input, 8, u64::from(params.limit.unwrap_or(128)));
	let capture = snapshot.source.membership_capture();
	put(&mut input, 16, u64::from(capture.is_some()));
	put(&mut input, 24, u64::from(validation.is_some()));
	put(&mut input, 32, u64::from(after.is_some()));
	span(&mut input, 40, after.unwrap_or_default().as_bytes())?;
	put(&mut input, 56, snapshot.rows.len() as u64);
	span(&mut input, 64, snapshot.token.as_bytes())?;
	span(&mut input, 80, snapshot.fingerprint.as_bytes())?;
	put(&mut input, 96, snapshot.source.record_count() as u64);
	interval(
		&mut input,
		136,
		[
			snapshot.observation.started_unix_ms,
			snapshot.observation.completed_unix_ms,
			snapshot.observation.elapsed_ms,
		],
	);
	interval(
		&mut input,
		160,
		snapshot.source.content_observation().native_words(),
	);
	if let Some(value) = validation {
		interval(
			&mut input,
			184,
			[
				value.started_unix_ms,
				value.completed_unix_ms,
				value.elapsed_ms,
			],
		);
	}
	if let Some(value) = capture {
		for (index, word) in value.native_words().into_iter().enumerate() {
			put(&mut input, 208 + index * 8, word);
		}
	}
	// Preserve the complete original Value domain. Only this existing lease
	// metadata is serialized here; HIA constructs all nineteen page fields and
	// every typed row, including the shrinking loop and exact wire budget.
	let lease = serde_json::to_vec(lease)?;
	put(&mut input, 248, 1);
	span(&mut input, 256, &lease)?;
	for (index, row) in snapshot.rows.iter().enumerate() {
		let at = PAGE_HEADER + index * ROW_BYTES;
		put(
			&mut input,
			at,
			u64::try_from(row.created_unix_ms)
				.context("HIA inventory received a timestamp outside its admitted snapshot")?,
		);
		put(
			&mut input,
			at + 8,
			match &row.execution_mode {
				ExecutionMode::Isolated => 0,
				ExecutionMode::Operator => 1,
			},
		);
		span(&mut input, at + 16, row.id.as_bytes())?;
		span(&mut input, at + 32, row.host.as_bytes())?;
		span(&mut input, at + 48, row.launch_state.as_bytes())?;
	}
	Ok(input)
}

fn decode_page(
	returned: u64,
	out: &[u8],
	total: usize,
	limit: usize,
) -> Result<(usize, usize, bool, usize)> {
	let returned = usize::try_from(returned).map_err(|_| boundary())?;
	if !(PAGE_REPLY..=out.len()).contains(&returned) || &out[..8] != b"PJPRR001" {
		return Err(boundary());
	}
	let status = word(out, 8)?;
	if status != 0 {
		if returned != PAGE_REPLY || out[16..PAGE_REPLY].iter().any(|byte| *byte != 0) {
			return Err(boundary());
		}
		return match status {
			1 => Err(anyhow::anyhow!("inventory cursor unavailable")),
			2 => Err(anyhow::anyhow!(
				"one durable job identity exceeds the inventory page budget"
			)),
			_ => Err(boundary()),
		};
	}
	let start = index(out, 16)?;
	let count = index(out, 24)?;
	let end = start.checked_add(count).context(boundary())?;
	let more = word(out, 32)?;
	let text_bytes = index(out, 40)?;
	let wire_bytes = index(out, 48)?;
	let attempts = index(out, 56)?;
	if start > total
		|| end > total
		|| count > limit
		|| more != u64::from(end < total)
		|| text_bytes.checked_add(PAGE_REPLY) != Some(returned)
		|| !(79..=WIRE_LIMIT).contains(&wire_bytes)
		|| attempts != limit.min(total - start) - count + 1
		|| (count == 0 && end < total)
	{
		return Err(boundary());
	}
	Ok((text_bytes, count, more == 1, wire_bytes))
}

pub(super) fn render_with_lease(
	snapshot: &Snapshot,
	params: &ProcessListPageParams,
	after: Option<&str>,
	validation: Option<ObservationInterval>,
	lease: Value,
) -> Result<(String, bool, usize)> {
	let input = frame(snapshot, params, after, validation, &lease)?;
	let mut output = vec![0xa5; PAGE_REPLY + WIRE_LIMIT];
	let mut work = vec![0; WORK_BYTES];
	let returned = linked::invoke(linked::Owner::Render, &input, &mut output, &mut work)?;
	let (length, count, more, wire_bytes) = decode_page(
		returned,
		&output,
		snapshot.rows.len(),
		usize::from(params.limit.unwrap_or(128)),
	)?;
	let text = std::str::from_utf8(&output[PAGE_REPLY..PAGE_REPLY + length]).context(boundary())?;
	let mut wire = vec![0xa5; WIRE_LIMIT];
	let returned = linked::invoke(linked::Owner::Wire, text.as_bytes(), &mut wire, &mut [])?;
	if returned != wire_bytes as u64 {
		return Err(boundary());
	}
	// The unchanged server still wraps this inner text in its SDK result. This
	// call owns the same budget decision as the original renderer, not transport.
	Ok((text.to_owned(), more, count))
}

#[cfg(test)]
#[path = "jobs_inventory_native_tests.rs"]
mod tests;
