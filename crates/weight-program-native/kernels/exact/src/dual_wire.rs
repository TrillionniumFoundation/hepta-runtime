// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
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

//! Bounded little-endian HNDUAL01 framing with explicit row and column lengths.
use crate::certificate::{Certificate, Row, MAX_DIMENSIONS, MAX_ROWS};
use crate::{Error, Result};
pub const MAGIC: &[u8; 8] = b"HNDUAL01";
pub const MAX_PACKET_BYTES: usize = 24 + MAX_ROWS * (16 + 8 * MAX_DIMENSIONS);

fn word<const N: usize>(raw: &[u8], offset: &mut usize) -> Result<[u8; N]> {
	let end = offset.checked_add(N).ok_or(Error::Overflow)?;
	let slice = raw
		.get(*offset..end)
		.ok_or(Error::Invalid("truncated packet"))?;
	*offset = end;
	slice.try_into().map_err(|_| Error::Invalid("word width"))
}
pub fn parse(raw: &[u8]) -> Result<Certificate> {
	if raw.len() > MAX_PACKET_BYTES {
		return Err(Error::Invalid("packet byte cap"));
	}
	let mut offset = 0;
	if &word::<8>(raw, &mut offset)? != MAGIC {
		return Err(Error::Invalid("wire magic"));
	}
	let dimensions = u32::from_le_bytes(word(raw, &mut offset)?) as usize;
	let rows = u32::from_le_bytes(word(raw, &mut offset)?) as usize;
	if !(1..=MAX_DIMENSIONS).contains(&dimensions) || !(1..=MAX_ROWS).contains(&rows) {
		return Err(Error::Invalid("wire matrix dimensions"));
	}
	let expected = 24usize
		.checked_add(
			rows.checked_mul(16 + dimensions * 8)
				.ok_or(Error::Overflow)?,
		)
		.ok_or(Error::Overflow)?;
	if raw.len() != expected {
		return Err(Error::Invalid("complete exact packet length"));
	}
	let radius = f64::from_bits(u64::from_le_bytes(word(raw, &mut offset)?));
	let mut data = Vec::with_capacity(rows);
	for _ in 0..rows {
		let multiplier = f64::from_bits(u64::from_le_bytes(word(raw, &mut offset)?));
		let bound = f64::from_bits(u64::from_le_bytes(word(raw, &mut offset)?));
		let mut coefficients = Vec::with_capacity(dimensions);
		for _ in 0..dimensions {
			coefficients.push(f64::from_bits(u64::from_le_bytes(word(raw, &mut offset)?)));
		}
		data.push(Row {
			multiplier,
			bound,
			coefficients,
		});
	}
	if offset != raw.len() {
		return Err(Error::Invalid("trailing bytes"));
	}
	Ok(Certificate {
		dimensions,
		radius,
		rows: data,
	})
}
