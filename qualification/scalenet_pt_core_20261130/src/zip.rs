// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded stored-ZIP metadata, CRC and non-overlap validation. No pickle decoder.
use anyhow::{ensure, Context, Result};
use std::collections::BTreeSet;
use std::ops::Range;

pub(super) const MEMBERS: usize = 36;
pub(super) const MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug)]
pub(super) struct Member {
	pub name: String,
	pub local: usize,
	pub payload: Range<usize>,
	pub flags: u16,
	pub crc: u32,
	pub crc_fields: Vec<usize>,
	pub central: usize,
}

pub(super) fn region(bytes: &[u8], at: usize, length: usize) -> Result<&[u8]> {
	let end = at.checked_add(length).context("ZIP extent overflow")?;
	bytes
		.get(at..end)
		.context("ZIP extent outside complete file")
}
fn u16_at(bytes: &[u8], at: usize) -> Result<u16> {
	Ok(u16::from_le_bytes(region(bytes, at, 2)?.try_into()?))
}
fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
	Ok(u32::from_le_bytes(region(bytes, at, 4)?.try_into()?))
}
fn u64_at(bytes: &[u8], at: usize) -> Result<u64> {
	Ok(u64::from_le_bytes(region(bytes, at, 8)?.try_into()?))
}
fn size_at(bytes: &[u8], at: usize) -> Result<usize> {
	let size = u32_at(bytes, at)? as usize;
	ensure!(
		size <= MAX_BYTES,
		"ZIP size or offset exceeds fixed file bound"
	);
	Ok(size)
}
fn footer(bytes: &[u8]) -> Result<(usize, usize)> {
	ensure!(
		(22..=MAX_BYTES).contains(&bytes.len()),
		"bounded complete ZIP required"
	);
	let eocd = bytes.len() - 22;
	ensure!(
		u32_at(bytes, eocd)? == 0x0605_4b50,
		"comment-free ZIP end record required"
	);
	ensure!(
		u16_at(bytes, eocd + 4)? == 0
			&& u16_at(bytes, eocd + 6)? == 0
			&& usize::from(u16_at(bytes, eocd + 8)?) == MEMBERS
			&& usize::from(u16_at(bytes, eocd + 10)?) == MEMBERS
			&& u16_at(bytes, eocd + 20)? == 0,
		"single-disk fixed 36-member ZIP required"
	);
	let length = size_at(bytes, eocd + 12)?;
	let start = size_at(bytes, eocd + 16)?;
	let end = start
		.checked_add(length)
		.context("central extent overflow")?;
	ensure!(end <= eocd, "central directory overlaps end record");
	if end != eocd {
		ensure!(end + 76 == eocd, "unrecognized ZIP footer gap");
		ensure!(
			u32_at(bytes, end)? == 0x0606_4b50
				&& u64_at(bytes, end + 4)? == 44
				&& u32_at(bytes, end + 16)? == 0
				&& u32_at(bytes, end + 20)? == 0
				&& u64_at(bytes, end + 24)? == MEMBERS as u64
				&& u64_at(bytes, end + 32)? == MEMBERS as u64
				&& u64_at(bytes, end + 40)? == length as u64
				&& u64_at(bytes, end + 48)? == start as u64
				&& u32_at(bytes, end + 56)? == 0x0706_4b50
				&& u32_at(bytes, end + 60)? == 0
				&& u64_at(bytes, end + 64)? == end as u64
				&& u32_at(bytes, end + 72)? == 1,
			"ZIP64 footer differs from bounded central directory"
		);
	}
	Ok((start, end))
}

pub(super) fn parse(bytes: &[u8]) -> Result<Vec<Member>> {
	let (central_start, central_end) = footer(bytes)?;
	let mut cursor = central_start;
	let mut names = BTreeSet::new();
	let mut result = Vec::with_capacity(MEMBERS);
	for _ in 0..MEMBERS {
		region(bytes, cursor, 46)?;
		ensure!(u32_at(bytes, cursor)? == 0x0201_4b50, "central signature");
		let flags = u16_at(bytes, cursor + 8)?;
		let size = size_at(bytes, cursor + 20)?;
		ensure!(
			flags & !0x0808 == 0
				&& u16_at(bytes, cursor + 10)? == 0
				&& size_at(bytes, cursor + 24)? == size
				&& u16_at(bytes, cursor + 34)? == 0,
			"only unencrypted stored members on one disk"
		);
		let name_length = usize::from(u16_at(bytes, cursor + 28)?);
		let extra_length = usize::from(u16_at(bytes, cursor + 30)?);
		let comment_length = usize::from(u16_at(bytes, cursor + 32)?);
		ensure!(
			(1..=256).contains(&name_length) && comment_length == 0,
			"bounded uncommented member"
		);
		let raw_name = region(bytes, cursor + 46, name_length)?;
		ensure!(raw_name.is_ascii(), "fixed member name must be ASCII");
		let name = std::str::from_utf8(raw_name)?.to_owned();
		ensure!(
			!name.contains(['\\', ':', '\0'])
				&& name
					.split('/')
					.all(|p| !p.is_empty() && p != "." && p != "..")
				&& names.insert(name.clone()),
			"unsafe or duplicate ZIP member name"
		);
		let local = size_at(bytes, cursor + 42)?;
		region(bytes, local, 30)?;
		ensure!(
			local < central_start && u32_at(bytes, local)? == 0x0403_4b50,
			"local header extent"
		);
		ensure!(
			u16_at(bytes, local + 6)? == flags && u16_at(bytes, local + 8)? == 0,
			"local flags or compression differs"
		);
		let local_name = usize::from(u16_at(bytes, local + 26)?);
		let local_extra = usize::from(u16_at(bytes, local + 28)?);
		ensure!(
			region(bytes, local + 30, local_name)? == raw_name,
			"local name differs"
		);
		let payload = local
			.checked_add(30 + local_name + local_extra)
			.context("payload overflow")?;
		let end = payload.checked_add(size).context("payload size overflow")?;
		ensure!(end <= central_start, "payload overlaps central directory");
		let crc = u32_at(bytes, cursor + 16)?;
		ensure!(
			crc32fast::hash(region(bytes, payload, size)?) == crc,
			"member CRC differs"
		);
		let local_crc = u32_at(bytes, local + 14)?;
		let local_compressed = u32_at(bytes, local + 18)?;
		let local_decoded = u32_at(bytes, local + 22)?;
		let mut crc_fields = vec![cursor + 16];
		if flags & 8 == 0 {
			ensure!(
				local_crc == crc
					&& local_compressed as usize == size
					&& local_decoded as usize == size,
				"non-descriptor local metadata differs"
			);
			crc_fields.push(local + 14);
		} else {
			ensure!(
				(local_crc == 0 || local_crc == crc)
					&& (local_compressed == 0 || local_compressed as usize == size)
					&& (local_decoded == 0 || local_decoded as usize == size),
				"descriptor local metadata differs"
			);
			if local_crc != 0 {
				crc_fields.push(local + 14);
			}
		}
		result.push(Member {
			name,
			local,
			payload: payload..end,
			flags,
			crc,
			crc_fields,
			central: cursor,
		});
		cursor = cursor
			.checked_add(46 + name_length + extra_length + comment_length)
			.context("central member overflow")?;
		ensure!(cursor <= central_end, "central member exceeds directory");
	}
	ensure!(cursor == central_end, "central directory length differs");
	result.sort_by_key(|member| member.local);
	ensure!(
		result.first().is_some_and(|m| m.local == 0),
		"no ZIP preamble"
	);
	for i in 0..result.len() {
		let next = result
			.get(i + 1)
			.map_or(central_start, |member| member.local);
		let member = &mut result[i];
		ensure!(member.payload.end <= next, "overlapping ZIP member extents");
		if member.flags & 8 == 0 {
			ensure!(
				member.payload.end == next,
				"unexpected non-descriptor member gap"
			);
		} else {
			let start = member.payload.end;
			ensure!(
				u32_at(bytes, start)? == 0x0807_4b50,
				"signed descriptor required"
			);
			ensure!(
				u32_at(bytes, start + 4)? == member.crc,
				"descriptor CRC differs"
			);
			let length = member.payload.len();
			match next - start {
				16 => ensure!(
					u32_at(bytes, start + 8)? as usize == length
						&& u32_at(bytes, start + 12)? as usize == length,
					"short descriptor size differs"
				),
				24 => ensure!(
					u64_at(bytes, start + 8)? == length as u64
						&& u64_at(bytes, start + 16)? == length as u64,
					"wide descriptor size differs"
				),
				_ => anyhow::bail!("descriptor extent must exactly meet next local header"),
			}
			member.crc_fields.push(start + 4);
		}
	}
	Ok(result)
}
