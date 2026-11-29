// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Reused fixed ZIP-storage transform from the qualified full-checkpoint writer.
//! This is a byte primitive, not source authentication, mutation authority or model validation.
use serde_json::Value;
use std::collections::BTreeSet;
type Result<T> = std::result::Result<T, String>;
pub const CHECKPOINT_BYTES: usize = 3_286_207;
pub const STORAGE_OFFSET: usize = 2_493_568;
pub const STORAGE_BYTES: usize = 96 * 256 * 4;

#[derive(Debug)]
struct Layout {
	name: String,
	local_crc: Option<usize>,
	central_crc: usize,
	descriptor_crc: Option<usize>,
	original_crc: u32,
	members: usize,
}
fn region(bytes: &[u8], at: usize, length: usize) -> Result<&[u8]> {
	let end = at.checked_add(length).ok_or("ZIP extent overflow")?;
	bytes
		.get(at..end)
		.ok_or_else(|| "ZIP extent outside original bytes".into())
}
fn u16_at(bytes: &[u8], at: usize) -> Result<usize> {
	Ok(u16::from_le_bytes(region(bytes, at, 2)?.try_into().map_err(|_| "U16 extent")?) as usize)
}
fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
	Ok(u32::from_le_bytes(
		region(bytes, at, 4)?.try_into().map_err(|_| "U32 extent")?,
	))
}
fn u64_at(bytes: &[u8], at: usize) -> Result<u64> {
	Ok(u64::from_le_bytes(
		region(bytes, at, 8)?.try_into().map_err(|_| "U64 extent")?,
	))
}
fn require(condition: bool, message: &str) -> Result<()> {
	if condition {
		Ok(())
	} else {
		Err(message.into())
	}
}
pub fn crc32(bytes: &[u8]) -> u32 {
	let mut crc = !0_u32;
	for byte in bytes {
		crc ^= u32::from(*byte);
		for _ in 0..8 {
			crc = (crc >> 1) ^ (0xedb8_8320 & (0_u32.wrapping_sub(crc & 1)));
		}
	}
	!crc
}
fn layout(bytes: &[u8], storage: usize, length: usize) -> Result<Layout> {
	require(bytes.len() >= 22, "ZIP end record absent")?;
	let start = bytes.len().saturating_sub(65_557);
	let mut end_record = None;
	for at in (start..=bytes.len() - 22).rev() {
		if u32_at(bytes, at)? == 0x0605_4b50 && at + 22 + u16_at(bytes, at + 20)? == bytes.len() {
			end_record = Some(at);
			break;
		}
	}
	let eocd = end_record.ok_or("ZIP end record does not terminate the file")?;
	require(
		u16_at(bytes, eocd + 4)? == 0 && u16_at(bytes, eocd + 6)? == 0,
		"multi-disk ZIP unsupported",
	)?;
	let members = u16_at(bytes, eocd + 10)?;
	require(
		(1..=1024).contains(&members) && u16_at(bytes, eocd + 8)? == members,
		"ZIP member count differs",
	)?;
	let central_length = u32_at(bytes, eocd + 12)? as usize;
	let central_start = u32_at(bytes, eocd + 16)? as usize;
	let central_end = central_start
		.checked_add(central_length)
		.ok_or("central directory overflow")?;
	require(
		central_end <= eocd,
		"central directory overlaps ZIP end record",
	)?;
	let mut at = central_start;
	let mut names = BTreeSet::new();
	let mut found = None;
	for _ in 0..members {
		require(
			u32_at(bytes, at)? == 0x0201_4b50,
			"central member signature differs",
		)?;
		region(bytes, at, 46)?;
		let flags = u16_at(bytes, at + 8)?;
		let method = u16_at(bytes, at + 10)?;
		let original_crc = u32_at(bytes, at + 16)?;
		let compressed = u32_at(bytes, at + 20)? as usize;
		let decoded = u32_at(bytes, at + 24)? as usize;
		let name_length = u16_at(bytes, at + 28)?;
		let extra_length = u16_at(bytes, at + 30)?;
		let comment_length = u16_at(bytes, at + 32)?;
		let local = u32_at(bytes, at + 42)? as usize;
		let name = region(bytes, at + 46, name_length)?.to_vec();
		require(names.insert(name.clone()), "duplicate ZIP member")?;
		require(
			flags & 1 == 0 && local < central_start,
			"encrypted or invalid local ZIP member",
		)?;
		require(
			u32_at(bytes, local)? == 0x0403_4b50,
			"local member signature differs",
		)?;
		require(
			u16_at(bytes, local + 6)? == flags && u16_at(bytes, local + 8)? == method,
			"local and central flags or methods differ",
		)?;
		let local_name = u16_at(bytes, local + 26)?;
		let local_extra = u16_at(bytes, local + 28)?;
		require(
			region(bytes, local + 30, local_name)? == name,
			"local and central names differ",
		)?;
		let payload = local
			.checked_add(30 + local_name + local_extra)
			.ok_or("local payload overflow")?;
		let payload_end = payload
			.checked_add(compressed)
			.ok_or("local payload length overflow")?;
		require(
			payload_end <= central_start,
			"local payload overlaps central directory",
		)?;
		if payload == storage {
			require(
				found.is_none() && method == 0 && compressed == length && decoded == length,
				"target storage layout is not a unique stored member",
			)?;
			require(
				crc32(region(bytes, storage, length)?) == original_crc,
				"original storage CRC differs",
			)?;
			let local_value = u32_at(bytes, local + 14)?;
			let local_crc = if flags & 8 == 0 {
				require(local_value == original_crc, "local storage CRC differs")?;
				Some(local + 14)
			} else if local_value == original_crc {
				Some(local + 14)
			} else {
				require(
					local_value == 0,
					"descriptor member has inconsistent local CRC",
				)?;
				None
			};
			let descriptor_crc = if flags & 8 == 0 {
				None
			} else {
				let crc_at = if u32_at(bytes, payload_end)? == 0x0807_4b50 {
					payload_end + 4
				} else {
					payload_end
				};
				require(
					u32_at(bytes, crc_at)? == original_crc,
					"data descriptor CRC differs",
				)?;
				let short = u32_at(bytes, crc_at + 4)? as usize == length
					&& u32_at(bytes, crc_at + 8)? as usize == length;
				let wide = u64_at(bytes, crc_at + 4)? == length as u64
					&& u64_at(bytes, crc_at + 12)? == length as u64;
				require(
					short != wide,
					"data descriptor sizes are ambiguous or inconsistent",
				)?;
				let descriptor_end = crc_at + if wide { 20 } else { 12 };
				require(
					descriptor_end <= central_start,
					"data descriptor overlaps central directory",
				)?;
				Some(crc_at)
			};
			found = Some(Layout {
				name: String::from_utf8(name).map_err(|_| "target ZIP name is not UTF8")?,
				local_crc,
				central_crc: at + 16,
				descriptor_crc,
				original_crc,
				members,
			});
		}
		at = at
			.checked_add(46 + name_length + extra_length + comment_length)
			.ok_or("central member overflow")?;
		require(at <= central_end, "central member exceeds directory")?;
	}
	require(at == central_end, "central directory length differs")?;
	found.ok_or_else(|| "authenticated storage has no matching ZIP member".into())
}
fn patch_storage(original: &[u8], replacement: &[u8], offset: usize) -> Result<(Vec<u8>, Value)> {
	let info = layout(original, offset, replacement.len())?;
	let mut output = original.to_vec();
	output[offset..offset + replacement.len()].copy_from_slice(replacement);
	let new_crc = crc32(replacement);
	let mut ranges = vec![(offset, replacement.len()), (info.central_crc, 4)];
	if let Some(at) = info.local_crc {
		ranges.push((at, 4));
	}
	if let Some(at) = info.descriptor_crc {
		ranges.push((at, 4));
	}
	for (at, length) in &ranges {
		if *length == 4 && *at != offset {
			output[*at..*at + 4].copy_from_slice(&new_crc.to_le_bytes());
		}
	}
	ranges.sort_unstable();
	for pair in ranges.windows(2) {
		require(
			pair[0].0 + pair[0].1 <= pair[1].0,
			"declared patch ranges overlap",
		)?;
	}
	let mut previous = 0;
	for (at, length) in &ranges {
		require(
			output[previous..*at] == original[previous..*at],
			"bytes outside declared patch changed",
		)?;
		previous = *at + *length;
	}
	require(
		output[previous..] == original[previous..],
		"trailing opaque bytes changed",
	)?;
	let after = layout(&output, offset, replacement.len())?;
	require(
		after.name == info.name && after.original_crc == new_crc,
		"patched ZIP readback differs",
	)?;
	let changed = original.iter().zip(&output).filter(|(a, b)| a != b).count();
	Ok((
		output,
		serde_json::json!({
			"member":info.name,"member_count":info.members,"storage_offset":offset,
			"storage_bytes":replacement.len(),"original_crc32":format!("{:08x}",info.original_crc),
			"candidate_crc32":format!("{new_crc:08x}"),"changed_byte_count":changed,
			"allowed_changed_ranges":ranges,"all_other_bytes_identical":true,
			"model_metadata_and_pickle_bytes_identical":true,"zip_crc_readback_pass":true,
			"central_crc_offset":info.central_crc,"local_crc_offset":info.local_crc,
			"descriptor_crc_offset":info.descriptor_crc
		}),
	))
}
pub fn transposed_storage(head: &[u8]) -> Result<Vec<u8>> {
	require(
		head.len() == STORAGE_BYTES,
		"candidate requires exactly 24576 F32 words",
	)?;
	let mut storage = vec![0; STORAGE_BYTES];
	for row in 0..96 {
		for col in 0..256 {
			storage[(col * 96 + row) * 4..(col * 96 + row + 1) * 4]
				.copy_from_slice(&head[(row * 256 + col) * 4..(row * 256 + col + 1) * 4]);
		}
	}
	Ok(storage)
}

pub fn replace_fixed_storage(original: &[u8], storage: &[u8]) -> Result<(Vec<u8>, Value)> {
	require(
		original.len() == CHECKPOINT_BYTES,
		"fixed original checkpoint extent differs",
	)?;
	require(
		storage.len() == STORAGE_BYTES,
		"fixed shared-head storage extent differs",
	)?;
	patch_storage(original, storage, STORAGE_OFFSET)
}

/// Call only after authenticating a permitted original and its complete exact F32 radius.
pub fn replace_fixed_head(original: &[u8], head: &[u8]) -> Result<(Vec<u8>, Value)> {
	replace_fixed_storage(original, &transposed_storage(head)?)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
