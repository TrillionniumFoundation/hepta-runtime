// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Compact, versioned derived rows; authoritative receipt JSON never changes.
use super::*;

const MAGIC: &[u8; 4] = b"HAR1";
const FORMAT: &str = "binary-v1";
const FORMAT_KEY: &str = "row_codec";
const FIXED: usize = 167;

pub(super) struct View<'a> {
	pub(super) identity: Id,
	pub(super) owner: Id,
	pub(super) accepted: u128,
	pub(super) elapsed: Option<u64>,
	pub(super) state: DurableState,
	pub(super) stamp: FileStamp,
	pub(super) tool: &'a str,
}
pub(super) fn encode(entry: &Entry) -> Result<Vec<u8>> {
	if !valid_tool(&entry.record.tool_name) {
		bail!("invalid archive index tool");
	}
	let mut raw = vec![0u8; FIXED + entry.record.tool_name.len()];
	raw[..4].copy_from_slice(MAGIC);
	raw[4..36].copy_from_slice(&id(&entry.record.request_id)?);
	raw[36..68].copy_from_slice(&id(&entry.record.owner)?);
	raw[68..84].copy_from_slice(&entry.record.accepted_unix_ms.to_be_bytes());
	if let Some(elapsed) = entry.record.elapsed_ms {
		raw[84] = 1;
		raw[85..93].copy_from_slice(&elapsed.to_be_bytes());
	}
	raw[93] = match entry.record.state {
		DurableState::Unknown => 0,
		DurableState::Completed => 1,
		DurableState::Failed => 2,
	};
	raw[94..166].copy_from_slice(&cold::stamp_value(entry.stamp));
	raw[166] = entry.record.tool_name.len() as u8;
	raw[FIXED..].copy_from_slice(entry.record.tool_name.as_bytes());
	Ok(raw)
}
pub(super) fn view(raw: &[u8]) -> Result<View<'_>> {
	if raw.len() < FIXED
		|| &raw[..4] != MAGIC
		|| raw[166] == 0
		|| raw[166] > 64
		|| raw.len() != FIXED + usize::from(raw[166])
	{
		bail!("invalid compact archive row");
	}
	let elapsed_word = u64::from_be_bytes(raw[85..93].try_into()?);
	let elapsed = match raw[84] {
		0 if elapsed_word == 0 => None,
		1 => Some(elapsed_word),
		_ => bail!("invalid compact archive elapsed"),
	};
	let state = match raw[93] {
		0 => DurableState::Unknown,
		1 => DurableState::Completed,
		2 => DurableState::Failed,
		_ => bail!("invalid compact archive state"),
	};
	let tool = std::str::from_utf8(&raw[FIXED..])?;
	if !valid_tool(tool) {
		bail!("invalid archive index tool");
	}
	Ok(View {
		identity: raw[4..36].try_into()?,
		owner: raw[36..68].try_into()?,
		accepted: u128::from_be_bytes(raw[68..84].try_into()?),
		elapsed,
		state,
		stamp: cold::decode_stamp(&raw[94..166])?,
		tool,
	})
}
// A recognized compact row must pass the complete parser. Corruption cannot
// become absence or fall through to the legacy JSON decoder.
pub(super) fn view_if_compact(raw: &[u8]) -> Result<Option<View<'_>>> {
	if raw.starts_with(MAGIC) {
		view(raw).map(Some)
	} else {
		Ok(None)
	}
}
fn hex(value: &Id) -> String {
	const DIGITS: &[u8; 16] = b"0123456789abcdef";
	let mut result = String::with_capacity(64);
	for byte in value {
		result.push(DIGITS[(byte >> 4) as usize] as char);
		result.push(DIGITS[(byte & 15) as usize] as char);
	}
	result
}
pub(super) fn decode(raw: &[u8]) -> Result<Entry> {
	if !raw.starts_with(MAGIC) {
		return Ok(serde_json::from_slice(raw)?);
	}
	let value = view(raw)?;
	Ok(Entry {
		record: Record {
			request_id: hex(&value.identity),
			owner: hex(&value.owner),
			tool_name: value.tool.into(),
			state: value.state,
			accepted_unix_ms: value.accepted,
			elapsed_ms: value.elapsed,
		},
		stamp: value.stamp,
	})
}
