// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Source-bound HIA Record JSON values and compact rendering.
//!
//! The original file guards, domain checks and publication order stay with the
//! Rust owner. Only an explicit HIA schema refusal may request the original
//! Serde error carrier. That diagnostic path can never return a Rust Record.

#[cfg(not(all(
	target_os = "linux",
	target_arch = "x86_64",
	target_pointer_width = "64"
)))]
compile_error!("the HIA Record codec requires the qualified Linux x86_64 LP64 ABI");

use super::{DurableState, Record, RecordFields, MAX_RECORD_BYTES};
use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::sync::OnceLock;

const HEADER: usize = 128;
const OUTPUT_BYTES: usize = MAX_RECORD_BYTES * 6 + 512;
const WORKSPACE_BYTES: usize = 16 * 1024;

core::arch::global_asm!(concat!(
	".pushsection .text.hepta_hia_audit_record_json_v1,\"ax\",@progbits\n",
	".balign 16\n",
	".global hepta_hia_audit_record_json_v1\n",
	".hidden hepta_hia_audit_record_json_v1\n",
	".type hepta_hia_audit_record_json_v1,@function\n",
	"hepta_hia_audit_record_json_v1:\n",
	".incbin \"",
	env!("CARGO_MANIFEST_DIR"),
	"/src/mcp/runtime/request_audit_record_json_v1_x86_64.bin\"\n",
	".global hepta_hia_audit_record_json_v1_end\n",
	".hidden hepta_hia_audit_record_json_v1_end\n",
	"hepta_hia_audit_record_json_v1_end:\n",
	".size hepta_hia_audit_record_json_v1,.-hepta_hia_audit_record_json_v1\n",
	".popsection\n",
));

unsafe extern "C" {
	static hepta_hia_audit_record_json_v1_end: u8;
	fn hepta_hia_audit_record_json_v1(
		source: *const u8,
		source_len: u64,
		output: *mut u8,
		output_capacity: u64,
		workspace: *mut u8,
		workspace_len: u64,
	) -> u64;
}

const IMAGE: &[u8] = include_bytes!("request_audit_record_json_v1_x86_64.bin");
const SOURCE: &[u8] = include_bytes!("../../../hia/native/request_audit_record_json_v1.hepta");
// Generated only after actual native compilation and independent differential
// qualification. No placeholder image, dynamic loader or runtime selector.
include!("request_audit_native_codec_pins.rs");

fn admitted() -> bool {
	static ADMITTED: OnceLock<bool> = OnceLock::new();
	*ADMITTED.get_or_init(|| {
		let start = hepta_hia_audit_record_json_v1 as *const () as *const u8;
		let end = core::ptr::addr_of!(hepta_hia_audit_record_json_v1_end) as usize;
		if end.checked_sub(start as usize) != Some(IMAGE_LEN) || IMAGE.len() != IMAGE_LEN {
			return false;
		}
		// The two linker-owned labels bound this immutable executable section.
		let instructions = unsafe { std::slice::from_raw_parts(start, IMAGE_LEN) };
		let image: [u8; 32] = Sha256::digest(instructions).into();
		let source: [u8; 32] = Sha256::digest(SOURCE).into();
		instructions == IMAGE
			&& image == IMAGE_PIN
			&& SOURCE.len() == SOURCE_LEN
			&& source == SOURCE_PIN
	})
}

#[cfg(test)]
thread_local! {
	static CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
	static DIAGNOSTICS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
	static RETURN_OVERRIDE: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
	static ABI_RETURN_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
	static CORRUPT_RESPONSE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

enum Operation {
	Decode,
	Encode,
}

struct Reply {
	status: u32,
	bytes: Vec<u8>,
	written: u64,
}

fn invoke(source: &[u8], operation: Operation) -> Result<Reply> {
	if !admitted() {
		bail!("HIA Record codec source or linked image differs from its fixed binding");
	}
	let mut bytes = vec![0xa5; OUTPUT_BYTES];
	let mut workspace = vec![0; WORKSPACE_BYTES];
	put(
		&mut workspace,
		0,
		match operation {
			Operation::Decode => 0,
			Operation::Encode => u64::MAX,
		},
	);
	// All three complete buffers are disjoint and live until the admitted
	// synchronous SysV entry returns. No pointer is retained by the codec.
	let returned = unsafe {
		hepta_hia_audit_record_json_v1(
			source.as_ptr(),
			source.len() as u64,
			bytes.as_mut_ptr(),
			bytes.len() as u64,
			workspace.as_mut_ptr(),
			workspace.len() as u64,
		)
	};
	#[cfg(test)]
	let returned = {
		CALLS.with(|value| value.set(value.get() + 1));
		ABI_RETURN_OVERRIDE
			.with(std::cell::Cell::take)
			.unwrap_or(returned)
	};
	let status = u32::try_from(returned)
		.map_err(|_| anyhow!("HIA Record codec returned a nonzero ABI status"))?;
	#[cfg(test)]
	let status = {
		if CORRUPT_RESPONSE.with(std::cell::Cell::take) {
			bytes[0] ^= 1;
		}
		RETURN_OVERRIDE
			.with(std::cell::Cell::take)
			.unwrap_or(status)
	};
	Ok(Reply {
		status,
		bytes,
		written: get(&workspace, 8),
	})
}

fn put(bytes: &mut [u8], offset: usize, value: u64) {
	bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn get(bytes: &[u8], offset: usize) -> u64 {
	let mut word = [0; 8];
	word.copy_from_slice(&bytes[offset..offset + 8]);
	u64::from_le_bytes(word)
}

fn refusal(raw: &[u8]) -> anyhow::Error {
	#[cfg(test)]
	DIAGNOSTICS.with(|value| value.set(value.get() + 1));
	match serde_json::from_slice::<Record>(raw) {
		Err(original) => original.into(),
		Ok(_) => anyhow!("HIA Record codec rejected a valid original Record; native divergence"),
	}
}

fn string_field<'input>(
	raw: &'input [u8],
	packet: &[u8],
	field: usize,
	cursor: &mut usize,
	total: usize,
) -> Result<Cow<'input, str>> {
	let size = usize::try_from(get(packet, 64 + field * 8))?;
	let end = cursor
		.checked_add(size)
		.filter(|end| *end <= total)
		.ok_or_else(|| anyhow!("HIA Record codec returned an invalid string extent"))?;
	let text = std::str::from_utf8(&packet[*cursor..end])?;
	*cursor = end;
	let span = get(packet, 88 + field * 8);
	if span == u64::MAX {
		return Ok(Cow::Owned(text.to_owned()));
	}
	let start = usize::try_from(span)?;
	let end = start
		.checked_add(size)
		.filter(|end| *end <= raw.len())
		.ok_or_else(|| anyhow!("HIA Record codec returned an invalid borrowed extent"))?;
	let borrowed = std::str::from_utf8(&raw[start..end])?;
	if borrowed != text
		|| borrowed.as_bytes().contains(&b'\\')
		|| start == 0
		|| end >= raw.len()
		|| raw[start - 1] != b'"'
		|| raw[end] != b'"'
	{
		bail!("HIA Record codec returned an invalid borrowed value");
	}
	Ok(Cow::Borrowed(borrowed))
}

pub(super) fn from_slice(raw: &[u8]) -> Result<RecordFields<Cow<'_, str>>> {
	let reply = invoke(raw, Operation::Decode)?;
	match reply.status {
		0 => {}
		1 => return Err(refusal(raw)),
		2 => bail!("request audit metadata size refused"),
		_ => bail!("HIA Record codec refused its source, capacity or private ABI"),
	}
	let packet = &reply.bytes;
	let total = usize::try_from(get(packet, 16))?;
	if &packet[..8] != b"HARC0001"
		|| get(packet, 8) != 1
		|| !(HEADER..=HEADER + MAX_RECORD_BYTES).contains(&total)
		|| get(packet, 112) != raw.len() as u64
		|| get(packet, 120) != 0
	{
		bail!("HIA Record codec returned an invalid record envelope");
	}
	let state = match get(packet, 24) {
		0 => DurableState::Unknown,
		1 => DurableState::Completed,
		2 => DurableState::Failed,
		_ => bail!("HIA Record codec returned an invalid state"),
	};
	let elapsed_ms = match (get(packet, 48), get(packet, 56)) {
		(0, 0) => None,
		(1, value) => Some(value),
		_ => bail!("HIA Record codec returned an invalid optional integer"),
	};
	let accepted_unix_ms = u128::from(get(packet, 32)) | (u128::from(get(packet, 40)) << 64);
	let mut cursor = HEADER;
	let request_id = string_field(raw, packet, 0, &mut cursor, total)?;
	let owner = string_field(raw, packet, 1, &mut cursor, total)?;
	let tool_name = string_field(raw, packet, 2, &mut cursor, total)?;
	if cursor != total {
		bail!("HIA Record codec returned trailing record payload");
	}
	Ok(RecordFields {
		request_id,
		owner,
		tool_name,
		state,
		accepted_unix_ms,
		elapsed_ms,
	})
}

pub(super) fn from_slice_owned(raw: &[u8]) -> Result<Record> {
	let record = from_slice(raw)?;
	Ok(Record {
		request_id: record.request_id.into_owned(),
		owner: record.owner.into_owned(),
		tool_name: record.tool_name.into_owned(),
		state: record.state,
		accepted_unix_ms: record.accepted_unix_ms,
		elapsed_ms: record.elapsed_ms,
	})
}

pub(super) fn to_vec(record: &Record) -> Result<Vec<u8>> {
	// This private encode ABI receives complete UTF-8 from the Rust String
	// owner. It is not an admission API for arbitrary foreign packet bytes.
	let strings = [
		record.request_id.as_bytes(),
		record.owner.as_bytes(),
		record.tool_name.as_bytes(),
	];
	let size = strings.iter().try_fold(0usize, |size, value| {
		size.checked_add(value.len())
			.filter(|size| *size <= MAX_RECORD_BYTES)
			.ok_or_else(|| anyhow!("request audit record size refused"))
	})?;
	// An unescaped payload larger than the original complete-record limit
	// cannot become an admissible publication. No string is shortened.
	let mut packet = vec![0; HEADER];
	packet.reserve(size);
	packet[..8].copy_from_slice(b"HARC0001");
	put(&mut packet, 8, 1);
	put(&mut packet, 16, (HEADER + size) as u64);
	put(
		&mut packet,
		24,
		match record.state {
			DurableState::Unknown => 0,
			DurableState::Completed => 1,
			DurableState::Failed => 2,
		},
	);
	packet[32..48].copy_from_slice(&record.accepted_unix_ms.to_le_bytes());
	put(&mut packet, 48, u64::from(record.elapsed_ms.is_some()));
	put(&mut packet, 56, record.elapsed_ms.unwrap_or(0));
	for (number, value) in strings.into_iter().enumerate() {
		put(&mut packet, 64 + number * 8, value.len() as u64);
		put(&mut packet, 88 + number * 8, u64::MAX);
		packet.extend_from_slice(value);
	}
	let reply = invoke(&packet, Operation::Encode)?;
	if reply.status != 0 {
		bail!("HIA Record codec refused its typed publication input");
	}
	let written = usize::try_from(reply.written)?;
	if !(2..=reply.bytes.len()).contains(&written)
		|| reply.bytes[0] != b'{'
		|| reply.bytes[written - 1] != b'}'
	{
		bail!("HIA Record codec returned an invalid encoded extent");
	}
	std::str::from_utf8(&reply.bytes[..written])?;
	let mut bytes = reply.bytes;
	bytes.truncate(written);
	Ok(bytes)
}

#[cfg(test)]
pub(super) use tests::assert_original_parity;

#[cfg(test)]
#[path = "request_audit_native_codec_tests.rs"]
mod tests;
